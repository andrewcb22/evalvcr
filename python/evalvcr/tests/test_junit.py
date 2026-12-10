# python/evalvcr/tests/test_junit.py
# language: Python >= 3.10 | unittest suite for the JUnit XML formatter and CLI

from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
REPO_ROOT = Path(__file__).resolve().parents[3]
# Shared with packages/core/test/junit.test.ts so both runtimes stay byte-identical.
FIXTURE_DIR = REPO_ROOT / "packages" / "core" / "test" / "fixtures" / "junit"

if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from evalvcr.report import to_junit  # noqa: E402


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{SRC_DIR}{os.pathsep}{existing_pp}" if existing_pp else str(SRC_DIR)
    env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run(
        [sys.executable, "-m", "evalvcr", *args],
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )


def _load_fixture() -> tuple[dict, str]:
    report = json.loads((FIXTURE_DIR / "report.json").read_text(encoding="utf-8"))
    expected = (FIXTURE_DIR / "expected.xml").read_text(encoding="utf-8").replace("\r\n", "\n")
    return report, expected


def _load_edge_fixture() -> tuple[dict, str]:
    # Extreme numbers, wrong field types and CRLF text; shared with junit.test.ts.
    report = json.loads((FIXTURE_DIR / "edge-report.json").read_text(encoding="utf-8"))
    expected = (
        (FIXTURE_DIR / "edge-expected.xml").read_text(encoding="utf-8").replace("\r\n", "\n")
    )
    return report, expected


class TestJunitReporter(unittest.TestCase):
    def test_matches_shared_fixture_byte_for_byte(self) -> None:
        report, expected = _load_fixture()
        self.assertEqual(to_junit(report), expected)

    def test_output_is_well_formed_with_expected_counts(self) -> None:
        report, _ = _load_fixture()
        root = ET.fromstring(to_junit(report).encode("utf-8"))
        self.assertEqual(root.tag, "testsuites")
        self.assertEqual(root.get("tests"), "6")
        self.assertEqual(root.get("failures"), "4")
        suites = root.findall("testsuite")
        self.assertEqual(
            [s.get("name") for s in suites],
            ['Agent <Security> & "Safety"', "Smoke", "evalvcr.findings"],
        )
        findings = suites[2].findall("testcase")
        self.assertEqual(len(findings), 3)
        self.assertIsNotNone(findings[0].find("failure"))
        self.assertIsNone(findings[2].find("failure"))
        self.assertEqual(findings[2].findtext("system-out"), "Cost tracking disabled")

    def test_drops_characters_xml_forbids(self) -> None:
        report, _ = _load_fixture()
        self.assertNotIn("\x01", to_junit(report))

    def test_rounds_ties_half_up(self) -> None:
        report, _ = _load_fixture()
        xml = to_junit(report)
        # 62.5 ms -> 0.063 s, 0.03125 -> 0.0313 (format()/round() would give 0.062 and 0.0312)
        self.assertIn('time="0.063"', xml)
        self.assertIn("Average score 0.0313 is below threshold 0.7000", xml)

    def test_noisy_ties_and_failed_trials_with_passing_average(self) -> None:
        report, _ = _load_fixture()
        smoke = copy.deepcopy(report["suites"][1])
        base = smoke["cases"][0]["trials"][0]
        smoke["cases"][0].update(
            averageScore=0.8,
            passed=False,
            durationMs=500.5,
            trials=[
                {**base, "trialIndex": 0, "score": 0.6, "passed": False,
                 "scores": [{"name": "exactMatch", "score": 0.00015}]},
                {**base, "trialIndex": 1, "score": 1, "passed": True},
            ],
        )
        report.update(suites=[smoke], findings=[])
        xml = to_junit(report)
        # 500.5 / 1000 * 1000 = 500.49999999999994; 0.00015 * 1e4 = 1.4999999999999998
        self.assertIn('<testcase name="greets" classname="Smoke" time="0.501">', xml)
        self.assertIn("exactMatch=0.0002", xml)
        self.assertIn(
            'message="Failed trials below threshold 0.5000: trial 0 score=0.6000"', xml
        )
        self.assertNotIn("Average score 0.8000", xml)

    def test_edge_fixture_matches_ts_and_stays_well_formed(self) -> None:
        report, expected = _load_edge_fixture()
        xml = to_junit(report)
        self.assertEqual(xml, expected)
        ET.fromstring(xml.encode("utf-8"))
        for token in ("inf", "nan", "e+", "\r"):
            self.assertNotIn(token, xml)

    def test_numbers_must_be_json_numbers(self) -> None:
        report, _ = _load_fixture()
        report.update(findings=[], durationMs=True)
        report["suites"] = [
            {"name": "s", "threshold": 0.5, "durationMs": "12.34", "cases": [
                {"name": "c", "passed": False, "averageScore": True, "durationMs": 1, "trials": []}
            ]}
        ]
        xml = to_junit(report)
        self.assertIn('time="0.000"', xml)
        self.assertIn("Average score 0.0000 is below threshold 0.5000", xml)

    def test_empty_report(self) -> None:
        report, _ = _load_fixture()
        report.update(suites=[], findings=[], durationMs=0)
        self.assertEqual(
            to_junit(report),
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<testsuites name="evalvcr" tests="0" failures="0" errors="0" time="0.000">\n'
            "</testsuites>\n",
        )


class TestJunitCLI(unittest.TestCase):
    def test_export_junit_to_output_file(self) -> None:
        _, expected = _load_fixture()
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "junit.xml"
            proc = _run_cli(
                "export", str(FIXTURE_DIR / "report.json"), "--format", "junit", "--output", str(out)
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertEqual(out.read_bytes(), expected.encode("utf-8"))

    def test_export_edge_fixture_byte_for_byte(self) -> None:
        _, expected = _load_edge_fixture()
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "edge.xml"
            proc = _run_cli(
                "export", str(FIXTURE_DIR / "edge-report.json"), "--format", "junit",
                "--output", str(out),
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertEqual(out.read_bytes(), expected.encode("utf-8"))

    def test_run_junit_keeps_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)

            def write_eval(name: str, expected: str) -> Path:
                path = tmp_path / f"{name.replace('-', '_')}_eval.py"
                path.write_text(
                    "\n".join(
                        [
                            "from evalvcr import define_eval, exact_match",
                            "",
                            "define_eval(",
                            f"    {name!r},",
                            f"    data=[{{'name': 'c1', 'input': 'hello', 'expected': {expected!r}}}],",
                            "    task=lambda inp, ctx: inp.upper(),",
                            "    scorers=[exact_match()],",
                            ")",
                        ]
                    ),
                    encoding="utf-8",
                )
                return path

            cassettes = str(tmp_path / "cassettes")
            ok = _run_cli("run", str(write_eval("junit-pass", "HELLO")), "--format", "junit",
                          "--mode", "record", "--cassette-dir", cassettes)
            self.assertEqual(ok.returncode, 0, msg=ok.stderr)
            self.assertIn('<testsuite name="junit-pass" tests="1" failures="0"', ok.stdout)

            bad = _run_cli("run", str(write_eval("junit-fail", "nope")), "--format", "junit",
                           "--mode", "record", "--cassette-dir", cassettes)
            self.assertEqual(bad.returncode, 1, msg=bad.stderr)
            self.assertIn('<testsuite name="junit-fail" tests="1" failures="1"', bad.stdout)
            self.assertIn('<failure type="evalvcr.case"', bad.stdout)

    def test_unknown_format_exits_2(self) -> None:
        proc = _run_cli("export", str(FIXTURE_DIR / "report.json"), "--format", "xml")
        self.assertEqual(proc.returncode, 2)


if __name__ == "__main__":
    unittest.main()
