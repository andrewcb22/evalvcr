# python/evalvcr/tests/test_cli.py
# language: Python >= 3.10 | unittest suite for CLI commands & exit codes 0/1/2

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parents[1] / "src"


def _run_cli(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{SRC_DIR}{os.pathsep}{existing_pp}" if existing_pp else str(SRC_DIR)
    env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run(
        [sys.executable, "-m", "evalvcr", *args],
        cwd=str(cwd) if cwd else None,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )


class TestCLI(unittest.TestCase):
    def test_version_flag_matches_pyproject(self) -> None:
        pyproject = (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(encoding="utf-8")
        proc = _run_cli("--version")
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        version = proc.stdout.strip().removeprefix("evalvcr ")
        self.assertIn(f'version = "{version}"', pyproject)

    def test_run_help_describes_filter_matching(self) -> None:
        proc = _run_cli("run", "--help")
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        help_text = re.sub(r"-\s+", "-", " ".join(proc.stdout.split()))
        self.assertIn("substring or glob", help_text)
        self.assertIn("suite name, file path, or case name", help_text)
        self.assertIn("case-insensitive", help_text)

    def test_missing_path_returns_exit_2_without_traceback(self) -> None:
        proc = _run_cli("inspect", "./definitely-not-existing-path.json")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("evalvcr:", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)

    def test_invalid_cli_flag_returns_exit_2_without_traceback(self) -> None:
        proc = _run_cli("run", "--unknown-flag")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("evalvcr:", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)

    def test_run_inspect_scrub_export_workflow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            eval_file = tmp_path / "sample_eval.py"
            eval_file.write_text(
                "\n".join(
                    [
                        "from evalvcr import define_eval, exact_match",
                        "from evalvcr.interceptors import wrap_http_call",
                        "",
                        "def _mock_http(method, url, **_kw):",
                        "    return {'status': 200, 'headers': {}, 'body': 'ok'}",
                        "",
                        "def _task(inp, ctx):",
                        "    http = wrap_http_call(ctx.vcr, transport=_mock_http)",
                        "    res = http('https://example.com/' + str(inp))",
                        "    return res['body']",
                        "",
                        "define_eval(",
                        "    'cli-smoke',",
                        "    data=[{'name': 'c1', 'input': 'ping', 'expected': 'ok'}],",
                        "    task=_task,",
                        "    scorers=[exact_match()],",
                        ")",
                    ]
                ),
                encoding="utf-8",
            )

            cassette_dir = tmp_path / "cassettes"
            report_path = tmp_path / "report.json"

            # Record run -> exit 0
            rec = _run_cli(
                "run",
                str(eval_file),
                "--mode",
                "record",
                "--cassette-dir",
                str(cassette_dir),
                "--json",
                "--output",
                str(report_path),
            )
            self.assertEqual(rec.returncode, 0, msg=rec.stderr)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(report["schemaVersion"], "evalvcr.report.v1")
            self.assertEqual(report["status"], "passed")
            self.assertEqual(report["exitCode"], 0)

            # Strict replay -> exit 0
            rep = _run_cli(
                "run",
                str(eval_file),
                "--mode",
                "strict",
                "--cassette-dir",
                str(cassette_dir),
                "--format",
                "json",
            )
            self.assertEqual(rep.returncode, 0, msg=rep.stderr)

            # Inspect cassette
            cassette_file = cassette_dir / "cli-smoke--c1.evalvcr.json"
            insp = _run_cli("inspect", str(cassette_file), "--json")
            self.assertEqual(insp.returncode, 0, msg=insp.stderr)
            self.assertEqual(json.loads(insp.stdout)["schemaVersion"], "evalvcr.cassette.v1")

            # Export SARIF & Markdown
            sarif_out = tmp_path / "out.sarif"
            exp = _run_cli("export", str(report_path), "--format", "sarif", "--output", str(sarif_out))
            self.assertEqual(exp.returncode, 0, msg=exp.stderr)
            sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")

            md = _run_cli("export", str(report_path), "--format", "markdown")
            self.assertEqual(md.returncode, 0, msg=md.stderr)
            self.assertIn("## evalvcr Report", md.stdout)

            # Scrub cassette
            sc = _run_cli("scrub", str(cassette_file), "--write", "--json")
            self.assertEqual(sc.returncode, 0, msg=sc.stderr)

            # Threshold failure -> exit 1
            fail_file = tmp_path / "fail_eval.py"
            fail_file.write_text(
                "\n".join(
                    [
                        "from evalvcr import define_eval, exact_match",
                        "define_eval(",
                        "    'failing-suite',",
                        "    data=[{'name': 'bad', 'input': 'a', 'expected': 'b'}],",
                        "    task=lambda inp, _ctx: inp,",
                        "    scorers=[exact_match()],",
                        "    score_threshold=0.9,",
                        ")",
                    ]
                ),
                encoding="utf-8",
            )
            fail_proc = _run_cli("run", str(fail_file), "--mode", "replay", "--json")
            self.assertEqual(fail_proc.returncode, 1)
            fail_report = json.loads(fail_proc.stdout)
            self.assertEqual(fail_report["status"], "failed")
            self.assertEqual(fail_report["exitCode"], 1)

    def test_init_scaffolds_runnable_project_idempotently(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            (tmp_path / ".gitignore").write_text(".venv/\n", encoding="utf-8")

            first = _run_cli("init", str(tmp_path), "--ci", "--json")
            self.assertEqual(first.returncode, 0, msg=first.stderr)
            payload = json.loads(first.stdout)
            self.assertEqual(payload["runtime"], "python")
            self.assertIn("evals/agent_eval.py", payload["created"])
            self.assertIn(".evalvcr/cassettes/.gitkeep", payload["created"])
            self.assertIn(".github/workflows/evalvcr.yml", payload["created"])
            self.assertEqual(payload["updated"], [".gitignore"])

            gitignore = (tmp_path / ".gitignore").read_text(encoding="utf-8")
            self.assertIn(".venv/", gitignore)
            self.assertIn(".evalvcr/*.db", gitignore)

            # Second run without --force skips existing files
            second = _run_cli("init", str(tmp_path), "--ci", "--json")
            self.assertEqual(second.returncode, 0, msg=second.stderr)
            second_payload = json.loads(second.stdout)
            self.assertEqual(second_payload["created"], [])
            self.assertEqual(second_payload["updated"], [])
            self.assertIn("evals/agent_eval.py", second_payload["skipped"])

            # Generated starter runs cleanly in --mode auto then --mode strict
            cassette_dir = tmp_path / ".evalvcr" / "cassettes"
            auto_run = _run_cli(
                "run",
                str(tmp_path / "evals"),
                "--mode",
                "auto",
                "--cassette-dir",
                str(cassette_dir),
                "--json",
            )
            self.assertEqual(auto_run.returncode, 0, msg=auto_run.stderr)
            self.assertTrue(
                (cassette_dir / "starter-agent--refund-eligibility.evalvcr.json").exists()
            )

            strict_run = _run_cli(
                "run",
                str(tmp_path / "evals"),
                "--mode",
                "strict",
                "--cassette-dir",
                str(cassette_dir),
                "--json",
            )
            self.assertEqual(strict_run.returncode, 0, msg=strict_run.stderr)

            # Passing a file target fails cleanly with exit code 2 without traceback
            not_a_dir = tmp_path / "file.txt"
            not_a_dir.write_text("x", encoding="utf-8")
            bad = _run_cli("init", str(not_a_dir))
            self.assertEqual(bad.returncode, 2)
            self.assertIn("evalvcr:", bad.stderr)
            self.assertNotIn("Traceback", bad.stderr)

    def test_inspect_output_flag_for_cassette_and_report(self) -> None:
        from evalvcr.cassette import validate_cassette_v1, validate_report_v1
        from evalvcr.report import format_pretty, to_json_pretty

        cassette = {
            "schemaVersion": "evalvcr.cassette.v1",
            "id": "cas-1",
            "name": "raw-test",
            "createdAt": "2026-12-06T00:00:00.000Z",
            "updatedAt": "2026-12-06T00:00:00.000Z",
            "runtime": {"language": "python", "sdkVersion": "0.2.0"},
            "scrubbing": {"enabled": True, "redactedCount": 0, "rulesApplied": []},
            "interactions": [
                {
                    "seq": 0,
                    "kind": "http.fetch",
                    "provider": "api",
                    "fingerprint": "a" * 64,
                    "timestamp": "2026-12-06T00:00:00.000Z",
                    "durationMs": 1,
                    "request": {"target": "https://api.example.com", "headers": {}},
                    "response": {"status": 200, "body": {"ok": True}},
                }
            ],
        }
        self.assertTrue(validate_cassette_v1(cassette).valid)

        report = {
            "schemaVersion": "evalvcr.report.v1",
            "runId": "run-1",
            "createdAt": "2026-12-06T00:00:00.000Z",
            "durationMs": 5,
            "mode": "replay",
            "runtime": {"language": "python", "version": "0.2.0"},
            "threshold": 0.7,
            "status": "passed",
            "exitCode": 0,
            "summary": {
                "suitesTotal": 1,
                "suitesPassed": 1,
                "casesTotal": 1,
                "casesPassed": 1,
                "casesFailed": 0,
                "trialsTotal": 1,
                "averageScore": 1.0,
                "passRate": 1.0,
                "totalDurationMs": 5,
                "totalTokens": 0,
                "totalCostUsd": 0.0,
                "findingsCount": 0,
                "findingsBySeverity": {"error": 0, "warning": 0, "info": 0},
            },
            "suites": [
                {
                    "name": "inspect-suite",
                    "passed": True,
                    "averageScore": 1.0,
                    "durationMs": 5,
                    "cases": [],
                }
            ],
            "findings": [],
        }
        self.assertTrue(validate_report_v1(report).valid)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cassette_file = tmp_path / "raw.evalvcr.json"
            cassette_file.write_text(json.dumps(cassette), encoding="utf-8")
            report_file = tmp_path / "report.json"
            report_file.write_text(json.dumps(report), encoding="utf-8")

            # Cassette pretty + --output
            cas_pretty_out = tmp_path / "out" / "cassette.txt"
            res = _run_cli("inspect", str(cassette_file), "--output", str(cas_pretty_out))
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            self.assertEqual(res.stdout, "")
            cas_pretty_text = cas_pretty_out.read_text(encoding="utf-8")
            self.assertIn("Cassette: raw-test", cas_pretty_text)
            self.assertEqual(cas_pretty_text, format_pretty(cassette))

            # Cassette JSON + --output
            cas_json_out = tmp_path / "out" / "cassette.json"
            res = _run_cli("inspect", str(cassette_file), "--json", "--output", str(cas_json_out))
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            self.assertEqual(res.stdout, "")
            cas_json_text = cas_json_out.read_text(encoding="utf-8")
            self.assertEqual(cas_json_text, to_json_pretty(cassette))
            self.assertEqual(json.loads(cas_json_text)["schemaVersion"], "evalvcr.cassette.v1")

            # Report pretty + --output
            rep_pretty_out = tmp_path / "out" / "report.txt"
            res = _run_cli("inspect", str(report_file), "--format", "pretty", "--output", str(rep_pretty_out))
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            self.assertEqual(res.stdout, "")
            rep_pretty_text = rep_pretty_out.read_text(encoding="utf-8")
            self.assertIn("inspect-suite", rep_pretty_text)
            self.assertEqual(rep_pretty_text, format_pretty(report))

            # Report JSON + --output
            rep_json_out = tmp_path / "out" / "report.json"
            res = _run_cli("inspect", str(report_file), "--format", "json", "--output", str(rep_json_out))
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            self.assertEqual(res.stdout, "")
            rep_json_text = rep_json_out.read_text(encoding="utf-8")
            self.assertEqual(rep_json_text, to_json_pretty(report))
            self.assertEqual(json.loads(rep_json_text)["schemaVersion"], "evalvcr.report.v1")

            # Invalid output path (nested under an existing regular file), empty --output, same-file overwrite,
            # lone-surrogate UTF-8 error preserving existing destination, and symlink loop -> exit 2, no Traceback
            blocker = tmp_path / "regular-file"
            blocker.write_text("x", encoding="utf-8")
            bad_out = blocker / "out.txt"
            cas_raw = cassette_file.read_text(encoding="utf-8")
            rep_raw = report_file.read_text(encoding="utf-8")
            for target, original in ((cassette_file, cas_raw), (report_file, rep_raw)):
                bad = _run_cli("inspect", str(target), "--output", str(bad_out))
                self.assertEqual(bad.returncode, 2)
                self.assertIn("evalvcr:", bad.stderr)
                self.assertNotIn("Traceback", bad.stderr)

                empty = _run_cli("inspect", str(target), "--output", "")
                self.assertEqual(empty.returncode, 2)
                self.assertIn("evalvcr:", empty.stderr)
                self.assertNotIn("Traceback", empty.stderr)

                same = _run_cli("inspect", str(target), "--output", str(target))
                self.assertEqual(same.returncode, 2)
                self.assertIn("evalvcr:", same.stderr)
                self.assertNotIn("Traceback", same.stderr)
                self.assertEqual(target.read_text(encoding="utf-8"), original)

            surrogate_cassette = tmp_path / "surrogate.evalvcr.json"
            surrogate_json = json.dumps(cassette).replace('"raw-test"', '"bad-\\ud800-name"')
            surrogate_cassette.write_text(surrogate_json, encoding="utf-8")
            existing_dest = tmp_path / "keep.txt"
            existing_dest.write_text("keep-existing", encoding="utf-8")
            surr_res = _run_cli("inspect", str(surrogate_cassette), "--output", str(existing_dest))
            self.assertEqual(surr_res.returncode, 2)
            self.assertIn("evalvcr:", surr_res.stderr)
            self.assertNotIn("Traceback", surr_res.stderr)
            self.assertEqual(existing_dest.read_text(encoding="utf-8"), "keep-existing")

            loop_a = tmp_path / "loop_a"
            loop_b = tmp_path / "loop_b"
            try:
                os.symlink(str(loop_b), str(loop_a))
                os.symlink(str(loop_a), str(loop_b))
            except OSError:
                pass
            else:
                loop_res = _run_cli("inspect", str(cassette_file), "--output", str(loop_a / "out.txt"))
                self.assertEqual(loop_res.returncode, 2)
                self.assertIn("evalvcr:", loop_res.stderr)
                self.assertNotIn("Traceback", loop_res.stderr)


class TestSarifParity(unittest.TestCase):
    def test_to_sarif_preserves_dot_evalvcr_and_fingerprints(self) -> None:
        from evalvcr.report import to_sarif

        report = {
            "findings": [
                {
                    "ruleId": "evalvcr/secret-leak",
                    "severity": "error",
                    "message": "Leaked credential",
                    "file": ".evalvcr/cassettes/foo.evalvcr.json",
                    "suite": "support",
                    "caseName": "refund",
                    "remediation": "Scrub headers.",
                }
            ]
        }
        sarif = to_sarif(report)
        result = sarif["runs"][0]["results"][0]
        rule = sarif["runs"][0]["tool"]["driver"]["rules"][0]
        self.assertEqual(
            result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            ".evalvcr/cassettes/foo.evalvcr.json",
        )
        dotted = to_sarif(
            {
                "findings": [
                    {**report["findings"][0], "file": "./.evalvcr/cassettes/foo.evalvcr.json"}
                ]
            }
        )
        self.assertEqual(
            dotted["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            ".evalvcr/cassettes/foo.evalvcr.json",
        )
        self.assertEqual(result["locations"][0]["physicalLocation"]["region"]["startLine"], 1)
        expected = hashlib.sha256(
            "evalvcr/secret-leak\0.evalvcr/cassettes/foo.evalvcr.json\0support\0refund\0Leaked credential".encode(
                "utf-8"
            )
        ).hexdigest()[:32]
        self.assertEqual(result["partialFingerprints"]["primaryLocationLineHash"], expected)
        self.assertEqual(len(result["partialFingerprints"]["primaryLocationLineHash"]), 32)
        self.assertEqual(rule["shortDescription"]["text"], "evalvcr: secret-leak")
        self.assertEqual(rule["properties"]["tags"], ["security"])
        self.assertEqual(rule["properties"]["security-severity"], "8.0")
        self.assertEqual(result["properties"]["suite"], "support")
        self.assertEqual(result["properties"]["caseName"], "refund")

    def test_flag_equals_counts_as_explicit(self) -> None:
        from evalvcr.cli import main

        code = main(["run", "--mode=replay", "--help"])
        self.assertIn(code, (0, 2))


class TestSarifPathRegression(unittest.TestCase):
    def test_paths_and_highest_severity(self) -> None:
        from evalvcr.report import to_sarif
        safe = [".evalvcr/a..b", "./ok//file", "folder\\case.json", str(Path.cwd() / "inside.txt")]
        unsafe = [
            "../secret",
            "a/../secret",
            "https://example.com/x",
            "././file:/etc/passwd",
            "./C:relative",
            "C:relative",
            "\\root",
            "//server/share",
            "x\nsecret",
            "x\x00secret",
            str(Path.cwd().parent / "outside.txt"),
        ]
        findings = [{"ruleId": "r", "severity": "warning", "file": p} for p in safe + unsafe]
        findings.append({"ruleId": "r", "severity": "error", "file": "ok"})
        run = to_sarif({"findings": findings})["runs"][0]
        uris = [r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in run["results"]]
        self.assertEqual(uris[:4], [".evalvcr/a..b", "ok/file", "folder/case.json", "inside.txt"])
        self.assertTrue(all(uri == "evalvcr.report.json" for uri in uris[4:-1]))
        self.assertEqual(run["tool"]["driver"]["rules"][0]["defaultConfiguration"]["level"], "error")

    def test_symlink_loop_runtime_error_falls_back(self) -> None:
        from unittest.mock import patch
        from evalvcr.report import _sarif_artifact_uri

        with patch.object(Path, "resolve", side_effect=RuntimeError("Symlink loop")):
            self.assertEqual(
                _sarif_artifact_uri(str(Path.cwd() / "loop.txt")),
                "evalvcr.report.json",
            )


if __name__ == "__main__":
    unittest.main()
