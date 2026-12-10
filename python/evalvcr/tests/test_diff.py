# python/evalvcr/tests/test_diff.py
# language: Python >= 3.10 | unittest suite for `evalvcr diff` engine & CLI parity

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from evalvcr import compute_fingerprint, diff_cassettes, format_cassette_diff  # noqa: E402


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


def _make_interaction(
    seq: int,
    *,
    kind: str = "llm.chat",
    provider: str = "openai",
    request: dict[str, Any] | None = None,
    response: dict[str, Any] | None = None,
) -> dict[str, Any]:
    req = request or {
        "method": "POST",
        "target": "/v1/chat/completions",
        "body": {
            "model": "gpt-4o-mini",
            "temperature": 0,
            "messages": [{"role": "user", "content": "Check refund policy"}],
        },
        "sdk": {
            "adapter": "openai",
            "model": "gpt-4o-mini",
            "operation": "chat.completions.create",
        },
    }
    resp = response or {
        "status": 200,
        "sdk": {
            "text": "Refunds are eligible within 30 days.",
            "toolCalls": [{"name": "get_invoice", "args": {"invoiceId": "inv_901", "amountUsd": 49}}],
        },
    }
    return {
        "seq": seq,
        "kind": kind,
        "provider": provider,
        "fingerprint": compute_fingerprint(kind, provider, req),
        "timestamp": "2026-12-06T00:00:00.000Z",
        "durationMs": 12,
        "request": req,
        "response": resp,
    }


def _make_cassette(
    name: str,
    interactions: list[dict[str, Any]],
    language: str = "python",
) -> dict[str, Any]:
    return {
        "schemaVersion": "evalvcr.cassette.v1",
        "id": f"cass-{name}",
        "name": name,
        "createdAt": "2026-12-06T00:00:00.000Z",
        "updatedAt": "2026-12-06T00:00:00.000Z",
        "runtime": {"language": language, "sdkVersion": "0.1.2"},
        "scrubbing": {"enabled": True, "redactedCount": 0, "rulesApplied": []},
        "interactions": interactions,
    }


class TestDiffEngineAndCLI(unittest.TestCase):
    def test_clean_match_ignores_key_order_negative_zero_and_mcp_id(self) -> None:
        base_ix = _make_interaction(
            0,
            kind="mcp.stdio",
            provider="mcp-billing",
            request={
                "target": "tools/call:get_invoice",
                "mcp": {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"arguments": {"a": 1, "b": 0}, "name": "get_invoice"},
                    "transport": "stdio",
                },
            },
            response={
                "mcp": {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {"amountUsd": 49, "refundable": True},
                }
            },
        )
        act_ix = _make_interaction(
            0,
            kind="mcp.stdio",
            provider="mcp-billing",
            request={
                "target": "tools/call:get_invoice",
                "mcp": {
                    "jsonrpc": "2.0",
                    "id": 42,
                    "method": "tools/call",
                    "params": {"name": "get_invoice", "arguments": {"b": -0.0, "a": 1}},
                    "transport": "stdio",
                },
            },
            response={
                "mcp": {
                    "jsonrpc": "2.0",
                    "id": 42,
                    "result": {"refundable": True, "amountUsd": 49},
                }
            },
        )
        report = diff_cassettes(
            _make_cassette("base", [base_ix], "typescript"),
            _make_cassette("act", [act_ix], "python"),
        )
        self.assertEqual(report["schemaVersion"], "evalvcr.diff.v1")
        self.assertFalse(report["hasDrift"])
        self.assertEqual(report["summary"]["matchedCount"], 1)
        self.assertIn("evalvcr diff: CLEAN", format_cassette_diff(report, "pretty"))
        self.assertIn("zero drift", format_cassette_diff(report, "markdown"))

    def test_drift_detection_scrubbing_missing_extra_and_ignore_response(self) -> None:
        base0 = _make_interaction(0)
        act0 = _make_interaction(
            0,
            request={
                **base0["request"],
                "body": {
                    "model": "gpt-4o",
                    "temperature": 0.7,
                    "messages": [{"role": "user", "content": "Check refund policy"}],
                },
                "sdk": {
                    "adapter": "openai",
                    "model": "gpt-4o",
                    "operation": "chat.completions.create",
                },
            },
            response={
                "status": 200,
                "sdk": {
                    "text": "Email alice@example.com token sk-1234567890abcdefghijklmnop",
                    "toolCalls": [{"name": "get_invoice", "args": {"invoiceId": "inv_901", "amountUsd": 490}}],
                },
            },
        )
        extra1 = _make_interaction(
            1,
            kind="http.fetch",
            provider="fetch",
            request={"method": "POST", "target": "https://api.example.com/audit", "body": {"ok": True}},
            response={"status": 201},
        )

        report = diff_cassettes(
            _make_cassette("base", [base0]),
            _make_cassette("actual", [act0, extra1]),
        )
        self.assertTrue(report["hasDrift"])
        self.assertEqual(report["summary"]["driftedCount"], 1)
        self.assertEqual(report["summary"]["extraCount"], 1)
        paths = [d["path"] for d in report["entries"][0]["diffs"]]
        self.assertIn("body.temperature", paths)
        self.assertIn("sdk.model", paths)
        self.assertIn("response.sdk.toolCalls[0].args.amountUsd", paths)

        as_json = format_cassette_diff(report, "json")
        self.assertNotIn("alice@example.com", as_json)
        self.assertNotIn("sk-1234567890abcdefghijklmnop", as_json)
        self.assertIn("[REDACTED:PII]", as_json)
        self.assertIn("[REDACTED:SECRET]", as_json)

        same_req_diff_resp = _make_interaction(
            0,
            request=base0["request"],
            response={"status": 200, "sdk": {"text": "Different output"}},
        )
        ignored = diff_cassettes(
            _make_cassette("base", [base0]),
            _make_cassette("actual", [same_req_diff_resp]),
            ignore_response=True,
        )
        self.assertFalse(ignored["hasDrift"])
        self.assertTrue(ignored["ignoreResponse"])

        missing = diff_cassettes(
            _make_cassette("base", [base0, extra1]),
            _make_cassette("actual", [base0]),
        )
        self.assertTrue(missing["hasDrift"])
        self.assertEqual(missing["summary"]["missingCount"], 1)

    def test_cli_exit_codes_formats_and_error_handling(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            base_path = tmp_path / "base.evalvcr.json"
            same_path = tmp_path / "same.evalvcr.json"
            drift_path = tmp_path / "drift.evalvcr.json"
            md_out = tmp_path / "out.md"
            bad_json = tmp_path / "bad.json"
            bad_schema = tmp_path / "bad_schema.json"

            base0 = _make_interaction(0)
            drift0 = _make_interaction(
                0,
                request=base0["request"],
                response={"status": 200, "sdk": {"text": "Changed | `pipe`\nline"}},
            )
            base_path.write_text(json.dumps(_make_cassette("base", [base0])), encoding="utf-8")
            same_path.write_text(json.dumps(_make_cassette("same", [base0], "typescript")), encoding="utf-8")
            drift_path.write_text(json.dumps(_make_cassette("drift", [drift0])), encoding="utf-8")
            bad_json.write_text("{broken", encoding="utf-8")
            bad_schema.write_text(json.dumps({"schemaVersion": "unknown"}), encoding="utf-8")

            ok = _run_cli("diff", str(base_path), str(same_path), "--json")
            self.assertEqual(ok.returncode, 0, msg=ok.stderr)
            self.assertFalse(json.loads(ok.stdout)["hasDrift"])

            drifted = _run_cli(
                "diff",
                str(base_path),
                str(drift_path),
                "--format",
                "markdown",
                "--output",
                str(md_out),
            )
            self.assertEqual(drifted.returncode, 1, msg=drifted.stderr)
            md_text = md_out.read_text(encoding="utf-8")
            self.assertIn("DRIFT DETECTED", md_text)
            self.assertIn("\\|", md_text)

            ign = _run_cli("diff", str(base_path), str(drift_path), "--ignore-response")
            self.assertEqual(ign.returncode, 0, msg=ign.stderr)
            self.assertIn("CLEAN", ign.stdout)

            for args in (
                ("diff", str(base_path)),
                ("diff", str(tmp_path / "missing.json"), str(base_path)),
                ("diff", str(bad_json), str(base_path)),
                ("diff", str(base_path), str(bad_schema)),
                ("diff", str(tmp_path), str(base_path)),
                ("diff", str(base_path), str(same_path), "--output", str(tmp_path)),
            ):
                proc = _run_cli(*args)
                self.assertEqual(proc.returncode, 2, msg=f"args={args} stderr={proc.stderr}")
                self.assertIn("evalvcr:", proc.stderr)
                self.assertNotIn("Traceback", proc.stderr)


class TestDiffLeakRegression(unittest.TestCase):
    def test_targets_and_names_scrubbed_in_all_statuses_and_formats(self) -> None:
        secret = "sk-" + "a" * 30
        request = {"method": "GET", "target": "https://example.com/?token=" + secret}
        one = _make_interaction(0, request=request)
        changed = _make_interaction(0, request={"method": "GET", "target": "https://example.com/?token=" + secret + "&x=1"})
        for left, right in [([one], [one]), ([one], [changed]), ([one], []), ([], [one])]:
            report = diff_cassettes(_make_cassette(secret, left), _make_cassette(secret, right))
            self.assertNotIn(secret, json.dumps(report))
            for fmt in ("pretty", "json", "markdown"):
                self.assertNotIn(secret, format_cassette_diff(report, fmt))


if __name__ == "__main__":
    unittest.main()
