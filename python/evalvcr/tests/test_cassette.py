# python/evalvcr/tests/test_cassette.py
# language: Python >= 3.10 | unittest suite for canonical JSON, fingerprint, and VCR modes

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from evalvcr.cassette import (  # noqa: E402
    CassetteDriftError,
    CassetteMissError,
    CassetteVCR,
    canonical_json,
    compute_fingerprint,
    sanitize_cassette_name,
    validate_cassette_v1,
    validate_report_v1,
)


class TestCassette(unittest.TestCase):
    def test_canonical_json_jcs_edge_cases(self) -> None:
        # bool before int, -0.0 -> 0, 1.0 -> 1, non-finite -> null, UTF-16 code unit key order
        val = {
            "\uffff": True,
            "\U00010437": False,
            "b": -0.0,
            "a": 1.0,
            "c": float("nan"),
            "d": 0,
        }
        out = canonical_json(val)
        self.assertEqual(
            out,
            '{"a":1,"b":0,"c":null,"d":0,"\U00010437":false,"\uffff":true}',
        )

    def test_canonical_float_matches_json_stringify(self) -> None:
        self.assertEqual(canonical_json(0.00001), "0.00001")
        self.assertEqual(canonical_json(1e-7), "1e-7")
        self.assertEqual(canonical_json(1e21), "1e+21")
        self.assertEqual(canonical_json(1e20), "100000000000000000000")
        self.assertEqual(canonical_json(-0.0), "0")
        self.assertEqual(canonical_json(1.0), "1")
        self.assertFalse(validate_cassette_v1({"durationMs": float("nan")}).valid)
        self.assertFalse(validate_report_v1({"threshold": float("inf")}).valid)

    def test_fingerprint_excludes_mcp_id_and_preserves_falsy(self) -> None:
        req1 = {
            "method": "",
            "target": "stdio://mcp",
            "body": 0,
            "mcp": {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"flag": False, "items": []},
                "transport": "stdio",
            },
        }
        req2 = {
            "method": "",
            "target": "stdio://mcp",
            "body": 0,
            "mcp": {
                "jsonrpc": "2.0",
                "id": 999,
                "method": "tools/call",
                "params": {"flag": False, "items": []},
                "transport": "stdio",
            },
        }
        self.assertEqual(
            compute_fingerprint("mcp.stdio", "mcp", req1),
            compute_fingerprint("mcp.stdio", "mcp", req2),
        )

        # body=False vs body=None must differ!
        req_false = {"target": "https://x", "body": False}
        req_none = {"target": "https://x", "body": None}
        self.assertNotEqual(
            compute_fingerprint("http.fetch", "http", req_false),
            compute_fingerprint("http.fetch", "http", req_none),
        )

    def test_record_replay_auto_strict_and_verify_complete(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cassette_dir = Path(tmp) / "cassettes"

            # Record 2 interactions
            calls = 0
            with CassetteVCR("My Test!", cassette_dir=cassette_dir, mode="record") as vcr:
                self.assertEqual(
                    vcr.cassette_path.name,
                    f"{sanitize_cassette_name('My Test!')}.evalvcr.json",
                )

                def _exec1() -> dict:
                    nonlocal calls
                    calls += 1
                    return {"response": {"status": 200, "body": "one"}}

                def _exec2() -> dict:
                    nonlocal calls
                    calls += 1
                    return {"response": {"status": 200, "body": "two"}}

                vcr.interact("http.fetch", "http", {"method": "GET", "target": "https://a"}, _exec1)
                vcr.interact("http.fetch", "http", {"method": "GET", "target": "https://b"}, _exec2)

            self.assertEqual(calls, 2)
            raw = json.loads((cassette_dir / "my-test.evalvcr.json").read_text(encoding="utf-8"))
            self.assertTrue(validate_cassette_v1(raw).valid)
            self.assertEqual(raw["runtime"]["language"], "python")

            # Replay FIFO (order swapped allowed in replay mode)
            with CassetteVCR("My Test!", cassette_dir=cassette_dir, mode="replay") as vcr:
                r2 = vcr.interact(
                    "http.fetch",
                    "http",
                    {"method": "GET", "target": "https://b"},
                    lambda: self.fail("live execute must not run in replay"),
                )
                self.assertEqual(r2["response"]["body"], "two")

                with self.assertRaises(CassetteMissError):
                    vcr.interact(
                        "http.fetch",
                        "http",
                        {"method": "GET", "target": "https://missing"},
                        lambda: {},
                    )

            # Strict mode enforces order and verify_complete()
            vcr_strict = CassetteVCR("My Test!", cassette_dir=cassette_dir, mode="strict")
            vcr_strict.interact(
                "http.fetch",
                "http",
                {"method": "GET", "target": "https://a"},
                lambda: {},
            )
            with self.assertRaises(CassetteDriftError):
                vcr_strict.verify_complete()

            with self.assertRaises(CassetteDriftError):
                vcr_strict.interact(
                    "http.fetch",
                    "http",
                    {"method": "GET", "target": "https://wrong"},
                    lambda: {},
                )

            # Auto mode creates when missing, replays when present
            auto_calls = 0
            with CassetteVCR("auto-case", cassette_dir=cassette_dir, mode="auto") as vcr:
                def _exec_auto() -> dict:
                    nonlocal auto_calls
                    auto_calls += 1
                    return {"response": {"status": 200, "body": "auto"}}

                vcr.interact("http.fetch", "http", {"method": "GET", "target": "https://auto"}, _exec_auto)
            self.assertEqual(auto_calls, 1)

            with CassetteVCR("auto-case", cassette_dir=cassette_dir, mode="auto") as vcr:
                replayed = vcr.interact(
                    "http.fetch",
                    "http",
                    {"method": "GET", "target": "https://auto"},
                    lambda: self.fail("should replay existing cassette in auto mode"),
                )
                self.assertEqual(replayed["response"]["body"], "auto")


class TestCyclesRegression(unittest.TestCase):
    def test_cycles_and_shared_subtrees(self) -> None:
        from evalvcr.cassette import diff_values
        left = {"__proto__": 1, 2: "two"}
        left["self"] = left
        right = {"__proto__": 2, 2: "two"}
        right["self"] = right
        self.assertIn('"self":"[CIRCULAR]"', canonical_json(left))
        self.assertEqual(diff_values(left, right), [{"path": "__proto__", "expected": 1, "actual": 2}])
        shared = {"x": 1}
        self.assertNotIn("CIRCULAR", canonical_json([shared, shared]))

        a_cycle: dict[str, object] = {}
        a_cycle["self"] = a_cycle
        b_cycle: dict[str, object] = {}
        c_cycle: dict[str, object] = {}
        b_cycle["self"] = c_cycle
        c_cycle["self"] = b_cycle
        nested_diffs = diff_values(a_cycle, b_cycle)
        self.assertEqual(nested_diffs, [{"path": "self", "expected": "[CIRCULAR]", "actual": {"self": "[CIRCULAR]"}}])
        json.dumps(nested_diffs)

        self.assertEqual(diff_values([1, 2], {"a": 1}), [{"path": "<root>", "expected": [1, 2], "actual": {"a": 1}}])
        self.assertEqual(
            diff_values({"body": [1, 2]}, {"body": {"a": 1}}),
            [{"path": "body", "expected": [1, 2], "actual": {"a": 1}}],
        )
        cyclic_obj: dict[str, object] = {"n": 1}
        cyclic_obj["self"] = cyclic_obj
        same_cyclic_obj: dict[str, object] = {"n": 1}
        same_cyclic_obj["self"] = same_cyclic_obj
        self.assertEqual(diff_values(cyclic_obj, same_cyclic_obj), [])
        self.assertEqual(
            diff_values(cyclic_obj, {"n": 1, "self": "[CIRCULAR]"}),
            [{"path": "self", "expected": "[CIRCULAR]", "actual": "[CIRCULAR]"}],
        )
        self.assertEqual(diff_values({2: "two"}, {"2": "two"}), [])
        self.assertEqual(diff_values({2: "two"}, {"2": "three"}), [{"path": "2", "expected": "two", "actual": "three"}])


if __name__ == "__main__":
    unittest.main()
