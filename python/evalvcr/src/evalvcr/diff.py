# python/evalvcr/src/evalvcr/diff.py
# language: Python >= 3.10 | zero external deps | deterministic Cassette v1 diff & formatters

from __future__ import annotations

import json
from typing import Any

from evalvcr.cassette import build_fingerprint_envelope, diff_values
from evalvcr.scrub import scrub_text, scrub_value


def _build_comparable_response(response: dict[str, Any]) -> dict[str, Any]:
    scrubbed = scrub_value(response)
    if not isinstance(scrubbed, dict):
        return {}
    mcp_obj = scrubbed.get("mcp")
    if not isinstance(mcp_obj, dict):
        return scrubbed
    mcp_rest = {k: v for k, v in mcp_obj.items() if k != "id"}
    return {**scrubbed, "mcp": mcp_rest}


def _compare_pair(
    seq: int,
    expected: dict[str, Any],
    actual: dict[str, Any],
    *,
    ignore_response: bool,
) -> dict[str, Any]:
    expected_env = build_fingerprint_envelope(
        expected["kind"], expected["provider"], expected["request"]
    )
    actual_env = build_fingerprint_envelope(
        actual["kind"], actual["provider"], actual["request"]
    )
    env_diffs = diff_values(expected_env, actual_env)
    response_diffs = (
        []
        if ignore_response
        else diff_values(
            _build_comparable_response(expected["response"]),
            _build_comparable_response(actual["response"]),
            "response",
        )
    )

    fp_mismatch = expected["fingerprint"] != actual["fingerprint"]
    combined_diffs = [*env_diffs, *response_diffs]

    if fp_mismatch and not env_diffs:
        combined_diffs.insert(
            0,
            {
                "path": "fingerprint",
                "expected": expected["fingerprint"],
                "actual": actual["fingerprint"],
            },
        )

    status = "drifted" if (fp_mismatch or combined_diffs) else "match"
    return {
        "seq": seq,
        "status": status,
        "expectedFingerprint": expected["fingerprint"],
        "actualFingerprint": actual["fingerprint"],
        "expectedKind": expected["kind"],
        "actualKind": actual["kind"],
        "expectedTarget": expected_env["target"],
        "actualTarget": actual_env["target"],
        "diffs": combined_diffs,
    }


def diff_cassettes(
    baseline: dict[str, Any],
    actual: dict[str, Any],
    *,
    ignore_response: bool = False,
) -> dict[str, Any]:
    base_interactions: list[dict[str, Any]] = list(baseline.get("interactions", []))
    act_interactions: list[dict[str, Any]] = list(actual.get("interactions", []))
    max_len = max(len(base_interactions), len(act_interactions))

    entries: list[dict[str, Any]] = []
    matched_count = 0
    drifted_count = 0
    missing_count = 0
    extra_count = 0
    total_diffs = 0

    for idx in range(max_len):
        exp = base_interactions[idx] if idx < len(base_interactions) else None
        act = act_interactions[idx] if idx < len(act_interactions) else None

        if exp is not None and act is None:
            missing_count += 1
            expected_env = build_fingerprint_envelope(
                exp["kind"], exp["provider"], exp["request"]
            )
            entry: dict[str, Any] = {
                "seq": idx,
                "status": "missing",
                "expectedFingerprint": exp["fingerprint"],
                "expectedKind": exp["kind"],
                "expectedTarget": expected_env["target"],
                "diffs": [
                    {
                        "path": f"interactions[{idx}]",
                        "expected": expected_env,
                        "actual": None,
                    }
                ],
            }
            total_diffs += len(entry["diffs"])
            entries.append(entry)
            continue

        if exp is None and act is not None:
            extra_count += 1
            actual_env = build_fingerprint_envelope(
                act["kind"], act["provider"], act["request"]
            )
            entry = {
                "seq": idx,
                "status": "extra",
                "actualFingerprint": act["fingerprint"],
                "actualKind": act["kind"],
                "actualTarget": actual_env["target"],
                "diffs": [
                    {
                        "path": f"interactions[{idx}]",
                        "expected": None,
                        "actual": actual_env,
                    }
                ],
            }
            total_diffs += len(entry["diffs"])
            entries.append(entry)
            continue

        if exp is not None and act is not None:
            entry = _compare_pair(idx, exp, act, ignore_response=ignore_response)
            if entry["status"] == "match":
                matched_count += 1
            else:
                drifted_count += 1
            total_diffs += len(entry["diffs"])
            entries.append(entry)

    base_runtime = baseline.get("runtime", {})
    act_runtime = actual.get("runtime", {})

    return {
        "schemaVersion": "evalvcr.diff.v1",
        "hasDrift": drifted_count > 0 or missing_count > 0 or extra_count > 0,
        "ignoreResponse": bool(ignore_response),
        "baseline": {
            "name": scrub_text(str(baseline["name"])),
            "language": base_runtime.get("language", ""),
            "sdkVersion": base_runtime.get("sdkVersion", ""),
            "interactions": len(base_interactions),
        },
        "actual": {
            "name": scrub_text(str(actual["name"])),
            "language": act_runtime.get("language", ""),
            "sdkVersion": act_runtime.get("sdkVersion", ""),
            "interactions": len(act_interactions),
        },
        "summary": {
            "baselineInteractions": len(base_interactions),
            "actualInteractions": len(act_interactions),
            "matchedCount": matched_count,
            "driftedCount": drifted_count,
            "missingCount": missing_count,
            "extraCount": extra_count,
            "totalDiffs": total_diffs,
        },
        "entries": entries,
    }


def _summarize_value(value: Any, max_len: int = 140) -> str:
    raw = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    if len(raw) <= max_len:
        return raw
    return f"{raw[: max_len - 3]}..."


def _escape_markdown_cell(text: str) -> str:
    escaped = (
        text.replace("\r\n", " ")
        .replace("\n", " ")
        .replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("`", "'")
    )
    return f"`{escaped}`"


def format_cassette_diff_pretty(report: dict[str, Any]) -> str:
    verdict = "DRIFT DETECTED" if report["hasDrift"] else "CLEAN"
    summary = report["summary"]
    base_meta = report["baseline"]
    act_meta = report["actual"]
    lines = [
        f"evalvcr diff: {verdict}",
        f"Baseline: {base_meta['name']} ({base_meta['language']} {base_meta['sdkVersion']}, {base_meta['interactions']} interactions)",
        f"Actual:   {act_meta['name']} ({act_meta['language']} {act_meta['sdkVersion']}, {act_meta['interactions']} interactions)",
        f"Summary:  matched={summary['matchedCount']} | drifted={summary['driftedCount']} | missing={summary['missingCount']} | extra={summary['extraCount']} | diffs={summary['totalDiffs']}",
    ]

    if report.get("ignoreResponse"):
        lines.append("Scope:    request envelopes & fingerprints only (--ignore-response)")

    for entry in report["entries"]:
        if entry["status"] == "match":
            lines.append(
                f"  [MATCH]   #{entry['seq']} [{entry.get('expectedKind')}] {entry.get('expectedTarget')}"
            )
            continue
        kind = entry.get("actualKind") or entry.get("expectedKind") or "unknown"
        target = entry.get("actualTarget") or entry.get("expectedTarget") or ""
        lines.append(
            f"  #{entry['seq']} [{entry['status'].upper()}] {kind} -> {target}"
        )
        exp_fp = entry.get("expectedFingerprint")
        act_fp = entry.get("actualFingerprint")
        if exp_fp and act_fp and exp_fp != act_fp:
            lines.append(f"    fp: {exp_fp[:12]} -> {act_fp[:12]}")
        for diff in entry["diffs"]:
            lines.append(f"    path: {diff['path']}")
            lines.append(f"      - expected: {_summarize_value(diff['expected'])}")
            lines.append(f"      + actual:   {_summarize_value(diff['actual'])}")

    return "\n".join(lines) + "\n"


def format_cassette_diff_markdown(report: dict[str, Any]) -> str:
    badge = "DRIFT DETECTED" if report["hasDrift"] else "CLEAN"
    summary = report["summary"]
    base_meta = report["baseline"]
    act_meta = report["actual"]
    lines = [
        f"## evalvcr Cassette Diff: {badge}",
        "",
        f"- **Baseline:** `{base_meta['name']}` ({base_meta['language']} {base_meta['sdkVersion']}, {base_meta['interactions']} interactions)",
        f"- **Actual:** `{act_meta['name']}` ({act_meta['language']} {act_meta['sdkVersion']}, {act_meta['interactions']} interactions)",
        f"- **Summary:** {summary['matchedCount']} matched · {summary['driftedCount']} drifted · {summary['missingCount']} missing · {summary['extraCount']} extra ({summary['totalDiffs']} field diff(s))",
    ]

    if report.get("ignoreResponse"):
        lines.append("- **Mode:** Request envelopes & fingerprints only (`--ignore-response`)")

    changed_entries = [e for e in report["entries"] if e["status"] != "match"]
    if not changed_entries:
        lines.extend(["", "All recorded interactions match with zero drift."])
        return "\n".join(lines) + "\n"

    lines.extend(
        [
            "",
            "| Seq | Status | Kind | Target | Field | Expected | Actual |",
            "| ---: | :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for entry in changed_entries:
        kind = entry.get("actualKind") or entry.get("expectedKind") or "unknown"
        target = entry.get("actualTarget") or entry.get("expectedTarget") or ""
        for diff in entry["diffs"]:
            lines.append(
                f"| {entry['seq']} | {entry['status'].upper()} | {_escape_markdown_cell(kind)} | {_escape_markdown_cell(target)} | {_escape_markdown_cell(diff['path'])} | {_escape_markdown_cell(_summarize_value(diff['expected'], 96))} | {_escape_markdown_cell(_summarize_value(diff['actual'], 96))} |"
            )

    return "\n".join(lines) + "\n"


def format_cassette_diff(report: dict[str, Any], fmt: str = "pretty") -> str:
    if fmt == "json":
        return json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if fmt == "markdown":
        return format_cassette_diff_markdown(report)
    return format_cassette_diff_pretty(report)
