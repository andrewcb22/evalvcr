# python/evalvcr/src/evalvcr/report.py
# language: Python >= 3.10 | zero external deps | Report v1, SARIF 2.1.0, Markdown, and pretty formatters

from __future__ import annotations

import hashlib
import json
import ntpath
import re
import platform
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from evalvcr._version import __version__

from evalvcr.scrub import scrub_text

SARIF_SCHEMA_URL = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
)


def _utc_now_iso() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def _round4(value: float) -> float:
    return round(value, 4)


def _severity_breaches_fail_on(
    findings_by_severity: dict[str, int],
    fail_on: str,
) -> bool:
    if fail_on == "off":
        return False
    if fail_on == "warning":
        return (
            findings_by_severity.get("error", 0) > 0
            or findings_by_severity.get("warning", 0) > 0
        )
    # default: "error"
    return findings_by_severity.get("error", 0) > 0


def build_report(
    *,
    suites: list[dict[str, Any]],
    mode: str = "replay",
    threshold: float = 0.7,
    fail_on: str = "error",
    duration_ms: float = 0.0,
    run_id: str | None = None,
    git_sha: str | None = None,
    branch: str | None = None,
    has_unhandled_exception: bool | None = None,
    has_cassette_failure: bool | None = None,
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    findings_by_severity = {"error": 0, "warning": 0, "info": 0}

    suites_total = len(suites)
    suites_passed = 0
    cases_total = 0
    cases_passed = 0
    cases_failed = 0
    trials_total = 0
    total_tokens = 0
    total_cost_usd = 0.0
    total_suite_duration_ms = 0.0
    case_score_sum = 0.0
    has_trial_error = False

    for suite in suites:
        if suite.get("passed"):
            suites_passed += 1
        total_suite_duration_ms += float(suite.get("durationMs", 0.0))

        for case in suite.get("cases", []):
            cases_total += 1
            case_score_sum += float(case.get("averageScore", 0.0))
            if case.get("passed"):
                cases_passed += 1
            else:
                cases_failed += 1

            for trial in case.get("trials", []):
                trials_total += 1
                if trial.get("error"):
                    has_trial_error = True
                usage = trial.get("usage")
                if isinstance(usage, dict):
                    total_tokens += int(usage.get("totalTokens", 0))
                    total_cost_usd += float(usage.get("costUsd", 0.0))

                for score_entry in trial.get("scores", []):
                    for finding in score_entry.get("findings") or []:
                        clean = dict(finding)
                        if "evidence" in clean and isinstance(clean["evidence"], str):
                            clean["evidence"] = scrub_text(clean["evidence"])
                        if "file" not in clean and suite.get("file"):
                            clean["file"] = suite["file"]
                        if "suite" not in clean and suite.get("name"):
                            clean["suite"] = suite["name"]
                        if "caseName" not in clean and case.get("name"):
                            clean["caseName"] = case["name"]
                        sev = clean.get("severity", "info")
                        if sev in findings_by_severity:
                            findings_by_severity[sev] += 1
                        findings.append(clean)

    average_score = _round4(case_score_sum / cases_total) if cases_total > 0 else 1.0
    pass_rate = _round4(cases_passed / cases_total) if cases_total > 0 else 1.0

    breached_fail_on = _severity_breaches_fail_on(findings_by_severity, fail_on)
    all_suites_passed = suites_passed == suites_total
    unhandled = (
        has_unhandled_exception
        if has_unhandled_exception is not None
        else has_trial_error
    )
    cassette_fail = bool(has_cassette_failure)

    if unhandled:
        status = "error"
        exit_code = 1
    elif cassette_fail or not all_suites_passed or breached_fail_on:
        status = "failed"
        exit_code = 1
    else:
        status = "passed"
        exit_code = 0

    runtime: dict[str, Any] = {
        "language": "python",
        "version": platform.python_version(),
    }
    if git_sha:
        runtime["gitSha"] = git_sha
    if branch:
        runtime["branch"] = branch

    return {
        "schemaVersion": "evalvcr.report.v1",
        "runId": run_id or str(uuid.uuid4()),
        "createdAt": _utc_now_iso(),
        "durationMs": round(duration_ms, 2),
        "mode": mode,
        "runtime": runtime,
        "threshold": threshold,
        "status": status,
        "exitCode": exit_code,
        "summary": {
            "suitesTotal": suites_total,
            "suitesPassed": suites_passed,
            "casesTotal": cases_total,
            "casesPassed": cases_passed,
            "casesFailed": cases_failed,
            "trialsTotal": trials_total,
            "averageScore": average_score,
            "passRate": pass_rate,
            "totalDurationMs": round(total_suite_duration_ms, 2),
            "totalTokens": total_tokens,
            "totalCostUsd": round(total_cost_usd, 6),
            "findingsCount": len(findings),
            "findingsBySeverity": findings_by_severity,
        },
        "suites": suites,
        "findings": findings,
    }


def _map_sarif_level(severity: str) -> str:
    if severity == "error":
        return "error"
    if severity == "warning":
        return "warning"
    return "note"


def _sarif_security_severity(severity: str) -> str:
    if severity == "error":
        return "8.0"
    if severity == "warning":
        return "5.0"
    return "2.0"


def _stable_rule_text(rule_id: str) -> str:
    return f"evalvcr: {rule_id.removeprefix('evalvcr/')}"


def _primary_location_line_hash(
    rule_id: str, uri: str, suite: str, case_name: str, message: str
) -> str:
    payload = f"{rule_id}\0{uri}\0{suite}\0{case_name}\0{message}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:32]


def _sarif_artifact_uri(raw: Any) -> str:
    fallback = "evalvcr.report.json"
    if not isinstance(raw, str):
        return fallback
    if any(ord(ch) < 32 or 127 <= ord(ch) <= 159 for ch in raw):
        return fallback
    text = raw.strip()
    if not text or text.startswith(("\\\\", "//")):
        return fallback
    is_windows = platform.system() == "Windows"
    if is_windows and text[:1] in ("/", "\\"):
        return fallback
    drive, tail = ntpath.splitdrive(text)
    if drive:
        if not tail.startswith(("/", "\\")) or not is_windows or not Path(text).is_absolute():
            return fallback
    else:
        if not is_windows and text.startswith("\\"):
            return fallback
        if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", text):
            return fallback
    normalized = text.replace("\\", "/")
    if ".." in normalized.split("/"):
        return fallback
    path = Path(text)
    if path.is_absolute():
        try:
            normalized = path.resolve().relative_to(Path.cwd().resolve()).as_posix()
        except (ValueError, OSError, RuntimeError):
            return fallback
    if normalized.startswith("/") or re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", normalized):
        return fallback
    if ".." in normalized.split("/"):
        return fallback
    parts = [part for part in normalized.split("/") if part and part != "."]
    result = "/".join(parts)
    if not result or re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", result):
        return fallback
    return result


def to_sarif(report: dict[str, Any]) -> dict[str, Any]:
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in report.get("findings", []):
        rule_id = str(finding.get("ruleId", "evalvcr/finding"))
        severity = str(finding.get("severity", "warning"))
        level = _map_sarif_level(severity)

        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": _stable_rule_text(rule_id)},
                "help": {"text": str(finding.get("remediation", ""))},
                "defaultConfiguration": {"level": level},
                "properties": {
                    "tags": ["security"],
                    "security-severity": _sarif_security_severity(severity),
                },
            }

        elif {"note": 0, "warning": 1, "error": 2}[level] > {"note": 0, "warning": 1, "error": 2}[rules_by_id[rule_id]["defaultConfiguration"]["level"]]:
            rules_by_id[rule_id]["defaultConfiguration"]["level"] = level
            rules_by_id[rule_id]["properties"]["security-severity"] = _sarif_security_severity(severity)
            rules_by_id[rule_id]["help"]["text"] = str(finding.get("remediation", ""))

        raw_file = finding.get("file")
        uri = _sarif_artifact_uri(raw_file)
        raw_message = str(finding.get("message") or "Finding detected")
        msg_text = raw_message
        if finding.get("evidence"):
            msg_text = f"{msg_text} (evidence: {finding['evidence']})"

        results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": msg_text},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": 1},
                        }
                    }
                ],
                "partialFingerprints": {
                    "primaryLocationLineHash": _primary_location_line_hash(
                        rule_id,
                        uri,
                        str(finding.get("suite") or ""),
                        str(finding.get("caseName") or ""),
                        raw_message,
                    )
                },
            }
        )
        props: dict[str, str] = {}
        if finding.get("suite"):
            props["suite"] = str(finding["suite"])
        if finding.get("caseName"):
            props["caseName"] = str(finding["caseName"])
        if props:
            results[-1]["properties"] = props

    return {
        "$schema": SARIF_SCHEMA_URL,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "evalvcr",
                        "version": __version__,
                        "informationUri": "https://github.com/evalvcr/evalvcr",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def to_markdown(report: dict[str, Any]) -> str:
    summary = report.get("summary", {})
    status = str(report.get("status", "unknown")).upper()
    lines = [
        f"## evalvcr Report (`{status}`)",
        "",
        f"- **Run ID:** `{report.get('runId', '')}`",
        f"- **Mode:** `{report.get('mode', '')}` | **Threshold:** `{report.get('threshold', 0)}`",
        f"- **Suites:** {summary.get('suitesPassed', 0)}/{summary.get('suitesTotal', 0)} passed",
        f"- **Cases:** {summary.get('casesPassed', 0)}/{summary.get('casesTotal', 0)} passed (`passRate={summary.get('passRate', 0)}`)",
        f"- **Average Score:** `{summary.get('averageScore', 0)}` | **Findings:** `{summary.get('findingsCount', 0)}`",
        "",
        "| Suite | Passed | Avg Score | Cases | Duration (ms) |",
        "| :--- | :---: | :---: | :---: | :---: |",
    ]
    for suite in report.get("suites", []):
        passed_mark = "PASS" if suite.get("passed") else "FAIL"
        lines.append(
            f"| {suite.get('name', '')} | {passed_mark} | "
            f"{suite.get('averageScore', 0)} | {len(suite.get('cases', []))} | "
            f"{suite.get('durationMs', 0)} |"
        )

    findings = report.get("findings", [])
    if findings:
        lines.extend(["", "### Findings", ""])
        for f in findings:
            lines.append(
                f"- **[{f.get('severity', 'info').upper()}] `{f.get('ruleId', '')}`**: "
                f"{f.get('message', '')} — _{f.get('remediation', '')}_"
            )

    return "\n".join(lines) + "\n"


def format_pretty(report_or_cassette: dict[str, Any]) -> str:
    schema = report_or_cassette.get("schemaVersion")
    if schema == "evalvcr.cassette.v1":
        scrubbing = report_or_cassette.get("scrubbing", {})
        interactions = report_or_cassette.get("interactions", [])
        lines = [
            f"Cassette: {report_or_cassette.get('name', '')} ({report_or_cassette.get('id', '')})",
            f"Schema:   {schema}",
            f"Runtime:  {report_or_cassette.get('runtime', {}).get('language', '')} "
            f"({report_or_cassette.get('runtime', {}).get('sdkVersion', '')})",
            f"Scrubbed: enabled={scrubbing.get('enabled')} redacted={scrubbing.get('redactedCount', 0)} "
            f"rules={','.join(scrubbing.get('rulesApplied', [])) or 'none'}",
            f"Interactions ({len(interactions)}):",
        ]
        for item in interactions:
            req = item.get("request", {})
            lines.append(
                f"  [{item.get('seq')}] {item.get('kind')} ({item.get('provider')}) "
                f"-> {req.get('target', '')} [{str(item.get('fingerprint', ''))[:12]}]"
            )
        return "\n".join(lines) + "\n"

    summary = report_or_cassette.get("summary", {})
    lines = [
        f"evalvcr Report [{str(report_or_cassette.get('status', '')).upper()}]",
        f"  Run ID:        {report_or_cassette.get('runId', '')}",
        f"  Mode:          {report_or_cassette.get('mode', '')}",
        f"  Suites:        {summary.get('suitesPassed', 0)}/{summary.get('suitesTotal', 0)} passed",
        f"  Cases:         {summary.get('casesPassed', 0)}/{summary.get('casesTotal', 0)} passed",
        f"  Average Score: {summary.get('averageScore', 0)} (threshold {report_or_cassette.get('threshold', 0)})",
        f"  Findings:      {summary.get('findingsCount', 0)}",
    ]
    for suite in report_or_cassette.get("suites", []):
        mark = "PASS" if suite.get("passed") else "FAIL"
        lines.append(
            f"  - [{mark}] {suite.get('name', '')}: score={suite.get('averageScore', 0)} "
            f"({len(suite.get('cases', []))} case(s))"
        )
        for case in suite.get("cases", []):
            cmark = "PASS" if case.get("passed") else "FAIL"
            lines.append(
                f"      * [{cmark}] {case.get('name', '')}: score={case.get('averageScore', 0)}"
            )
            if case.get("passed"):
                continue
            seen_error = False
            for trial in case.get("trials", []):
                for score_entry in trial.get("scores") or []:
                    scorer_name = score_entry.get("name", "scorer")
                    lines.append(
                        f"          - {scorer_name}: {score_entry.get('score', 0)}"
                    )
                if trial.get("error") and not seen_error:
                    summary = scrub_text(str(trial["error"])).replace("\n", " ")
                    if len(summary) > 180:
                        summary = summary[:177] + "..."
                    lines.append(f"          error: {summary}")
                    seen_error = True
    return "\n".join(lines) + "\n"


def to_json_pretty(data: dict[str, Any]) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"
