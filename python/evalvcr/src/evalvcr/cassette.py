# python/evalvcr/src/evalvcr/cassette.py
# language: Python >= 3.10 | zero external deps | JCS canonical JSON, SHA-256 fingerprint, VCR engine

from __future__ import annotations

import copy
import hashlib
import inspect
import json
import math
import os
import platform
import re
import tempfile
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from evalvcr._version import __version__
from evalvcr.scrub import scrub_value, scrub_value_detailed

VALID_INTERACTION_KINDS: frozenset[str] = frozenset(
    {
        "llm.chat",
        "llm.responses",
        "mcp.stdio",
        "mcp.http",
        "http.fetch",
        "agent.turn",
    }
)

VALID_MODES: frozenset[str] = frozenset({"record", "replay", "auto", "strict"})

VALID_REPORT_STATUSES: frozenset[str] = frozenset({"passed", "failed", "error"})

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$", re.ASCII)
_SANITIZE_RE = re.compile(r"[^a-z0-9._-]+", re.ASCII)
_MISSING = object()


class InvalidCassetteError(ValueError):
    """Raised when a cassette file fails JSON or schema validation."""


def _walk_non_finite(value: Any, path: str, errors: list[str]) -> None:
    if isinstance(value, float) and not math.isfinite(value):
        errors.append(f"{path} must be a finite number")
        return
    if isinstance(value, list):
        for idx, item in enumerate(value):
            _walk_non_finite(item, f"{path}[{idx}]", errors)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            next_path = f"{path}.{key}" if path else str(key)
            _walk_non_finite(item, next_path, errors)


def _format_miss_diff(diff: dict[str, Any]) -> str:
    path = diff.get("path") or "<root>"
    expected = json.dumps(diff.get("expected"), ensure_ascii=False)
    actual = json.dumps(diff.get("actual"), ensure_ascii=False)
    if len(expected) > 80:
        expected = expected[:77] + "..."
    if len(actual) > 80:
        actual = actual[:77] + "..."
    return f"{path}: expected={expected} actual={actual}"


class CassetteMissError(RuntimeError):
    def __init__(
        self,
        *,
        cassette_name: str,
        kind: str,
        provider: str,
        target: str,
        fingerprint: str,
        diffs: list[dict[str, Any]] | None = None,
        message: str | None = None,
    ) -> None:
        self.diffs = list(diffs or [])
        diff_summary = "; ".join(_format_miss_diff(d) for d in self.diffs[:3])
        msg = message or (
            f'Cassette miss in "{cassette_name}" for {kind} ({provider}) '
            f'target "{target}" [fingerprint={fingerprint}]'
        )
        if diff_summary and (message is None or diff_summary not in msg):
            msg = f"{msg}: {diff_summary}"
        super().__init__(msg)
        self.cassette_name = cassette_name
        self.kind = kind
        self.provider = provider
        self.target = target
        self.fingerprint = fingerprint


class CassetteDriftError(RuntimeError):
    def __init__(
        self,
        *,
        cassette_name: str,
        seq: int,
        diffs: list[dict[str, Any]],
        message: str | None = None,
    ) -> None:
        summary = "; ".join(
            f"{d['path']}: expected={json.dumps(d.get('expected'))} actual={json.dumps(d.get('actual'))}"
            for d in diffs[:5]
        )
        msg = message or (
            f'Cassette strict drift in "{cassette_name}" at seq={seq}: {summary}'
        )
        super().__init__(msg)
        self.cassette_name = cassette_name
        self.seq = seq
        self.diffs = diffs


@dataclass
class ValidationResult:
    valid: bool
    errors: list[str]
    data: dict[str, Any] | None = None


def _utc_now_iso() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def _normalize_canonical(value: Any, ancestors: set[int] | None = None) -> Any:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            return None
        if not value and math.copysign(1.0, value) < 0:
            return 0
        return value
    if isinstance(value, datetime):
        dt = value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace(
            "+00:00", "Z"
        )
    if isinstance(value, (list, tuple, dict)):
        if ancestors is None:
            ancestors = set()
        identity = id(value)
        if identity in ancestors:
            return "[CIRCULAR]"
        ancestors.add(identity)
        try:
            if isinstance(value, (list, tuple)):
                return [_normalize_canonical(item, ancestors) for item in value]
            raw_by_str = {str(k): v for k, v in value.items()}
            return {k: _normalize_canonical(raw_by_str[k], ancestors)
                    for k in sorted(raw_by_str, key=lambda k: k.encode("utf-16-be"))}
        finally:
            ancestors.remove(identity)
    return None


def Object_is_neg_zero(value: float) -> bool:
    return not value and math.copysign(1.0, value) < 0


def _es_shortest_digits(abs_value: float) -> tuple[str, int]:
    raw = repr(abs_value).lower()
    if "e" in raw:
        mantissa, exponent_text = raw.split("e", 1)
        exponent = int(exponent_text)
        if "." in mantissa:
            whole, frac = mantissa.split(".", 1)
        else:
            whole, frac = mantissa, ""
        digits = f"{whole}{frac}".replace("-", "").lstrip("0") or "0"
        exp = exponent - len(frac) if frac else exponent
        return digits, exp
    if "." in raw:
        whole, frac = raw.split(".", 1)
    else:
        whole, frac = raw, ""
    if whole.lstrip("0"):
        digits = f"{whole.lstrip('0')}{frac}".rstrip("0") or "0"
        exp = -len(digits) + len(whole.lstrip("0"))
        return digits, exp
    stripped = frac.lstrip("0").rstrip("0") or "0"
    exp = -(len(frac) - len(frac.lstrip("0")) + len(stripped))
    return stripped, exp


def _json_stringify_float(value: float) -> str:
    """RFC 8785 / ECMAScript JSON.stringify shortest round-trip."""
    if not math.isfinite(value) or not value:
        return "0"
    sign = "-" if math.copysign(1.0, value) < 0 else ""
    digits, exp = _es_shortest_digits(abs(value))
    n = len(digits)
    k = n + exp
    if 1 <= k <= 21:
        if k <= n:
            body = digits[:k] + ("." + digits[k:] if k < n else "")
        else:
            body = digits + ("0" * (k - n))
        return sign + body
    if -6 < k <= 0:
        return sign + "0." + ("0" * -k) + digits
    mantissa = digits[0] + ("." + digits[1:] if n > 1 else "")
    return f"{sign}{mantissa}e{k - 1:+d}"


class _CanonicalEncoder(json.JSONEncoder):
    def iterencode(self, o: Any, _one_shot: bool = False) -> Any:
        return super().iterencode(o, _one_shot)

    def encode(self, o: Any) -> str:
        return _encode_canonical(o)


def _encode_canonical(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    if isinstance(value, float):
        return _json_stringify_float(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return "[" + ",".join(_encode_canonical(item) for item in value) + "]"
    if isinstance(value, dict):
        parts = [
            _encode_canonical(str(key)) + ":" + _encode_canonical(item)
            for key, item in value.items()
        ]
        return "{" + ",".join(parts) + "}"
    return "null"


def canonical_json(value: Any) -> str:
    return _encode_canonical(_normalize_canonical(value))


def build_fingerprint_envelope(
    kind: str,
    provider: str,
    request: dict[str, Any],
) -> dict[str, Any]:
    scrubbed_req = scrub_value(request)
    method_val = scrubbed_req.get("method")
    body_val = scrubbed_req.get("body")
    mcp_val = scrubbed_req.get("mcp")
    sdk_val = scrubbed_req.get("sdk")

    return {
        "kind": kind,
        "provider": provider,
        "method": method_val if method_val is not None else "",
        "target": scrubbed_req["target"],
        "body": body_val if body_val is not None else None,
        "mcp": (
            {
                "jsonrpc": "2.0",
                "method": mcp_val["method"],
                "params": mcp_val["params"] if mcp_val.get("params") is not None else None,
                "transport": mcp_val["transport"],
            }
            if mcp_val is not None
            else None
        ),
        "sdk": (
            {
                "adapter": sdk_val["adapter"],
                "model": sdk_val["model"] if sdk_val.get("model") is not None else None,
                "operation": (
                    sdk_val["operation"] if sdk_val.get("operation") is not None else None
                ),
            }
            if sdk_val is not None
            else None
        ),
    }


def compute_fingerprint(
    kind: str,
    provider: str,
    request: dict[str, Any],
) -> str:
    envelope = build_fingerprint_envelope(kind, provider, request)
    serialized = canonical_json(envelope)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def fingerprint_from_scrubbed(
    kind: str,
    provider: str,
    scrubbed_request: dict[str, Any],
) -> str:
    """SHA-256 of an already-scrubbed request. Must match ``compute_fingerprint``."""
    method_val = scrubbed_request.get("method")
    body_val = scrubbed_request.get("body")
    mcp_val = scrubbed_request.get("mcp")
    sdk_val = scrubbed_request.get("sdk")
    envelope = {
        "kind": kind,
        "provider": provider,
        "method": method_val if method_val is not None else "",
        "target": scrubbed_request["target"],
        "body": body_val if body_val is not None else None,
        "mcp": (
            {
                "jsonrpc": "2.0",
                "method": mcp_val["method"],
                "params": mcp_val["params"] if mcp_val.get("params") is not None else None,
                "transport": mcp_val["transport"],
            }
            if mcp_val is not None
            else None
        ),
        "sdk": (
            {
                "adapter": sdk_val["adapter"],
                "model": sdk_val["model"] if sdk_val.get("model") is not None else None,
                "operation": (
                    sdk_val["operation"] if sdk_val.get("operation") is not None else None
                ),
            }
            if sdk_val is not None
            else None
        ),
    }
    return hashlib.sha256(canonical_json(envelope).encode("utf-8")).hexdigest()


def sanitize_cassette_name(name: str) -> str:
    cleaned = _SANITIZE_RE.sub("-", name.strip().lower()).strip("-")
    return cleaned or "default"


def _diff_side(value: Any, ancestors: dict[int, int]) -> Any:
    """Recursively replace ancestor cycles with [CIRCULAR] while keeping other values."""
    if not isinstance(value, (list, tuple, dict)):
        return value
    identity = id(value)
    if identity in ancestors:
        return "[CIRCULAR]"
    ancestors[identity] = len(ancestors)
    try:
        if isinstance(value, list):
            return [_diff_side(item, ancestors) for item in value]
        if isinstance(value, tuple):
            return tuple(_diff_side(item, ancestors) for item in value)
        return {k: _diff_side(v, ancestors) for k, v in value.items()}
    finally:
        ancestors.pop(identity, None)


def diff_values(expected: Any, actual: Any, path: str = "") -> list[dict[str, Any]]:
    return _compare_diff_values(expected, actual, path, {}, {}, 0)


def _compare_diff_values(
    expected: Any,
    actual: Any,
    path: str,
    exp_ancestors: dict[int, int],
    act_ancestors: dict[int, int],
    depth: int,
) -> list[dict[str, Any]]:
    exp_depth = (
        exp_ancestors.get(id(expected))
        if isinstance(expected, (list, tuple, dict))
        else None
    )
    act_depth = (
        act_ancestors.get(id(actual))
        if isinstance(actual, (list, tuple, dict))
        else None
    )
    if exp_depth is not None or act_depth is not None:
        if exp_depth is not None and act_depth is not None and exp_depth == act_depth:
            return []
        safe_exp = "[CIRCULAR]" if exp_depth is not None else _diff_side(expected, exp_ancestors)
        safe_act = "[CIRCULAR]" if act_depth is not None else _diff_side(actual, act_ancestors)
        return [{"path": path or "<root>", "expected": safe_exp, "actual": safe_act}]

    if isinstance(expected, (list, tuple)) and isinstance(actual, (list, tuple)):
        diffs: list[dict[str, Any]] = []
        max_len = max(len(expected), len(actual))
        if len(expected) != len(actual):
            diffs.append(
                {
                    "path": f"{path}.length",
                    "expected": len(expected),
                    "actual": len(actual),
                }
            )
        exp_ancestors[id(expected)] = depth
        act_ancestors[id(actual)] = depth
        try:
            for idx in range(max_len):
                child = f"{path}[{idx}]"
                if idx >= len(expected):
                    diffs.append(
                        {
                            "path": child,
                            "expected": None,
                            "actual": _diff_side(actual[idx], act_ancestors),
                        }
                    )
                elif idx >= len(actual):
                    diffs.append(
                        {
                            "path": child,
                            "expected": _diff_side(expected[idx], exp_ancestors),
                            "actual": None,
                        }
                    )
                else:
                    diffs.extend(
                        _compare_diff_values(
                            expected[idx], actual[idx], child, exp_ancestors, act_ancestors, depth + 1
                        )
                    )
        finally:
            exp_ancestors.pop(id(expected), None)
            act_ancestors.pop(id(actual), None)
        return diffs

    if isinstance(expected, dict) and isinstance(actual, dict):
        diffs = []
        exp_by_str = {str(k): v for k, v in expected.items()}
        act_by_str = {str(k): v for k, v in actual.items()}
        keys = sorted(
            set(exp_by_str.keys()) | set(act_by_str.keys()),
            key=lambda key: key.encode("utf-16-be"),
        )
        exp_ancestors[id(expected)] = depth
        act_ancestors[id(actual)] = depth
        try:
            for key in keys:
                next_path = f"{path}.{key}" if path else key
                exp_has = key in exp_by_str
                act_has = key in act_by_str
                if not exp_has:
                    diffs.append(
                        {
                            "path": next_path,
                            "expected": None,
                            "actual": _diff_side(act_by_str[key], act_ancestors),
                        }
                    )
                elif not act_has:
                    diffs.append(
                        {
                            "path": next_path,
                            "expected": _diff_side(exp_by_str[key], exp_ancestors),
                            "actual": None,
                        }
                    )
                else:
                    diffs.extend(
                        _compare_diff_values(
                            exp_by_str[key], act_by_str[key], next_path, exp_ancestors, act_ancestors, depth + 1
                        )
                    )
        finally:
            exp_ancestors.pop(id(expected), None)
            act_ancestors.pop(id(actual), None)
        return diffs

    if (
        expected is not _MISSING
        and actual is not _MISSING
        and canonical_json(expected) == canonical_json(actual)
    ):
        return []

    return [
        {
            "path": path or "<root>",
            "expected": None if expected is _MISSING else _diff_side(expected, exp_ancestors),
            "actual": None if actual is _MISSING else _diff_side(actual, act_ancestors),
        }
    ]


def validate_cassette_v1(data: Any) -> ValidationResult:
    errors: list[str] = []
    if not isinstance(data, dict):
        return ValidationResult(valid=False, errors=["Cassette must be a JSON object"])

    if data.get("schemaVersion") != "evalvcr.cassette.v1":
        errors.append('schemaVersion must equal "evalvcr.cassette.v1"')
    if not isinstance(data.get("id"), str) or not data["id"]:
        errors.append("id must be a non-empty string")
    if not isinstance(data.get("name"), str) or not data["name"]:
        errors.append("name must be a non-empty string")
    if not isinstance(data.get("createdAt"), str):
        errors.append("createdAt must be an ISO-8601 string")
    if not isinstance(data.get("updatedAt"), str):
        errors.append("updatedAt must be an ISO-8601 string")

    runtime = data.get("runtime")
    if not isinstance(runtime, dict):
        errors.append("runtime must be an object")
    else:
        if runtime.get("language") not in ("typescript", "python"):
            errors.append('runtime.language must be "typescript" or "python"')
        if not isinstance(runtime.get("sdkVersion"), str):
            errors.append("runtime.sdkVersion must be a string")

    scrubbing = data.get("scrubbing")
    if not isinstance(scrubbing, dict):
        errors.append("scrubbing must be an object")
    else:
        if not isinstance(scrubbing.get("enabled"), bool):
            errors.append("scrubbing.enabled must be a boolean")
        redacted_count = scrubbing.get("redactedCount")
        if isinstance(redacted_count, bool) or not isinstance(redacted_count, (int, float)):
            errors.append("scrubbing.redactedCount must be a number")
        if not isinstance(scrubbing.get("rulesApplied"), list):
            errors.append("scrubbing.rulesApplied must be an array")

    interactions = data.get("interactions")
    if not isinstance(interactions, list):
        errors.append("interactions must be an array")
    else:
        for idx, item in enumerate(interactions):
            prefix = f"interactions[{idx}]"
            if not isinstance(item, dict):
                errors.append(f"{prefix} must be an object")
                continue
            seq = item.get("seq")
            if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
                errors.append(f"{prefix}.seq must be a non-negative integer")
            kind = item.get("kind")
            if not isinstance(kind, str) or kind not in VALID_INTERACTION_KINDS:
                errors.append(f"{prefix}.kind is invalid")
            provider = item.get("provider")
            if not isinstance(provider, str) or not provider:
                errors.append(f"{prefix}.provider must be a non-empty string")
            fp = item.get("fingerprint")
            if not isinstance(fp, str) or not _HEX64_RE.match(fp):
                errors.append(f"{prefix}.fingerprint must be a 64-char lowercase hex SHA-256")
            if not isinstance(item.get("timestamp"), str):
                errors.append(f"{prefix}.timestamp must be a string")
            dur = item.get("durationMs")
            if isinstance(dur, bool) or not isinstance(dur, (int, float)) or dur < 0:
                errors.append(f"{prefix}.durationMs must be a non-negative number")
            req = item.get("request")
            if not isinstance(req, dict) or not isinstance(req.get("target"), str):
                errors.append(f"{prefix}.request.target must be a string")
            if not isinstance(item.get("response"), dict):
                errors.append(f"{prefix}.response must be an object")

    if errors:
        return ValidationResult(valid=False, errors=errors)
    _walk_non_finite(data, "", errors)
    if errors:
        return ValidationResult(valid=False, errors=errors)
    return ValidationResult(valid=True, errors=[], data=data)


def validate_report_v1(data: Any) -> ValidationResult:
    errors: list[str] = []
    if not isinstance(data, dict):
        return ValidationResult(valid=False, errors=["Report must be a JSON object"])

    if data.get("schemaVersion") != "evalvcr.report.v1":
        errors.append('schemaVersion must equal "evalvcr.report.v1"')
    if not isinstance(data.get("runId"), str) or not data["runId"]:
        errors.append("runId must be a non-empty string")
    if not isinstance(data.get("createdAt"), str):
        errors.append("createdAt must be an ISO-8601 string")
    dur = data.get("durationMs")
    if isinstance(dur, bool) or not isinstance(dur, (int, float)) or dur < 0:
        errors.append("durationMs must be a non-negative number")
    if data.get("mode") not in VALID_MODES:
        errors.append("mode must be one of record|replay|auto|strict")

    runtime = data.get("runtime")
    if not isinstance(runtime, dict):
        errors.append("runtime must be an object")
    else:
        if runtime.get("language") not in ("typescript", "python"):
            errors.append('runtime.language must be "typescript" or "python"')
        if not isinstance(runtime.get("version"), str):
            errors.append("runtime.version must be a string")

    thresh = data.get("threshold")
    if isinstance(thresh, bool) or not isinstance(thresh, (int, float)):
        errors.append("threshold must be a number")
    if data.get("status") not in VALID_REPORT_STATUSES:
        errors.append('status must be "passed", "failed", or "error"')
    if data.get("exitCode") not in (0, 1, 2) or isinstance(data.get("exitCode"), bool):
        errors.append("exitCode must be 0, 1, or 2")

    summary = data.get("summary")
    if not isinstance(summary, dict):
        errors.append("summary must be an object")
    else:
        required_nums = (
            "suitesTotal",
            "suitesPassed",
            "casesTotal",
            "casesPassed",
            "casesFailed",
            "trialsTotal",
            "averageScore",
            "passRate",
            "totalDurationMs",
            "totalTokens",
            "totalCostUsd",
            "findingsCount",
        )
        for key in required_nums:
            val = summary.get(key)
            if isinstance(val, bool) or not isinstance(val, (int, float)):
                errors.append(f"summary.{key} must be a number")
        if not isinstance(summary.get("findingsBySeverity"), dict):
            errors.append("summary.findingsBySeverity must be an object")

    if not isinstance(data.get("suites"), list):
        errors.append("suites must be an array")
    if not isinstance(data.get("findings"), list):
        errors.append("findings must be an array")

    if errors:
        return ValidationResult(valid=False, errors=errors)
    _walk_non_finite(data, "", errors)
    if errors:
        return ValidationResult(valid=False, errors=errors)
    return ValidationResult(valid=True, errors=[], data=data)


class CassetteVCR:
    """Deterministic VCR cassette engine supporting record, replay, auto, and strict modes."""

    def __init__(
        self,
        name: str,
        *,
        cassette_path: str | Path | None = None,
        cassette_dir: str | Path = ".evalvcr/cassettes",
        mode: str = "replay",
        scrub: bool = True,
        allow_fallback_match: bool = False,
        save_on_error: bool = False,
        sdk_version: str = __version__,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        if mode not in VALID_MODES:
            raise ValueError(f"Invalid VCR mode: {mode!r}")
        self.name = name
        self.mode = mode
        self.scrub_enabled = scrub
        self.allow_fallback_match = allow_fallback_match
        self.save_on_error = save_on_error
        self.sdk_version = sdk_version
        self.metadata = metadata

        if cassette_path is not None:
            raw_path = str(cassette_path)
            if "\x00" in raw_path:
                raise ValueError("Cassette path must not contain null bytes")
            self.cassette_path = Path(raw_path).resolve()
        else:
            base_dir = Path(cassette_dir).resolve()
            safe_stem = sanitize_cassette_name(name)
            candidate = (base_dir / f"{safe_stem}.evalvcr.json").resolve()
            if not candidate.is_relative_to(base_dir):
                raise ValueError(
                    f"Resolved cassette path escapes cassette directory: {name!r}"
                )
            self.cassette_path = candidate

        self._file_existed_on_load = False
        self.had_existing_file = False
        self._loaded_cassette: dict[str, Any] | None = None
        self._recorded: list[dict[str, Any]] = []
        self._captured: list[dict[str, Any]] = []
        self._consumed_indices: set[int] = set()
        self._cursor = 0
        self._dirty = False
        self._total_redacted_count = 0
        self._rules_applied: list[str] = []

        self._load_from_disk()

    def _load_from_disk(self) -> None:
        self.had_existing_file = self.cassette_path.is_file()
        if not self.had_existing_file:
            self._file_existed_on_load = False
            self._recorded = []
            return

        if self.mode == "record":
            # Record mode starts a fresh capture, but still remembers the file
            # existed so an aborted interact() cannot wipe it via save_if_dirty().
            self._file_existed_on_load = True
            self._recorded = []
            return

        raw_text = self.cassette_path.read_text(encoding="utf-8")
        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise InvalidCassetteError(
                f'Invalid JSON in cassette file "{self.cassette_path}": {exc}'
            ) from exc

        validated = validate_cassette_v1(parsed)
        if not validated.valid or validated.data is None:
            raise InvalidCassetteError(
                f'Invalid cassette file "{self.cassette_path}": {"; ".join(validated.errors)}'
            )

        self._file_existed_on_load = True
        self._loaded_cassette = validated.data
        self._recorded = list(validated.data["interactions"])

    def is_recording_effective_mode(self) -> bool:
        if self.mode == "record":
            return True
        if self.mode == "auto" and not self._file_existed_on_load:
            return True
        return False

    def _prepare_interaction_request(
        self,
        kind: str,
        provider: str,
        request: dict[str, Any],
    ) -> tuple[Any, str]:
        if self.scrub_enabled:
            scrubbed_req: Any = scrub_value_detailed(request, "request")
        else:
            try:
                snap = json.loads(json.dumps(request))
            except Exception:
                try:
                    snap = copy.deepcopy(request)
                except Exception:
                    snap = request
            scrubbed_req = snap
        if self.scrub_enabled and hasattr(scrubbed_req, "value"):
            fingerprint = fingerprint_from_scrubbed(kind, provider, scrubbed_req.value)
        else:
            fingerprint = compute_fingerprint(kind, provider, request)
        return scrubbed_req, fingerprint

    def _record_interaction(
        self,
        kind: str,
        provider: str,
        request: dict[str, Any],
        scrubbed_req: Any,
        fingerprint: str,
        result: dict[str, Any],
        duration_ms: float,
    ) -> dict[str, Any]:
        if self.scrub_enabled and hasattr(scrubbed_req, "value"):
            req_value = scrubbed_req.value
            req_count = scrubbed_req.redacted_count
            req_rules = scrubbed_req.rules_applied
            req_fields = scrubbed_req.scrubbed_fields
        else:
            req_value = scrubbed_req if scrubbed_req is not None else request
            req_count = 0
            req_rules = []
            req_fields = []

        raw_response = result.get("response", {})
        if self.scrub_enabled:
            scrubbed_resp = scrub_value_detailed(raw_response, "response")
            resp_value = scrubbed_resp.value
            resp_count = scrubbed_resp.redacted_count
            resp_rules = scrubbed_resp.rules_applied
            resp_fields = scrubbed_resp.scrubbed_fields
        else:
            resp_value = raw_response
            resp_count = 0
            resp_rules = []
            resp_fields = []

        self._total_redacted_count += req_count + resp_count
        for rule in [*req_rules, *resp_rules]:
            if rule not in self._rules_applied:
                self._rules_applied.append(rule)

        scrubbed_fields: list[str] = []
        for field in [*req_fields, *resp_fields]:
            if field not in scrubbed_fields:
                scrubbed_fields.append(field)

        interaction: dict[str, Any] = {
            "seq": 0,
            "kind": kind,
            "provider": provider,
            "fingerprint": fingerprint,
            "timestamp": _utc_now_iso(),
            "durationMs": duration_ms,
            "request": req_value,
            "response": resp_value,
        }
        if result.get("usage") is not None:
            interaction["usage"] = result["usage"]
        if scrubbed_fields:
            interaction["scrubbedFields"] = scrubbed_fields

        self._dirty = True
        return interaction

    def _scrubbed_target(
        self,
        request: dict[str, Any],
        scrubbed_req: Any,
    ) -> str:
        if self.scrub_enabled and hasattr(scrubbed_req, "value"):
            return str(scrubbed_req.value.get("target", request.get("target", "")))
        if isinstance(scrubbed_req, dict) and "target" in scrubbed_req:
            return str(scrubbed_req["target"])
        return str(request.get("target", ""))

    def _closest_unconsumed(
        self,
        kind: str,
        provider: str,
        target: str,
    ) -> tuple[int, dict[str, Any]] | None:
        """Rank unused recordings: kind+provider+target, then kind+provider, then kind."""
        ranked: list[tuple[int, int, dict[str, Any]]] = []
        for idx, item in enumerate(self._recorded):
            if idx in self._consumed_indices:
                continue
            item_target = ""
            req = item.get("request")
            if isinstance(req, dict):
                item_target = str(req.get("target", ""))
            if item.get("kind") == kind and item.get("provider") == provider and item_target == target:
                rank = 0
            elif item.get("kind") == kind and item.get("provider") == provider:
                rank = 1
            elif item.get("kind") == kind:
                rank = 2
            else:
                continue
            ranked.append((rank, idx, item))
        if not ranked:
            return None
        ranked.sort(key=lambda row: (row[0], row[1]))
        _rank, idx, item = ranked[0]
        return idx, item

    def _raise_replay_miss(
        self,
        kind: str,
        provider: str,
        request: dict[str, Any],
        scrubbed_req: Any,
        fingerprint: str,
    ) -> None:
        target = self._scrubbed_target(request, scrubbed_req)
        diffs: list[dict[str, Any]] = []
        closest = self._closest_unconsumed(kind, provider, target)
        if closest is not None:
            _idx, recorded_item = closest
            expected_env = build_fingerprint_envelope(
                recorded_item["kind"],
                recorded_item["provider"],
                recorded_item["request"],
            )
            actual_env = build_fingerprint_envelope(kind, provider, request)
            diffs = diff_values(expected_env, actual_env)
            if not diffs:
                diffs.append(
                    {
                        "path": "fingerprint",
                        "expected": recorded_item.get("fingerprint"),
                        "actual": fingerprint,
                    }
                )
        raise CassetteMissError(
            cassette_name=self.name,
            kind=kind,
            provider=provider,
            target=target,
            fingerprint=fingerprint,
            diffs=diffs,
        )

    def _replay_interaction(
        self,
        kind: str,
        provider: str,
        request: dict[str, Any],
        scrubbed_req: Any,
        fingerprint: str,
    ) -> dict[str, Any]:
        if not self._file_existed_on_load:
            raise CassetteMissError(
                cassette_name=self.name,
                kind=kind,
                provider=provider,
                target=self._scrubbed_target(request, scrubbed_req),
                fingerprint=fingerprint,
                message=(
                    f"Cassette file not found on disk: {self.cassette_path}. "
                    "Use --mode auto or --mode record to create it."
                ),
            )
        if self.mode == "strict":
            seq = self._cursor
            self._cursor += 1

            if seq >= len(self._recorded):
                raise CassetteDriftError(
                    cassette_name=self.name,
                    seq=seq,
                    diffs=[
                        {
                            "path": f"interactions[{seq}]",
                            "expected": None,
                            "actual": build_fingerprint_envelope(kind, provider, request),
                        }
                    ],
                    message=(
                        f'Cassette strict drift in "{self.name}" at seq={seq}: '
                        f"unexpected interaction beyond {len(self._recorded)} recorded interaction(s)"
                    ),
                )

            recorded_item = self._recorded[seq]
            self._consumed_indices.add(seq)

            if recorded_item["fingerprint"] != fingerprint:
                expected_env = build_fingerprint_envelope(
                    recorded_item["kind"],
                    recorded_item["provider"],
                    recorded_item["request"],
                )
                actual_env = build_fingerprint_envelope(kind, provider, request)
                diffs = diff_values(expected_env, actual_env)
                if not diffs:
                    diffs.append(
                        {
                            "path": "fingerprint",
                            "expected": recorded_item["fingerprint"],
                            "actual": fingerprint,
                        }
                    )
                raise CassetteDriftError(
                    cassette_name=self.name,
                    seq=seq,
                    diffs=diffs,
                )

            return recorded_item

        # replay or auto (when cassette existed on disk): FIFO unconsumed match
        matched_index = -1
        for idx, item in enumerate(self._recorded):
            if idx not in self._consumed_indices and item["fingerprint"] == fingerprint:
                matched_index = idx
                break

        if matched_index == -1 and self.allow_fallback_match:
            scrubbed_target = scrub_value(request["target"])
            for idx, item in enumerate(self._recorded):
                if (
                    idx not in self._consumed_indices
                    and item["kind"] == kind
                    and item["request"]["target"] == scrubbed_target
                ):
                    matched_index = idx
                    break

        if matched_index == -1:
            self._raise_replay_miss(kind, provider, request, scrubbed_req, fingerprint)

        self._consumed_indices.add(matched_index)
        return self._recorded[matched_index]

    def _begin_recording(
        self,
        kind: str,
        provider: str,
        request: dict[str, Any],
    ) -> tuple[int, Any, str, float]:
        scrubbed_req, fingerprint = self._prepare_interaction_request(
            kind, provider, request
        )
        slot = len(self._captured)
        self._captured.append(None)  # type: ignore[arg-type]
        return slot, scrubbed_req, fingerprint, time.perf_counter()

    def _commit_recording(
        self,
        slot: int,
        kind: str,
        provider: str,
        request: dict[str, Any],
        scrubbed_req: Any,
        fingerprint: str,
        result: dict[str, Any],
        start_ts: float,
    ) -> dict[str, Any]:
        duration_ms = max(0.0, round((time.perf_counter() - start_ts) * 1000.0, 2))
        interaction = self._record_interaction(
            kind, provider, request, scrubbed_req, fingerprint, result, duration_ms
        )
        self._captured[slot] = interaction
        return interaction

    def interact(
        self,
        kind: str,
        provider: str,
        request: dict[str, Any],
        execute: Callable[[], dict[str, Any]],
    ) -> dict[str, Any]:
        scrubbed_req, fingerprint = self._prepare_interaction_request(
            kind, provider, request
        )
        if self.is_recording_effective_mode():
            slot = len(self._captured)
            self._captured.append(None)  # type: ignore[arg-type]
            start = time.perf_counter()
            try:
                result = execute()
                if inspect.isawaitable(result):
                    if hasattr(result, "close"):
                        result.close()
                    raise TypeError(
                        "interact() received an awaitable; use ainteract() for async execute callbacks"
                    )
            except BaseException:
                # Leave the reserved None tombstone so concurrent captures keep their slots.
                raise
            duration_ms = max(0.0, round((time.perf_counter() - start) * 1000.0, 2))
            interaction = self._record_interaction(
                kind, provider, request, scrubbed_req, fingerprint, result, duration_ms
            )
            self._captured[slot] = interaction
            return interaction
        return self._replay_interaction(
            kind, provider, request, scrubbed_req, fingerprint
        )

    async def ainteract(
        self,
        kind: str,
        provider: str,
        request: dict[str, Any],
        execute: Callable[[], Any],
    ) -> dict[str, Any]:
        scrubbed_req, fingerprint = self._prepare_interaction_request(
            kind, provider, request
        )
        if self.is_recording_effective_mode():
            slot = len(self._captured)
            self._captured.append(None)  # type: ignore[arg-type]
            start = time.perf_counter()
            try:
                result = execute()
                if inspect.isawaitable(result):
                    result = await result
            except BaseException:
                # Leave the reserved None tombstone so concurrent captures keep their slots.
                raise
            duration_ms = max(0.0, round((time.perf_counter() - start) * 1000.0, 2))
            interaction = self._record_interaction(
                kind, provider, request, scrubbed_req, fingerprint, result, duration_ms
            )
            self._captured[slot] = interaction
            return interaction
        return self._replay_interaction(
            kind, provider, request, scrubbed_req, fingerprint
        )

    def verify_complete(self) -> None:
        if self.mode != "strict":
            return
        if len(self._consumed_indices) < len(self._recorded):
            unconsumed: list[dict[str, Any]] = []
            for idx, item in enumerate(self._recorded):
                if idx not in self._consumed_indices:
                    unconsumed.append(
                        {
                            "path": f"interactions[{idx}]",
                            "expected": {
                                "kind": item["kind"],
                                "provider": item["provider"],
                                "target": item["request"]["target"],
                            },
                            "actual": None,
                        }
                    )
            raise CassetteDriftError(
                cassette_name=self.name,
                seq=self._cursor,
                diffs=unconsumed,
                message=(
                    f'Cassette strict drift in "{self.name}": '
                    f"{len(unconsumed)} unconsumed trailing interaction(s)"
                ),
            )

    def get_cassette(self) -> dict[str, Any]:
        now = _utc_now_iso()
        raw_interactions = (
            self._captured if self.is_recording_effective_mode() else self._recorded
        )
        interactions = [item for item in raw_interactions if isinstance(item, dict)]
        for seq, item in enumerate(interactions):
            item["seq"] = seq
        cassette: dict[str, Any] = {
            "schemaVersion": "evalvcr.cassette.v1",
            "id": (
                self._loaded_cassette["id"]
                if self._loaded_cassette is not None
                else str(uuid.uuid4())
            ),
            "name": self.name,
            "createdAt": (
                self._loaded_cassette["createdAt"]
                if self._loaded_cassette is not None
                else now
            ),
            "updatedAt": now,
            "runtime": {
                "language": "python",
                "sdkVersion": self.sdk_version,
                "pythonVersion": platform.python_version(),
            },
            "scrubbing": {
                "enabled": self.scrub_enabled,
                "redactedCount": self._total_redacted_count,
                "rulesApplied": list(self._rules_applied),
            },
            "interactions": list(interactions),
        }
        if self.metadata is not None:
            cassette["metadata"] = self.metadata
        return cassette

    def get_stats(self) -> dict[str, Any]:
        return {
            "recordedCount": len(self._recorded),
            "capturedCount": sum(1 for item in self._captured if item is not None),
            "consumedCount": len(self._consumed_indices),
            "cursor": self._cursor,
            "dirty": self._dirty,
        }

    def save(self) -> str:
        cassette = self.get_cassette()
        self.cassette_path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(cassette, indent=2, ensure_ascii=False) + "\n"
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{self.cassette_path.name}.",
            suffix=".tmp",
            dir=str(self.cassette_path.parent),
        )
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, self.cassette_path)
        except Exception:
            try:
                tmp_path.unlink()
            except OSError:
                pass
            raise
        self._loaded_cassette = cassette
        self._recorded = list(cassette["interactions"])
        self._file_existed_on_load = True
        self.had_existing_file = True
        self._dirty = False
        return str(self.cassette_path)

    def save_if_dirty(self) -> None:
        if self._dirty or (self.mode == "record" and not self.had_existing_file):
            self.save()

    def close(self) -> None:
        self.save_if_dirty()
        self.verify_complete()

    def __enter__(self) -> CassetteVCR:
        return self

    async def __aenter__(self) -> CassetteVCR:
        return self

    def __exit__(self, exc_type: Any, _exc_val: Any, _exc_tb: Any) -> None:
        if exc_type is None or self.save_on_error:
            self.save_if_dirty()
        if exc_type is None:
            self.verify_complete()

    async def __aexit__(self, exc_type: Any, _exc_val: Any, _exc_tb: Any) -> None:
        if exc_type is None or self.save_on_error:
            self.save_if_dirty()
        if exc_type is None:
            self.verify_complete()


VCREngine = CassetteVCR


def with_vcr(
    name: str,
    fn: Callable[[CassetteVCR], Any],
    **options: Any,
) -> Any:
    with CassetteVCR(name, **options) as vcr:
        return fn(vcr)
