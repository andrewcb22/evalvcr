# python/evalvcr/src/evalvcr/scrub.py
# language: Python >= 3.10 | zero external deps | deterministic 7-step ASCII scrubber (100% TS parity)

from __future__ import annotations

import copy
import dataclasses
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, TypeVar

T = TypeVar("T")

REDACTED_SECRET = "[REDACTED:SECRET]"
REDACTED_PII = "[REDACTED:PII]"

SENSITIVE_HEADER_NAMES: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "x-api-key",
        "api-key",
        "apikey",
        "anthropic-api-key",
        "x-anthropic-api-key",
        "openai-api-key",
        "x-openai-api-key",
        "x-goog-api-key",
        "x-gemini-api-key",
        "google-api-key",
        "gemini-api-key",
        "cookie",
        "set-cookie",
        "x-auth-token",
        "x-access-token",
        "x-secret-key",
        "x-api-secret",
        "x-session-token",
        "x-csrf-token",
        "x-xsrf-token",
        "x-amz-security-token",
        "ocp-apim-subscription-key",
        "private-token",
        "x-gitlab-token",
        "x-github-token",
    }
)

_SENSITIVE_KEY_NAMES: frozenset[str] = frozenset(
    {
        "apikey",
        "password",
        "passwd",
        "passphrase",
        "secret",
        "clientsecret",
        "appsecret",
        "webhooksecret",
        "signingsecret",
        "jwtsecret",
        "secretkey",
        "secretaccesskey",
        "awssecretaccesskey",
        "privatekey",
        "accesstoken",
        "refreshtoken",
        "idtoken",
        "authtoken",
        "sessiontoken",
        "awssessiontoken",
        "bearertoken",
        "apitoken",
        "csrftoken",
        "oauthtoken",
        "connectionstring",
        "databaseurl",
        "dburl",
    }
)

_DB_SCHEMES: frozenset[str] = frozenset(
    {
        "postgres",
        "postgresql",
        "mysql",
        "mariadb",
        "mongodb",
        "mongodb+srv",
        "redis",
        "rediss",
        "amqp",
        "amqps",
        "mssql",
        "clickhouse",
    }
)

_URL_CRED_SCHEMES: frozenset[str] = _DB_SCHEMES | frozenset(
    {"http", "https", "ftp", "ftps", "sftp", "ws", "wss", "smtps", "ldaps", "ssh"}
)

_PEM_BEGIN_PREFIX = "-----BEGIN "
_PEM_END_PREFIX = "-----END "
_PEM_SUFFIXES = ("PRIVATE KEY BLOCK-----", "PRIVATE KEY-----")
_MAX_PEM_LABEL_LENGTH = 48
_MAX_WALK_DEPTH = 64

_PEM_HEADER_LINE_RE = re.compile(r"^(?:Proc-Type|DEK-Info|Version|Comment):", re.I | re.ASCII)
_PEM_B64_LINE_RE = re.compile(r"^[A-Za-z0-9+/=]{16,}$", re.ASCII)
_TLD_RE = re.compile(r"^[A-Za-z]+$", re.ASCII)


def _is_pem_label_segment(segment: str) -> bool:
    if len(segment) > _MAX_PEM_LABEL_LENGTH:
        return False
    for ch in segment:
        code = ord(ch)
        if not (code == 32 or code == 45 or 48 <= code <= 57 or 65 <= code <= 90):
            return False
    return True


def _find_pem_marker(text: str, prefix: str, from_index: int) -> tuple[int, int, str] | None:
    pos = from_index
    length = len(text)
    while pos < length:
        start = text.find(prefix, pos)
        if start == -1:
            return None
        label_start = start + len(prefix)
        window = text[label_start : min(length, label_start + _MAX_PEM_LABEL_LENGTH + 24)]
        for suffix in _PEM_SUFFIXES:
            idx = window.find(suffix)
            if idx != -1 and _is_pem_label_segment(window[:idx]):
                return (start, label_start + idx + len(suffix), window[:idx] + suffix)
        pos = label_start
    return None


def _is_pem_body_line(line: str) -> bool:
    trimmed = line.strip()
    if not trimmed:
        return False
    return bool(_PEM_HEADER_LINE_RE.match(trimmed) or _PEM_B64_LINE_RE.match(trimmed))


def _find_unclosed_pem_end(text: str, after_begin: int) -> int:
    pos = after_begin
    length = len(text)
    if pos < length and text[pos] == "\r":
        pos += 1
    if pos >= length or text[pos] != "\n":
        return -1
    pos += 1
    body_end = -1
    while pos < length:
        nl = text.find("\n", pos)
        line_end = length if nl == -1 else nl
        line = text[pos:line_end]
        if not line.strip() and body_end != -1:
            pos = line_end + 1
            continue
        if not _is_pem_body_line(line):
            break
        body_end = line_end
        pos = line_end + 1
    return body_end


def _redact_pem_private_keys(text: str) -> tuple[str, int]:
    if _PEM_BEGIN_PREFIX not in text:
        return text, 0
    parts: list[str] = []
    cursor = 0
    count = 0
    length = len(text)
    cached_end: tuple[int, int, str] | None = None
    end_searched = False
    while cursor < length:
        begin = _find_pem_marker(text, _PEM_BEGIN_PREFIX, cursor)
        if begin is None:
            break
        next_begin = _find_pem_marker(text, _PEM_BEGIN_PREFIX, begin[1])
        if not end_searched or (cached_end is not None and cached_end[0] < begin[1]):
            cached_end = _find_pem_marker(text, _PEM_END_PREFIX, begin[1])
            end_searched = True
        end = cached_end
        if end is not None and end[2] == begin[2] and (next_begin is None or end[0] < next_begin[0]):
            parts.append(text[cursor : begin[0]])
            parts.append(REDACTED_SECRET)
            cursor = end[1]
            count += 1
            continue
        unclosed_end = _find_unclosed_pem_end(text, begin[1])
        if unclosed_end != -1 and (next_begin is None or unclosed_end <= next_begin[0]):
            parts.append(text[cursor : begin[0]])
            parts.append(REDACTED_SECRET)
            cursor = unclosed_end
            count += 1
            continue
        parts.append(text[cursor : begin[1]])
        cursor = begin[1]
    if count == 0:
        return text, 0
    parts.append(text[cursor:])
    return "".join(parts), count


def _is_ascii_scheme_char(code: int) -> bool:
    return (
        65 <= code <= 90
        or 97 <= code <= 122
        or 48 <= code <= 57
        or code in (43, 45, 46)
    )


def _is_url_boundary(code: int) -> bool:
    return code <= 32 or code in (47, 63, 35, 34, 39, 60, 62)


def _redact_url_credentials(text: str) -> tuple[str, int, int]:
    if "://" not in text or "@" not in text:
        return text, 0, 0
    parts: list[str] = []
    cursor = 0
    search_from = 0
    db_count = 0
    url_count = 0
    length = len(text)
    while search_from < length:
        sep = text.find("://", search_from)
        if sep == -1:
            break
        search_from = sep + 3
        s_start = sep
        while s_start > 0 and sep - s_start < 16 and _is_ascii_scheme_char(ord(text[s_start - 1])):
            s_start -= 1
        if s_start > 0 and _is_ascii_scheme_char(ord(text[s_start - 1])):
            continue
        scheme = text[s_start:sep].lower()
        if scheme not in _URL_CRED_SCHEMES:
            continue

        auth_end = sep + 3
        while auth_end < length and not _is_url_boundary(ord(text[auth_end])):
            auth_end += 1
        auth = text[sep + 3 : auth_end]
        at_idx = auth.rfind("@")
        if at_idx == -1:
            continue
        user_info = auth[:at_idx]
        colon_idx = -1
        pos = 0
        while pos < len(user_info):
            marker = next((m for m in (REDACTED_SECRET, REDACTED_PII) if user_info.startswith(m, pos)), None)
            if marker:
                pos += len(marker)
            elif user_info[pos] == ":":
                colon_idx = pos
                break
            else:
                pos += 1
        if colon_idx == -1 or colon_idx == len(user_info) - 1:
            continue
        pass_start = sep + 3 + colon_idx + 1
        pass_end = sep + 3 + at_idx
        if text[pass_start:pass_end] in (REDACTED_SECRET, REDACTED_PII):
            continue

        parts.append(text[cursor:pass_start])
        parts.append(REDACTED_SECRET)
        cursor = pass_end
        search_from = auth_end
        if scheme in _DB_SCHEMES:
            db_count += 1
        else:
            url_count += 1
    if db_count == 0 and url_count == 0:
        return text, 0, 0
    parts.append(text[cursor:])
    return "".join(parts), db_count, url_count


_URL_QUERY_SECRET_RE = re.compile(
    r"((?:^|[?&#\n])(?:(?:api[_-]?key|access[_-]?key|secret|token|password|passwd|auth|sig|signature|x-amz-security-token|aws[_-]?session[_-]?token)|(?:key|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|client[_-]?secret|x-amz-signature))(?:=|%3[Dd]))([^&# \t\r\n\"'<>]+)",
    re.I | re.ASCII | re.M,
)


def _trim_query_secret_value(value: str, followed_by_quote: bool) -> str:
    end = len(value)
    if end > 0 and followed_by_quote and value[end - 1] == "\\":
        end -= 1
    opens = value[:end].count("(")
    closes = value[:end].count(")")
    while end > 0 and value[end - 1] == ")" and opens < closes:
        end -= 1
        closes -= 1
    return value[:end]


_TOKEN_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bBearer[ \t]{1,8}[A-Za-z0-9._~+/=:-]{16,}", re.I | re.ASCII),
    re.compile(r"\bBasic[ \t]{1,8}[A-Za-z0-9+/]{12,}={0,2}", re.I | re.ASCII),
    re.compile(r"(?<![A-Za-z0-9])sk-ant-[A-Za-z0-9_-]{16,}", re.ASCII),
    re.compile(r"(?<![A-Za-z0-9])sk-(?:proj-|svcacct-|admin-|live_|test_)?[A-Za-z0-9_-]{16,}", re.ASCII),
    re.compile(r"(?<![A-Za-z0-9_])(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}", re.ASCII),
    re.compile(r"(?<![A-Za-z0-9_])whsec_[A-Za-z0-9]{16,}", re.ASCII),
    re.compile(r"(?<![A-Za-z0-9_])gh[pousr]_[A-Za-z0-9]{20,}", re.ASCII),
    re.compile(r"(?<![A-Za-z0-9_])github_pat_[A-Za-z0-9_]{20,}", re.ASCII),
    re.compile(r"(?<![A-Za-z0-9_])glpat-[A-Za-z0-9_-]{16,}", re.ASCII),
    re.compile(r"(?<![A-Za-z0-9_])lin_api_[A-Za-z0-9]{16,}", re.ASCII),
    re.compile(r"(?<![A-Za-z0-9_])sbp_[A-Za-z0-9]{16,}", re.ASCII),
    re.compile(r"(?<![A-Za-z0-9_])npg_[A-Za-z0-9]{16,}", re.ASCII),
    re.compile(r"(?<![A-Za-z0-9_])SG\.[A-Za-z0-9_-]{22,}\.[A-Za-z0-9_-]{22,}", re.ASCII),
    re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])", re.ASCII),
    re.compile(r"(?<![A-Za-z0-9_])(?:FwoGZXIvYXdz|IQoJb3JpZ2luX2Vj)[A-Za-z0-9+/=]{40,}", re.ASCII),
    re.compile(r"(?<![A-Za-z0-9_])AIza[0-9A-Za-z_-]{35,}", re.ASCII),
    re.compile(r"(?<![A-Za-z0-9_])ya29\.[0-9A-Za-z._-]{16,}", re.ASCII),
    re.compile(r"(?<![A-Za-z0-9_])xox[baprs]-[0-9A-Za-z-]{10,}", re.ASCII),
    re.compile(
        r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}={0,2}(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    re.compile(r"(?<![A-Za-z0-9_])(?:hf|gsk|npm)_[A-Za-z0-9]{20,}", re.ASCII),
    re.compile(r"(?<![A-Za-z0-9_])(?:pplx|xai|pypi)-[A-Za-z0-9_-]{20,}", re.ASCII),
)

_US_SSN_RE = re.compile(r"(?<![0-9])[0-9]{3}-[0-9]{2}-[0-9]{4}(?![0-9])", re.ASCII)

_CARD_CANDIDATE_RE = re.compile(
    r"(?<![0-9])(?:[0-9]{4}[ -][0-9]{4}[ -][0-9]{4}[ -][0-9]{4}[ -][0-9]{3}|[0-9]{4}[ -][0-9]{4}[ -][0-9]{4}[ -][0-9]{4}|[0-9]{4}[ -][0-9]{6}[ -][0-9]{5}|[0-9]{13,19})(?![0-9])",
    re.ASCII,
)

_LUHN_DIGITS_RE = re.compile(r"\A[0-9]{13,19}\Z", re.ASCII)


@dataclass
class ScrubTextDetailedResult:
    text: str
    redacted_count: int
    rules_applied: list[str]


@dataclass
class ScrubDetailedResult:
    value: Any
    redacted_count: int
    rules_applied: list[str]
    scrubbed_fields: list[str]


def passes_luhn(digits: str) -> bool:
    if not _LUHN_DIGITS_RE.match(digits):
        return False
    total = 0
    should_double = False
    for ch in reversed(digits):
        d = ord(ch) - 48
        if should_double:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        should_double = not should_double
    return total % 10 == 0


def _is_known_card_iin(digits: str) -> bool:
    length = len(digits)
    p2 = int(digits[:2])
    p3 = int(digits[:3])
    p4 = int(digits[:4])
    if digits[0] == "4" and length in (13, 16, 19):
        return True
    if length == 16 and (51 <= p2 <= 55 or 2221 <= p4 <= 2720):
        return True
    if length == 15 and p2 in (34, 37):
        return True
    if 16 <= length <= 19 and (p4 == 6011 or p2 == 65 or 644 <= p3 <= 649):
        return True
    if 16 <= length <= 19 and 3528 <= p4 <= 3589:
        return True
    if 14 <= length <= 19 and (300 <= p3 <= 305 or p2 in (36, 38)):
        return True
    return 16 <= length <= 19 and p2 == 62


def _is_ascii_alnum(code: int) -> bool:
    return 48 <= code <= 57 or 65 <= code <= 90 or 97 <= code <= 122


def _is_email_local_char(code: int) -> bool:
    return _is_ascii_alnum(code) or code in (46, 95, 37, 43, 45)


def _is_email_domain_char(code: int) -> bool:
    return _is_ascii_alnum(code) or code in (45, 46)


def _is_valid_email_domain(domain: str) -> bool:
    if len(domain) < 4 or len(domain) > 253:
        return False
    labels = domain.split(".")
    if len(labels) < 2:
        return False
    tld = labels[-1]
    if not (2 <= len(tld) <= 24) or not _TLD_RE.match(tld):
        return False
    for label in labels:
        if not (1 <= len(label) <= 63) or label.startswith("-") or label.endswith("-"):
            return False
    return True


def _redact_emails(text: str) -> tuple[str, int]:
    if "@" not in text:
        return text, 0
    parts: list[str] = []
    cursor = 0
    search_from = 0
    count = 0
    length = len(text)
    while search_from < length:
        at = text.find("@", search_from)
        if at == -1:
            break
        search_from = at + 1

        local_start = at
        while local_start > cursor and at - local_start < 64 and _is_email_local_char(ord(text[local_start - 1])):
            local_start -= 1
        if local_start == at:
            continue
        if local_start > cursor and _is_email_local_char(ord(text[local_start - 1])):
            continue
        local = text[local_start:at]
        if local.startswith(".") or local.endswith(".") or ".." in local:
            continue

        dom_end = at + 1
        while dom_end < length and dom_end - (at + 1) < 253 and _is_email_domain_char(ord(text[dom_end])):
            dom_end += 1
        while dom_end > at + 1 and text[dom_end - 1] == ".":
            dom_end -= 1
        if dom_end < length and _is_ascii_alnum(ord(text[dom_end])):
            continue
        domain = text[at + 1 : dom_end]
        if not _is_valid_email_domain(domain):
            continue
        if local == "git" and dom_end < length and text[dom_end] == ":":
            continue
        tld = domain.rsplit(".", 1)[-1].lower()
        if tld in {"png", "jpg", "jpeg", "webp", "svg", "gif", "avif", "ico", "mp4", "pdf", "css", "js", "ts", "json"} and (
            local in {"2x", "3x"} or domain.startswith(("2x.", "3x."))
        ):
            continue

        parts.append(text[cursor:local_start])
        parts.append(REDACTED_PII)
        cursor = dom_end
        search_from = dom_end
        count += 1
    if count == 0:
        return text, 0
    parts.append(text[cursor:])
    return "".join(parts), count


def _redact_card_candidate(raw: str) -> tuple[str, bool]:
    digits = raw.replace(" ", "").replace("-", "")
    if _is_known_card_iin(digits) and passes_luhn(digits):
        return REDACTED_PII, True
    for idx in range(len(raw) - 1, -1, -1):
        if raw[idx] not in (" ", "-"):
            continue
        prefix = raw[:idx]
        prefix_digits = prefix.replace(" ", "").replace("-", "")
        if len(prefix_digits) < 13:
            break
        if _is_known_card_iin(prefix_digits) and passes_luhn(prefix_digits):
            return f"{REDACTED_PII}{raw[idx:]}", True
    return raw, False


def _record_rule(rules: list[str], rule_id: str) -> None:
    if rule_id not in rules:
        rules.append(rule_id)


def _scrub_text_once(text: str) -> ScrubTextDetailedResult:
    current = text
    redacted_count = 0
    rules_applied: list[str] = []

    # Step 2: PEM Private Keys (linear O(n) scan)
    current, pem_count = _redact_pem_private_keys(current)
    if pem_count > 0:
        redacted_count += pem_count
        _record_rule(rules_applied, "pem-private-key")

    # Step 3: URL & Database Connection Strings (linear O(n) scan, password only)
    current, db_count, url_count = _redact_url_credentials(current)
    if db_count > 0 or url_count > 0:
        redacted_count += db_count + url_count
        if db_count > 0:
            _record_rule(rules_applied, "database-url")
        if url_count > 0:
            _record_rule(rules_applied, "url-credentials")

    # Step 3b: URL query / fragment secret parameters
    if "=" in current or "%3d" in current.lower():
        def _replace_query(match: re.Match[str]) -> str:
            nonlocal redacted_count
            followed = match.end() < len(current) and current[match.end()] == '"'
            raw_val = match.group(2)
            trimmed = _trim_query_secret_value(raw_val, followed)
            secret = trimmed or (raw_val if raw_val and raw_val not in (REDACTED_SECRET, REDACTED_PII) else "")
            if not secret or secret in (REDACTED_SECRET, REDACTED_PII):
                return match.group(0)
            redacted_count += 1
            _record_rule(rules_applied, "url-query-secret")
            return f"{match.group(1)}{REDACTED_SECRET}{match.group(2)[len(secret):]}"

        current = _URL_QUERY_SECRET_RE.sub(_replace_query, current)

    # Step 4: Bearer, Basic, JWT & Provider API Tokens
    def _replace_token(_match: re.Match[str]) -> str:
        nonlocal redacted_count
        redacted_count += 1
        _record_rule(rules_applied, "bearer-and-api-token")
        return REDACTED_SECRET

    for pattern in _TOKEN_PATTERNS:
        current = pattern.sub(_replace_token, current)

    # Step 5: US SSN
    def _replace_ssn(match: re.Match[str]) -> str:
        nonlocal redacted_count
        raw = match.group(0)
        area, group, serial = raw.split("-")
        if area in {"000", "666"} or int(area) >= 900 or group == "00" or serial == "0000":
            return raw
        redacted_count += 1
        _record_rule(rules_applied, "us-ssn")
        return REDACTED_PII

    current = _US_SSN_RE.sub(_replace_ssn, current)

    # Step 6: Payment Cards (Luhn + IIN validated, with shorter grouped-prefix fallback)
    def _replace_card(match: re.Match[str]) -> str:
        nonlocal redacted_count
        raw = match.group(0)
        replaced, matched = _redact_card_candidate(raw)
        if not matched:
            return raw
        redacted_count += 1
        _record_rule(rules_applied, "payment-card")
        return replaced

    current = _CARD_CANDIDATE_RE.sub(_replace_card, current)

    # Step 7: Email Addresses (linear O(n) scan)
    current, email_count = _redact_emails(current)
    if email_count > 0:
        redacted_count += email_count
        _record_rule(rules_applied, "email-address")

    return ScrubTextDetailedResult(
        text=current,
        redacted_count=redacted_count,
        rules_applied=rules_applied,
    )


def scrub_text_detailed(text: str) -> ScrubTextDetailedResult:
    current = text
    count = 0
    rules: list[str] = []
    for _ in range(4):
        result = _scrub_text_once(current)
        count += result.redacted_count
        for rule in result.rules_applied:
            _record_rule(rules, rule)
        if result.text == current:
            break
        current = result.text
    return ScrubTextDetailedResult(text=current, redacted_count=count, rules_applied=rules)


def scrub_text(text: str) -> str:
    return scrub_text_detailed(text).text


def _normalize_sensitive_key(key: str) -> str:
    return key.lower().replace("_", "").replace("-", "")


def is_sensitive_field_key(key: str) -> bool:
    return key.lower() in SENSITIVE_HEADER_NAMES or _normalize_sensitive_key(key) in _SENSITIVE_KEY_NAMES


def _redact_sensitive_value(
    val: Any,
    ancestors: set[int],
    depth: int,
) -> tuple[Any, bool]:
    if isinstance(val, str):
        if val == "":
            return val, False
        if val == REDACTED_SECRET:
            return REDACTED_SECRET, False
        return REDACTED_SECRET, True
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        return REDACTED_SECRET, True
    if isinstance(val, (set, frozenset)):
        changed = any(item != REDACTED_SECRET for item in val)
        return [REDACTED_SECRET for _ in val], changed
    if isinstance(val, (list, tuple)):
        changed = any(item != REDACTED_SECRET for item in val)
        return [REDACTED_SECRET for _ in val], changed
    if isinstance(val, Mapping):
        if depth >= _MAX_WALK_DEPTH or id(val) in ancestors:
            return REDACTED_SECRET, True
        ancestors.add(id(val))
        try:
            changed = False
            out: dict[str, Any] = {}
            for k, v in val.items():
                rv, ch = _redact_sensitive_value(v, ancestors, depth + 1)
                if ch:
                    changed = True
                out[k] = rv
            return out, changed
        finally:
            ancestors.discard(id(val))
    coerced = _coerce_object_to_mapping(val)
    if coerced is not None:
        if depth >= _MAX_WALK_DEPTH or id(val) in ancestors:
            return REDACTED_SECRET, True
        ancestors.add(id(val))
        try:
            return _redact_sensitive_value(coerced, ancestors, depth + 1)
        finally:
            ancestors.discard(id(val))
    return val, False


def scrub_headers_detailed(
    headers: Mapping[Any, Any] | None,
    field_prefix: str = "headers",
) -> ScrubDetailedResult:
    if headers is None:
        return ScrubDetailedResult(value=None, redacted_count=0, rules_applied=[], scrubbed_fields=[])

    out: dict[Any, Any] = {}
    redacted_count = 0
    rules_applied: list[str] = []
    scrubbed_fields: list[str] = []

    for key, val in headers.items():
        field_path = f"{field_prefix}.{key}"
        if str(key).lower() in SENSITIVE_HEADER_NAMES:
            if isinstance(val, (list, tuple, set, frozenset)):
                changed = any(item != REDACTED_SECRET for item in val)
                if changed:
                    redacted_count += 1
                    _record_rule(rules_applied, "sensitive-header")
                    scrubbed_fields.append(field_path)
                out[key] = [REDACTED_SECRET for _ in val]
            else:
                if val != REDACTED_SECRET:
                    redacted_count += 1
                    _record_rule(rules_applied, "sensitive-header")
                    scrubbed_fields.append(field_path)
                out[key] = REDACTED_SECRET
            continue
        if isinstance(val, (list, tuple, set, frozenset)):
            scrubbed_items: list[Any] = []
            for item in val:
                if isinstance(item, str):
                    res = scrub_text_detailed(item)
                    scrubbed_items.append(res.text)
                    if res.redacted_count > 0:
                        redacted_count += res.redacted_count
                        for r in res.rules_applied:
                            _record_rule(rules_applied, r)
                        if field_path not in scrubbed_fields:
                            scrubbed_fields.append(field_path)
                else:
                    scrubbed_items.append(item)
            out[key] = scrubbed_items
        elif isinstance(val, str):
            res = scrub_text_detailed(val)
            out[key] = res.text
            if res.redacted_count > 0:
                redacted_count += res.redacted_count
                for r in res.rules_applied:
                    _record_rule(rules_applied, r)
                scrubbed_fields.append(field_path)
        else:
            out[key] = val

    return ScrubDetailedResult(
        value=out,
        redacted_count=redacted_count,
        rules_applied=rules_applied,
        scrubbed_fields=scrubbed_fields,
    )


def scrub_headers(headers: dict[str, str] | None) -> dict[str, str] | None:
    return scrub_headers_detailed(headers).value


def _is_header_pair_seq(val: Any) -> bool:
    return (
        isinstance(val, (list, tuple))
        and len(val) > 0
        and all(
            isinstance(item, (list, tuple)) and len(item) == 2 and isinstance(item[0], str)
            for item in val
        )
    )


def _coerce_object_to_mapping(node: Any) -> Any:
    if callable(getattr(node, "model_dump", None)):
        try:
            return node.model_dump(mode="json", by_alias=True, exclude_none=True)
        except TypeError:
            return node.model_dump()
    if callable(getattr(node, "to_json_dict", None)):
        return node.to_json_dict()
    if dataclasses.is_dataclass(node) and not isinstance(node, type):
        return {field.name: getattr(node, field.name) for field in dataclasses.fields(node)}
    return None


def scrub_value_detailed(value: T, field_prefix: str = "") -> ScrubDetailedResult:
    redacted_count = 0
    rules_applied: list[str] = []
    scrubbed_fields: list[str] = []
    ancestors: set[int] = set()

    def merge_meta(count: int, rules: list[str], fields: list[str]) -> None:
        nonlocal redacted_count
        redacted_count += count
        for r in rules:
            _record_rule(rules_applied, r)
        for f in fields:
            if f not in scrubbed_fields:
                scrubbed_fields.append(f)

    def scrub_header_pairs(entries: Any, path: str, depth: int) -> list[list[Any]]:
        out_pairs: list[list[Any]] = []
        for k, v in entries:
            entry_path = f"{path}.{k}"
            if k.lower() in SENSITIVE_HEADER_NAMES:
                red_val, changed = _redact_sensitive_value(v, ancestors, depth + 1)
                if changed:
                    merge_meta(1, ["sensitive-header"], [entry_path])
                out_pairs.append([k, red_val])
            else:
                out_pairs.append([k, walk(v, entry_path, depth + 1)])
        return out_pairs

    def walk(node: Any, path: str, depth: int) -> Any:
        if isinstance(node, str):
            res = scrub_text_detailed(node)
            if res.redacted_count > 0:
                merge_meta(res.redacted_count, res.rules_applied, [path or "<root>"])
            return res.text
        if isinstance(node, (bytes, bytearray)):
            try:
                decoded = bytes(node).decode("utf-8")
            except UnicodeDecodeError:
                return node
            res = scrub_text_detailed(decoded)
            if res.redacted_count == 0 or res.text == decoded:
                return node
            merge_meta(res.redacted_count, res.rules_applied, [path or "<root>"])
            scrubbed_bytes = res.text.encode("utf-8")
            return bytearray(scrubbed_bytes) if isinstance(node, bytearray) else scrubbed_bytes
        if node is None or isinstance(node, (bool, int, float)):
            return node
        if isinstance(node, BaseException):
            res = scrub_text_detailed(str(node))
            if res.redacted_count > 0:
                merge_meta(res.redacted_count, res.rules_applied, [path or "<root>"])
            return {"name": type(node).__name__, "message": res.text}
        if depth >= _MAX_WALK_DEPTH:
            return "[MAX_DEPTH]"
        node_id = id(node)
        if node_id in ancestors:
            return "[CIRCULAR]"

        ancestors.add(node_id)
        try:
            if isinstance(node, (list, tuple)):
                return [
                    walk(item, f"{path}[{idx}]" if path else f"[{idx}]", depth + 1)
                    for idx, item in enumerate(node)
                ]
            if isinstance(node, (set, frozenset)):
                return [
                    walk(item, f"{path}[{idx}]" if path else f"[{idx}]", depth + 1)
                    for idx, item in enumerate(node)
                ]
            if isinstance(node, Mapping):
                out: dict[Any, Any] = {}
                for key, val in node.items():
                    next_path = f"{path}.{key}" if path else str(key)
                    lower_key = str(key).lower()
                    if lower_key in SENSITIVE_HEADER_NAMES:
                        red_val, changed = _redact_sensitive_value(val, ancestors, depth + 1)
                        if changed:
                            merge_meta(1, ["sensitive-header"], [next_path])
                        out[key] = red_val
                        continue
                    if _normalize_sensitive_key(str(key)) in _SENSITIVE_KEY_NAMES:
                        red_val, changed = _redact_sensitive_value(val, ancestors, depth + 1)
                        if changed:
                            merge_meta(1, ["sensitive-key"], [next_path])
                        out[key] = red_val
                        continue
                    if lower_key == "headers" and _is_header_pair_seq(val):
                        out[key] = scrub_header_pairs(val, next_path, depth)
                        continue
                    out[key] = walk(val, next_path, depth + 1)
                return out

            coerced = _coerce_object_to_mapping(node)
            if coerced is not None:
                return walk(coerced, path, depth + 1)
            return node
        finally:
            ancestors.discard(node_id)

    scrubbed = walk(value, field_prefix, 0)
    return ScrubDetailedResult(
        value=scrubbed,
        redacted_count=redacted_count,
        rules_applied=rules_applied,
        scrubbed_fields=scrubbed_fields,
    )


def scrub_value(value: T) -> T:
    return scrub_value_detailed(value).value


def scrub_cassette(cassette: dict[str, Any]) -> dict[str, Any]:
    total_redacted = 0
    all_rules: list[str] = []

    name_res = scrub_text_detailed(str(cassette.get("name", "")))
    total_redacted += name_res.redacted_count
    for r in name_res.rules_applied:
        _record_rule(all_rules, r)

    meta_res = (
        scrub_value_detailed(cassette["metadata"], "metadata")
        if "metadata" in cassette and cassette["metadata"] is not None
        else None
    )
    if meta_res is not None:
        total_redacted += meta_res.redacted_count
        for r in meta_res.rules_applied:
            _record_rule(all_rules, r)

    new_interactions: list[dict[str, Any]] = []
    for interaction in cassette.get("interactions", []):
        req_res = scrub_value_detailed(interaction.get("request"), "request")
        resp_res = scrub_value_detailed(interaction.get("response"), "response")
        total_redacted += req_res.redacted_count + resp_res.redacted_count
        for r in [*req_res.rules_applied, *resp_res.rules_applied]:
            _record_rule(all_rules, r)

        existing_fields = list(interaction.get("scrubbedFields") or [])
        merged_fields: list[str] = []
        for f in [*existing_fields, *req_res.scrubbed_fields, *resp_res.scrubbed_fields]:
            if f not in merged_fields:
                merged_fields.append(f)

        updated = copy.deepcopy(interaction)
        updated["request"] = req_res.value
        updated["response"] = resp_res.value
        from evalvcr.cassette import fingerprint_from_scrubbed

        fingerprint = fingerprint_from_scrubbed(
            str(interaction.get("kind") or ""),
            str(interaction.get("provider") or ""),
            req_res.value if isinstance(req_res.value, dict) else {},
        )
        updated["fingerprint"] = fingerprint
        if merged_fields:
            updated["scrubbedFields"] = merged_fields
        new_interactions.append(updated)

    scrub_meta = cassette.get("scrubbing") or {}
    for r in scrub_meta.get("rulesApplied") or []:
        _record_rule(all_rules, r)

    out = copy.deepcopy(cassette)
    out["name"] = name_res.text
    if meta_res is not None:
        out["metadata"] = meta_res.value
    out["scrubbing"] = {
        "enabled": True,
        "redactedCount": int(scrub_meta.get("redactedCount", 0)) + total_redacted,
        "rulesApplied": all_rules,
    }
    out["interactions"] = new_interactions
    return out
