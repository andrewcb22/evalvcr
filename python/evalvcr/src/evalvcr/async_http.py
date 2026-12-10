# python/evalvcr/src/evalvcr/async_http.py
# language: Python >= 3.10 | zero external deps | async httpx-compatible streaming VCR interceptor

from __future__ import annotations

import base64
import codecs
import copy
import http
import inspect
import json
import re
import urllib.parse
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from typing import Any

from evalvcr.cassette import CassetteVCR, canonical_json
from evalvcr.scrub import scrub_text, scrub_value

_json_dumps = json.dumps
_MISSING = object()

_HOP_BY_HOP_HEADERS: frozenset[str] = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "content-encoding",
        "content-length",
    }
)

_CHARSET_RE = re.compile(r"charset\s*=\s*['\"]?([^;'\"]+)", re.IGNORECASE)


class _CaseInsensitiveHeaders(dict[str, str]):
    """JSON-serializable dict with case-insensitive header lookup matching httpx.Headers."""

    def __init__(self, initial: Mapping[str, str] | list[tuple[str, str]] | None = None) -> None:
        super().__init__()
        self._lookup: dict[str, str] = {}
        if initial is not None:
            self.update(initial)

    def __setitem__(self, key: str, value: str) -> None:
        skey = str(key)
        sval = str(value)
        lower = skey.lower()
        existing = self._lookup.get(lower)
        if existing is not None and existing != skey:
            super().__delitem__(existing)
        self._lookup[lower] = skey
        super().__setitem__(skey, sval)

    def __getitem__(self, key: str) -> str:
        actual = self._lookup.get(key.lower())
        if actual is None:
            raise KeyError(key)
        return super().__getitem__(actual)

    def __delitem__(self, key: str) -> None:
        actual = self._lookup.pop(key.lower(), None)
        if actual is None:
            raise KeyError(key)
        super().__delitem__(actual)

    def __contains__(self, key: object) -> bool:
        return isinstance(key, str) and key.lower() in self._lookup

    def get(self, key: str, default: Any = None) -> Any:
        actual = self._lookup.get(key.lower())
        if actual is None:
            return default
        return super().__getitem__(actual)

    def pop(self, key: str, default: Any = _MISSING) -> Any:
        actual = self._lookup.pop(key.lower(), None)
        if actual is None:
            if default is _MISSING:
                raise KeyError(key)
            return default
        return super().pop(actual)

    def popitem(self) -> tuple[str, str]:
        key, val = super().popitem()
        self._lookup.pop(key.lower(), None)
        return key, val

    def clear(self) -> None:
        super().clear()
        self._lookup.clear()

    def setdefault(self, key: str, default: str = "") -> str:
        actual = self._lookup.get(key.lower())
        if actual is not None:
            return super().__getitem__(actual)
        self[key] = default
        return self[key]

    def update(self, other: Any = (), **kwargs: Any) -> None:
        if isinstance(other, Mapping):
            for k, v in other.items():
                self[str(k)] = str(v)
        elif callable(getattr(other, "items", None)):
            for k, v in other.items():
                self[str(k)] = str(v)
        else:
            for item in other:
                k, v = item
                self[str(k)] = str(v)
        for k, v in kwargs.items():
            self[str(k)] = str(v)

    def copy(self) -> _CaseInsensitiveHeaders:
        return _CaseInsensitiveHeaders(self)

    def get_list(self, key: str, split_commas: bool = False) -> list[str]:
        val = self.get(key)
        if val is None:
            return []
        if split_commas:
            return [part.strip() for part in val.split(",") if part.strip()]
        return [val]


class _AsyncVCRRequest:
    """Lightweight duck-typed HTTP request compatible with httpx.Request."""

    def __init__(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        content: bytes = b"",
    ) -> None:
        self.method = method.upper()
        self.url = url
        self.headers = _CaseInsensitiveHeaders(headers)
        self.content = content

    def read(self) -> bytes:
        return self.content

    async def aread(self) -> bytes:
        return self.content


def _extract_headers_dict(
    headers: Any,
    *,
    strip_hop_by_hop: bool = False,
) -> dict[str, str]:
    if headers is None:
        return {}
    out: dict[str, str] = {}
    if isinstance(headers, Mapping) or callable(getattr(headers, "items", None)):
        pairs = list(headers.items())
    elif isinstance(headers, (list, tuple)):
        pairs = list(headers)
    else:
        return {}

    for item in pairs:
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            continue
        raw_k, raw_v = item
        key = raw_k.decode("latin-1") if isinstance(raw_k, (bytes, bytearray)) else str(raw_k)
        val = raw_v.decode("latin-1") if isinstance(raw_v, (bytes, bytearray)) else str(raw_v)
        lower = key.lower()
        if strip_hop_by_hop and lower in _HOP_BY_HOP_HEADERS:
            continue
        out[lower] = val
    return out


def _merge_headers(client_headers: Any, req_headers: Any) -> dict[str, str] | None:
    merged = _extract_headers_dict(client_headers, strip_hop_by_hop=False)
    merged.update(_extract_headers_dict(req_headers, strip_hop_by_hop=False))
    return merged or None


def _params_to_pairs(params: Any) -> list[tuple[str, str]]:
    if params is None:
        return []
    if isinstance(params, str):
        return urllib.parse.parse_qsl(params.lstrip("?"), keep_blank_values=True)
    if callable(getattr(params, "multi_items", None)):
        return [(str(k), str(v)) for k, v in params.multi_items()]
    if isinstance(params, Mapping) or callable(getattr(params, "items", None)):
        pairs: list[tuple[str, str]] = []
        for k, v in params.items():
            if v is None:
                continue
            if isinstance(v, (list, tuple)):
                pairs.extend((str(k), str(item)) for item in v)
            else:
                pairs.append((str(k), str(v)))
        return pairs
    if isinstance(params, (list, tuple)):
        return [(str(k), str(v)) for k, v in params]
    return []


def _merge_query_pairs(
    base_pairs: list[tuple[str, str]],
    override_pairs: list[tuple[str, str]],
) -> list[tuple[str, str]]:
    if not override_pairs:
        return list(base_pairs)
    override_keys = {k for k, _ in override_pairs}
    kept = [(k, v) for k, v in base_pairs if k not in override_keys]
    return [*kept, *override_pairs]


def _resolve_url(
    base_url: Any,
    url: Any,
    *,
    client_params: Any = None,
    params: Any = None,
) -> str:
    raw_url = str(url)
    parsed = urllib.parse.urlsplit(raw_url)
    if not parsed.scheme and base_url is not None:
        base_str = str(base_url).strip()
        if base_str:
            base_parts = urllib.parse.urlsplit(base_str)
            if base_parts.scheme and base_parts.netloc:
                if base_parts.path and base_parts.path != "/":
                    base_path = base_parts.path.rstrip("/")
                    rel_path = parsed.path.lstrip("/")
                    merged_path = f"{base_path}/{rel_path}" if rel_path else base_path
                    raw_url = urllib.parse.urlunsplit(
                        (base_parts.scheme, base_parts.netloc, merged_path, parsed.query, parsed.fragment)
                    )
                else:
                    raw_url = urllib.parse.urljoin(base_str.rstrip("/") + "/", raw_url)

    parts = urllib.parse.urlsplit(raw_url)
    url_pairs = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    default_pairs = _params_to_pairs(client_params)
    call_pairs = _params_to_pairs(params)
    merged_pairs = _merge_query_pairs(default_pairs, url_pairs)
    merged_pairs = _merge_query_pairs(merged_pairs, call_pairs)
    if not merged_pairs and not parts.query:
        return raw_url
    query = urllib.parse.urlencode(merged_pairs, doseq=True)
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))


def _try_parse_json(raw: str) -> tuple[bool, Any]:
    if not raw:
        return False, None
    try:
        return True, json.loads(raw)
    except json.JSONDecodeError:
        return False, raw


def _parse_body_maybe_json(raw: str) -> Any:
    _is_json, parsed = _try_parse_json(raw)
    return parsed


def _serialize_request_body(
    *,
    json_body: Any = None,
    content: Any = None,
    data: Any = None,
) -> Any:
    """Match httpx body precedence: content > data > json."""
    if content is not None:
        if isinstance(content, (bytes, bytearray, memoryview)):
            return _parse_body_maybe_json(bytes(content).decode("utf-8", errors="replace"))
        if isinstance(content, str):
            return _parse_body_maybe_json(content)
        return str(content)
    if data is not None:
        if isinstance(data, Mapping):
            return {str(k): copy.deepcopy(v) for k, v in data.items()}
        if isinstance(data, (bytes, bytearray, memoryview)):
            return _parse_body_maybe_json(bytes(data).decode("utf-8", errors="replace"))
        if isinstance(data, str):
            return _parse_body_maybe_json(data)
        return str(data)
    if json_body is not None:
        return copy.deepcopy(json_body)
    return None


def _encoding_from_headers(headers: Mapping[str, str]) -> str:
    content_type = None
    for k, v in headers.items():
        if k.lower() == "content-type":
            content_type = v
            break
    if content_type:
        match = _CHARSET_RE.search(content_type)
        if match:
            candidate = match.group(1).strip()
            try:
                codecs.lookup(candidate)
                return candidate
            except LookupError:
                pass
    return "utf-8"


def _is_utf8_encoding(encoding: str) -> bool:
    try:
        return codecs.lookup(encoding).name == "utf-8"
    except LookupError:
        return False


def _is_json_content_type(headers: Mapping[str, str]) -> bool:
    for k, v in headers.items():
        if k.lower() == "content-type":
            return "json" in v.lower()
    return False


def _reason_phrase(status_code: int) -> str:
    try:
        return http.HTTPStatus(status_code).phrase
    except ValueError:
        return ""


async def _aclose_if_possible(obj: Any) -> None:
    aclose = getattr(obj, "aclose", None)
    if callable(aclose):
        res = aclose()
        if inspect.isawaitable(res):
            await res
        return
    close = getattr(obj, "close", None)
    if callable(close):
        close()


async def _iter_live_bytes(live_resp: Any) -> AsyncIterator[bytes]:
    aiter_bytes = getattr(live_resp, "aiter_bytes", None)
    if callable(aiter_bytes):
        async for chunk in aiter_bytes():
            if isinstance(chunk, (bytes, bytearray, memoryview)):
                if chunk:
                    yield bytes(chunk)
            elif isinstance(chunk, str) and chunk:
                yield chunk.encode("utf-8")
        return

    aiter_raw = getattr(live_resp, "aiter_raw", None)
    if callable(aiter_raw):
        async for chunk in aiter_raw():
            if chunk:
                yield bytes(chunk) if isinstance(chunk, (bytes, bytearray, memoryview)) else str(chunk).encode("utf-8")
        return

    aiter_text = getattr(live_resp, "aiter_text", None)
    if callable(aiter_text):
        async for text_chunk in aiter_text():
            if text_chunk:
                yield str(text_chunk).encode("utf-8")
        return

    aiter_lines = getattr(live_resp, "aiter_lines", None)
    if callable(aiter_lines):
        async for line in aiter_lines():
            yield f"{line}\n".encode("utf-8")
        return

    aread = getattr(live_resp, "aread", None)
    if callable(aread):
        raw = await aread()
        if raw:
            yield bytes(raw) if isinstance(raw, (bytes, bytearray, memoryview)) else str(raw).encode("utf-8")
        return

    raw_content = getattr(live_resp, "content", None)
    if isinstance(raw_content, (bytes, bytearray, memoryview)) and raw_content:
        yield bytes(raw_content)


async def _read_live_non_stream_bytes(live_resp: Any) -> bytes:
    aread = getattr(live_resp, "aread", None)
    if callable(aread):
        raw = await aread()
        if isinstance(raw, (bytes, bytearray, memoryview)):
            return bytes(raw)
        if isinstance(raw, str):
            return raw.encode("utf-8")
    raw_content = getattr(live_resp, "content", None)
    if isinstance(raw_content, (bytes, bytearray, memoryview)):
        return bytes(raw_content)
    raw_text = getattr(live_resp, "text", None)
    if isinstance(raw_text, str):
        return raw_text.encode("utf-8")
    return b""


def _chunks_roundtrip_utf8(raw_chunks: list[bytes]) -> list[str] | None:
    texts: list[str] = []
    for chunk in raw_chunks:
        try:
            decoded = chunk.decode("utf-8")
        except UnicodeDecodeError:
            return None
        if decoded.encode("utf-8") != chunk:
            return None
        texts.append(decoded)
    return texts


def _encode_base64_chunks(raw_chunks: list[bytes]) -> list[dict[str, str]]:
    return [
        {"encoding": "base64", "data": base64.b64encode(chunk).decode("ascii")}
        for chunk in raw_chunks
    ]


def _build_stream_response_record(
    *,
    status_code: int,
    headers: dict[str, str],
    raw_chunks: list[bytes],
    scrub_enabled: bool,
) -> dict[str, Any]:
    encoding = _encoding_from_headers(headers)
    is_utf8 = _is_utf8_encoding(encoding)
    joined_bytes = b"".join(raw_chunks)
    decoded_joined = joined_bytes.decode(encoding, errors="replace")
    is_json, parsed_json = _try_parse_json(decoded_joined)

    if is_json:
        body_value: Any = parsed_json
    else:
        body_value = decoded_joined

    # 1) Structured JSON sensitive-key guard: if key-based scrubbing redacts fields in JSON
    #    (e.g. {"client_secret": "plain"}), never retain raw unredacted strings in sdk.chunks.
    if scrub_enabled and is_json and isinstance(parsed_json, (dict, list)):
        scrubbed_struct = scrub_value(parsed_json)
        if canonical_json(scrubbed_struct) != canonical_json(parsed_json):
            scrubbed_json_text = _json_dumps(scrubbed_struct, ensure_ascii=False)
            chunks_payload: list[Any] = (
                [scrubbed_json_text]
                if is_utf8
                else _encode_base64_chunks([scrubbed_json_text.encode(encoding, errors="replace")])
            )
            return {
                "response": {
                    "status": status_code,
                    "headers": headers,
                    "body": parsed_json,
                    "sdk": {"chunks": chunks_payload},
                }
            }

    # 2) UTF-8 lossless per-chunk path (most SSE/NDJSON/API streams)
    utf8_chunks = _chunks_roundtrip_utf8(raw_chunks) if is_utf8 else None
    if utf8_chunks is not None:
        if scrub_enabled and len(utf8_chunks) > 1:
            scrubbed_joined = scrub_text(decoded_joined)
            scrubbed_parts = "".join(scrub_text(part) for part in utf8_chunks)
            chunks_payload = [decoded_joined] if scrubbed_joined != scrubbed_parts else utf8_chunks
        else:
            chunks_payload = utf8_chunks
    else:
        # 3) Non-UTF-8 (e.g. UTF-16LE, Latin-1) or split multi-byte / binary chunks:
        #    Inspect decoded charset text for secrets/PII before deciding on base64 storage.
        scrubbed_joined = scrub_text(decoded_joined) if scrub_enabled else decoded_joined
        if scrub_enabled and scrubbed_joined != decoded_joined:
            if is_utf8:
                chunks_payload = [decoded_joined]
            else:
                # Re-encode scrubbed text in declared charset so replay decodes cleanly with zero cleartext secret.
                chunks_payload = _encode_base64_chunks(
                    [scrubbed_joined.encode(encoding, errors="replace")]
                )
        else:
            chunks_payload = _encode_base64_chunks(raw_chunks)

    return {
        "response": {
            "status": status_code,
            "headers": headers,
            "body": body_value,
            "sdk": {"chunks": chunks_payload},
        }
    }


def _build_buffered_response_record(
    *,
    status_code: int,
    headers: dict[str, str],
    raw_bytes: bytes,
    scrub_enabled: bool,
) -> dict[str, Any]:
    encoding = _encoding_from_headers(headers)
    is_utf8 = _is_utf8_encoding(encoding)
    decoded = raw_bytes.decode(encoding, errors="replace")
    is_json, parsed = _try_parse_json(decoded)

    if is_json:
        body_value: Any = parsed
        response_dict: dict[str, Any] = {
            "status": status_code,
            "headers": headers,
            "body": body_value,
        }
        return {"response": response_dict}

    # Preserve non-UTF-8/binary buffered bodies losslessly when no secrets were redacted
    if not is_utf8 and raw_bytes:
        scrubbed = scrub_text(decoded) if scrub_enabled else decoded
        if not scrub_enabled or scrubbed == decoded:
            return {
                "response": {
                    "status": status_code,
                    "headers": headers,
                    "body": decoded,
                    "sdk": {"chunks": _encode_base64_chunks([raw_bytes])},
                }
            }
        return {
            "response": {
                "status": status_code,
                "headers": headers,
                "body": decoded,
                "sdk": {
                    "chunks": _encode_base64_chunks([scrubbed.encode(encoding, errors="replace")])
                },
            }
        }

    return {
        "response": {
            "status": status_code,
            "headers": headers,
            "body": decoded,
        }
    }


def _extract_replay_chunks(
    response: dict[str, Any],
    encoding: str,
    headers: Mapping[str, str],
) -> list[bytes]:
    sdk = response.get("sdk")
    if isinstance(sdk, dict) and isinstance(sdk.get("chunks"), list):
        out: list[bytes] = []
        for item in sdk["chunks"]:
            if isinstance(item, dict) and item.get("encoding") == "base64" and isinstance(item.get("data"), str):
                out.append(base64.b64decode(item["data"]))
            elif isinstance(item, str):
                if item:
                    out.append(item.encode(encoding, errors="replace"))
            else:
                out.append(_json_dumps(item, ensure_ascii=False).encode(encoding))
        return out

    if "body" not in response:
        return []
    body = response["body"]
    is_json_ct = _is_json_content_type(headers)
    if body is None:
        return [b"null"] if is_json_ct else []
    if body == "":
        return []
    if isinstance(body, str):
        if is_json_ct:
            return [_json_dumps(body, ensure_ascii=False).encode(encoding)]
        return [body.encode(encoding, errors="replace")]
    return [_json_dumps(body, ensure_ascii=False).encode(encoding)]


class AsyncVCRHttpResponse:
    """Async httpx-compatible HTTP response supporting live streaming capture and strict VCR replay."""

    def __init__(
        self,
        *,
        status_code: int,
        headers: Mapping[str, str] | None = None,
        chunks: list[bytes] | None = None,
        url: str = "",
        request: _AsyncVCRRequest | None = None,
        pre_read: bool = False,
        live_response: Any = None,
        live_close: Callable[[Any, Any, Any], Awaitable[None]] | None = None,
        on_record_complete: Callable[[list[bytes]], None] | None = None,
    ) -> None:
        self.status_code = int(status_code)
        self.headers = _CaseInsensitiveHeaders(headers)
        self.url = url
        self.request = request
        self.encoding = _encoding_from_headers(self.headers)
        self._pre_read = pre_read
        self._chunks: list[bytes] = list(chunks or [])
        self._content_cache: bytes | None = b"".join(self._chunks) if pre_read else None
        self.is_stream_consumed = pre_read
        self.is_closed = pre_read
        self._live_response = live_response
        self._live_close = live_close
        self._on_record_complete = on_record_complete
        self._live_captured: list[bytes] = []
        self._live_failed = False
        self._record_committed = False

    @property
    def reason_phrase(self) -> str:
        return _reason_phrase(self.status_code)

    @property
    def is_success(self) -> bool:
        return 200 <= self.status_code < 300

    @property
    def is_error(self) -> bool:
        return self.status_code >= 400

    @property
    def content(self) -> bytes:
        if self._content_cache is None:
            raise RuntimeError(
                "Attempted to access streaming response content without calling await response.aread()"
            )
        return self._content_cache

    @property
    def text(self) -> str:
        return self.content.decode(self.encoding, errors="replace")

    def json(self, **kwargs: Any) -> Any:
        return json.loads(self.text, **kwargs)

    def raise_for_status(self) -> AsyncVCRHttpResponse:
        if self.status_code >= 400:
            raise RuntimeError(
                f"HTTP error {self.status_code} {self.reason_phrase} for url {self.url!r}".strip()
            )
        return self

    def _ensure_readable(self) -> None:
        if self.is_closed and not self._pre_read:
            raise RuntimeError("Cannot read from a closed response stream")

    def _commit_if_needed(self) -> None:
        if (
            self._on_record_complete is not None
            and not self._record_committed
            and not self._live_failed
        ):
            self._record_committed = True
            self._on_record_complete(list(self._live_captured))

    async def _close_live_upstream(
        self,
        exc_type: Any = None,
        exc: Any = None,
        tb: Any = None,
    ) -> None:
        if self._live_close is not None:
            close_fn = self._live_close
            self._live_close = None
            await close_fn(exc_type, exc, tb)
        elif self._live_response is not None:
            resp = self._live_response
            self._live_response = None
            await _aclose_if_possible(resp)

    async def aiter_bytes(self, chunk_size: int | None = None) -> AsyncIterator[bytes]:
        self._ensure_readable()
        if chunk_size is not None and chunk_size <= 0:
            raise ValueError("chunk_size must be a positive integer or None")

        if self._live_response is not None and self._content_cache is None:
            live_resp = self._live_response
            try:
                async for raw in _iter_live_bytes(live_resp):
                    self._ensure_readable()
                    self._live_captured.append(raw)
                    if chunk_size is None:
                        yield raw
                    else:
                        for offset in range(0, len(raw), chunk_size):
                            self._ensure_readable()
                            yield raw[offset : offset + chunk_size]
                self._content_cache = b"".join(self._live_captured)
                self.is_stream_consumed = True
                self._commit_if_needed()
            except GeneratorExit:
                raise
            except BaseException:
                if not self.is_closed:
                    self._live_failed = True
                raise
            finally:
                if self.is_stream_consumed or self._live_failed:
                    await self._close_live_upstream()
            return

        source = (
            [self._content_cache] if self._content_cache else []
        ) if self._content_cache is not None else self._chunks

        collected: list[bytes] = []
        for raw in source:
            if not raw:
                continue
            self._ensure_readable()
            collected.append(raw)
            if chunk_size is None:
                yield raw
            else:
                for offset in range(0, len(raw), chunk_size):
                    self._ensure_readable()
                    yield raw[offset : offset + chunk_size]
        if self._content_cache is None:
            self._content_cache = b"".join(collected)
        self.is_stream_consumed = True

    async def aiter_raw(self, chunk_size: int | None = None) -> AsyncIterator[bytes]:
        async for chunk in self.aiter_bytes(chunk_size=chunk_size):
            yield chunk

    async def aiter_text(self, chunk_size: int | None = None) -> AsyncIterator[str]:
        if chunk_size is not None and chunk_size <= 0:
            raise ValueError("chunk_size must be a positive integer or None")
        decoder = codecs.getincrementaldecoder(self.encoding)("replace")
        buf = ""
        async for raw in self.aiter_bytes():
            decoded = decoder.decode(raw, final=False)
            if not decoded:
                continue
            if chunk_size is None:
                yield decoded
            else:
                buf += decoded
                while len(buf) >= chunk_size:
                    yield buf[:chunk_size]
                    buf = buf[chunk_size:]
        tail = decoder.decode(b"", final=True)
        if chunk_size is None:
            if tail:
                yield tail
        else:
            buf += tail
            while buf:
                yield buf[:chunk_size]
                buf = buf[chunk_size:]

    async def aiter_lines(self) -> AsyncIterator[str]:
        """O(N) incremental line splitter matching httpx LineDecoder across arbitrary chunk boundaries."""
        pending_parts: list[str] = []
        pending_cr = False

        async for piece in self.aiter_text():
            if not piece:
                continue
            idx = 0
            length = len(piece)
            if pending_cr:
                pending_cr = False
                if piece[0] == "\n":
                    idx = 1
                yield "".join(pending_parts)
                pending_parts.clear()

            start = idx
            while idx < length:
                ch = piece[idx]
                if ch == "\n":
                    if start < idx:
                        pending_parts.append(piece[start:idx])
                    yield "".join(pending_parts)
                    pending_parts.clear()
                    idx += 1
                    start = idx
                elif ch == "\r":
                    if start < idx:
                        pending_parts.append(piece[start:idx])
                    if idx + 1 < length:
                        yield "".join(pending_parts)
                        pending_parts.clear()
                        idx += 2 if piece[idx + 1] == "\n" else 1
                        start = idx
                    else:
                        pending_cr = True
                        idx += 1
                        start = idx
                else:
                    idx += 1

            if start < length:
                pending_parts.append(piece[start:])

        if pending_cr or pending_parts:
            yield "".join(pending_parts)

    async def aread(self) -> bytes:
        if self._content_cache is not None:
            return self._content_cache
        self._ensure_readable()
        parts: list[bytes] = []
        async for chunk in self.aiter_bytes():
            parts.append(chunk)
        self._content_cache = b"".join(parts)
        self.is_stream_consumed = True
        return self._content_cache

    async def aclose(
        self,
        *,
        commit: bool = True,
        exc_type: Any = None,
        exc: Any = None,
        tb: Any = None,
    ) -> None:
        self.is_closed = True
        if commit and not self._live_failed:
            self._commit_if_needed()
        await self._close_live_upstream(exc_type, exc, tb)

    async def __aenter__(self) -> AsyncVCRHttpResponse:
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.aclose(commit=exc_type is None, exc_type=exc_type, exc=exc, tb=tb)


class AsyncVCRStreamContext:
    """Async context manager returned by AsyncVCRHttpClient.stream(...)."""

    def __init__(self, enter_factory: Callable[[], Awaitable[AsyncVCRHttpResponse]]) -> None:
        self._enter_factory = enter_factory
        self._response: AsyncVCRHttpResponse | None = None

    async def __aenter__(self) -> AsyncVCRHttpResponse:
        self._response = await self._enter_factory()
        return self._response

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._response is not None:
            await self._response.aclose(commit=exc_type is None, exc_type=exc_type, exc=exc, tb=tb)


class AsyncVCRHttpClient:
    """Duck-typed httpx.AsyncClient wrapper with streaming capture and strict VCR replay."""

    def __init__(
        self,
        vcr: CassetteVCR,
        client: Any,
        *,
        provider: str | None = None,
    ) -> None:
        self._vcr = vcr
        self._client = client
        self._provider = provider
        self._closed = False

    @property
    def base_url(self) -> Any:
        return getattr(self._client, "base_url", "")

    @property
    def params(self) -> Any:
        return getattr(self._client, "params", None)

    @property
    def headers(self) -> _CaseInsensitiveHeaders:
        return _CaseInsensitiveHeaders(_extract_headers_dict(getattr(self._client, "headers", None)))

    @property
    def timeout(self) -> Any:
        return getattr(self._client, "timeout", None)

    @property
    def is_closed(self) -> bool:
        if self._closed:
            return True
        return bool(getattr(self._client, "is_closed", False))

    def build_request(
        self,
        method: str,
        url: Any,
        *,
        params: Any = None,
        headers: Any = None,
        json: Any = None,
        content: Any = None,
        data: Any = None,
        **kwargs: Any,
    ) -> Any:
        builder = getattr(self._client, "build_request", None)
        if callable(builder):
            req_kwargs: dict[str, Any] = dict(kwargs)
            if params is not None:
                req_kwargs["params"] = params
            if headers is not None:
                req_kwargs["headers"] = headers
            if json is not None:
                req_kwargs["json"] = json
            if content is not None:
                req_kwargs["content"] = content
            if data is not None:
                req_kwargs["data"] = data
            return builder(method, url, **req_kwargs)

        resolved_url = _resolve_url(
            self.base_url, url, client_params=self.params, params=params
        )
        merged_headers = _merge_headers(getattr(self._client, "headers", None), headers)
        body_bytes = b""
        if content is not None:
            body_bytes = (
                bytes(content)
                if isinstance(content, (bytes, bytearray, memoryview))
                else str(content).encode("utf-8")
            )
        elif data is not None:
            if isinstance(data, Mapping):
                body_bytes = urllib.parse.urlencode(data, doseq=True).encode("utf-8")
            elif isinstance(data, (bytes, bytearray, memoryview)):
                body_bytes = bytes(data)
            else:
                body_bytes = str(data).encode("utf-8")
        elif json is not None:
            body_bytes = _json_dumps(json, ensure_ascii=False).encode("utf-8")
            merged_headers = dict(merged_headers or {})
            merged_headers.setdefault("content-type", "application/json")
        return _AsyncVCRRequest(method, resolved_url, headers=merged_headers, content=body_bytes)

    def _build_request_record(
        self,
        *,
        method: str,
        url: Any,
        params: Any = None,
        headers: Any = None,
        json_body: Any = None,
        content: Any = None,
        data: Any = None,
        merge_client_defaults: bool = True,
    ) -> tuple[str, dict[str, Any], _AsyncVCRRequest]:
        resolved_url = _resolve_url(
            self.base_url if merge_client_defaults else None,
            url,
            client_params=self.params if merge_client_defaults else None,
            params=params,
        )
        merged_headers = (
            _merge_headers(getattr(self._client, "headers", None), headers)
            if merge_client_defaults
            else (_extract_headers_dict(headers) or None)
        )
        serialized_body = _serialize_request_body(
            json_body=json_body, content=content, data=data
        )
        req_payload: dict[str, Any] = {
            "method": method.upper(),
            "target": resolved_url,
        }
        if merged_headers:
            req_payload["headers"] = merged_headers
        if serialized_body is not None:
            req_payload["body"] = serialized_body
        eff_provider = self._provider or (urllib.parse.urlsplit(resolved_url).hostname or "http")
        meta_req = _AsyncVCRRequest(method, resolved_url, headers=merged_headers)
        return eff_provider, req_payload, meta_req

    def _interaction_to_response(
        self,
        interaction: dict[str, Any],
        *,
        request_meta: _AsyncVCRRequest,
        pre_read: bool,
    ) -> AsyncVCRHttpResponse:
        resp_data = interaction.get("response") if isinstance(interaction.get("response"), dict) else {}
        status_code = int(resp_data.get("status", 200))
        headers = _extract_headers_dict(resp_data.get("headers"), strip_hop_by_hop=True)
        encoding = _encoding_from_headers(headers)
        chunks = _extract_replay_chunks(resp_data, encoding, headers)
        target_url = str(interaction.get("request", {}).get("target", request_meta.url))
        return AsyncVCRHttpResponse(
            status_code=status_code,
            headers=headers,
            chunks=chunks,
            url=target_url,
            request=request_meta,
            pre_read=pre_read,
        )

    def _wrap_live_streaming_response(
        self,
        *,
        live_resp: Any,
        live_close: Callable[[Any, Any, Any], Awaitable[None]],
        eff_provider: str,
        req_payload: dict[str, Any],
        meta_req: _AsyncVCRRequest,
    ) -> AsyncVCRHttpResponse:
        slot, scrubbed_req, fingerprint, start_ts = self._vcr._begin_recording(
            "http.fetch", eff_provider, req_payload
        )
        status = int(getattr(live_resp, "status_code", getattr(live_resp, "status", 200)))
        resp_headers = _extract_headers_dict(
            getattr(live_resp, "headers", None), strip_hop_by_hop=True
        )

        def _commit(captured_chunks: list[bytes]) -> None:
            record = _build_stream_response_record(
                status_code=status,
                headers=resp_headers,
                raw_chunks=captured_chunks,
                scrub_enabled=self._vcr.scrub_enabled,
            )
            self._vcr._commit_recording(
                slot,
                "http.fetch",
                eff_provider,
                req_payload,
                scrubbed_req,
                fingerprint,
                record,
                start_ts,
            )

        return AsyncVCRHttpResponse(
            status_code=status,
            headers=resp_headers,
            url=meta_req.url,
            request=meta_req,
            pre_read=False,
            live_response=live_resp,
            live_close=live_close,
            on_record_complete=_commit,
        )

    async def request(
        self,
        method: str,
        url: Any,
        *,
        params: Any = None,
        headers: Any = None,
        json: Any = None,
        content: Any = None,
        data: Any = None,
        **kwargs: Any,
    ) -> AsyncVCRHttpResponse:
        eff_provider, req_payload, meta_req = self._build_request_record(
            method=method,
            url=url,
            params=params,
            headers=headers,
            json_body=json,
            content=content,
            data=data,
        )

        async def _execute() -> dict[str, Any]:
            if self._client is None:
                raise RuntimeError("No underlying async HTTP client configured")
            call_kwargs: dict[str, Any] = dict(kwargs)
            if params is not None:
                call_kwargs["params"] = params
            if headers is not None:
                call_kwargs["headers"] = headers
            if json is not None:
                call_kwargs["json"] = json
            if content is not None:
                call_kwargs["content"] = content
            if data is not None:
                call_kwargs["data"] = data
            req_fn = getattr(self._client, "request", None)
            if callable(req_fn):
                live_resp = await req_fn(method, url, **call_kwargs)
            elif callable(getattr(self._client, "send", None)):
                built_req = self.build_request(method, url, **call_kwargs)
                live_resp = await self._client.send(built_req, stream=False)
            else:
                raise RuntimeError(
                    "Underlying async HTTP client does not implement request() or send()"
                )
            try:
                raw_bytes = await _read_live_non_stream_bytes(live_resp)
                status = int(getattr(live_resp, "status_code", getattr(live_resp, "status", 200)))
                resp_headers = _extract_headers_dict(
                    getattr(live_resp, "headers", None), strip_hop_by_hop=True
                )
            finally:
                await _aclose_if_possible(live_resp)
            return _build_buffered_response_record(
                status_code=status,
                headers=resp_headers,
                raw_bytes=raw_bytes,
                scrub_enabled=self._vcr.scrub_enabled,
            )

        interaction = await self._vcr.ainteract("http.fetch", eff_provider, req_payload, _execute)
        return self._interaction_to_response(interaction, request_meta=meta_req, pre_read=True)

    def stream(
        self,
        method: str,
        url: Any,
        *,
        params: Any = None,
        headers: Any = None,
        json: Any = None,
        content: Any = None,
        data: Any = None,
        **kwargs: Any,
    ) -> AsyncVCRStreamContext:
        async def _enter() -> AsyncVCRHttpResponse:
            # Snapshot request state at context entry so record & live transport stay identical.
            eff_provider, req_payload, meta_req = self._build_request_record(
                method=method,
                url=url,
                params=params,
                headers=headers,
                json_body=json,
                content=content,
                data=data,
            )

            if not self._vcr.is_recording_effective_mode():
                async def _never_execute() -> dict[str, Any]:
                    raise AssertionError("live stream must not execute outside recording mode")

                interaction = await self._vcr.ainteract(
                    "http.fetch", eff_provider, req_payload, _never_execute
                )
                return self._interaction_to_response(
                    interaction, request_meta=meta_req, pre_read=False
                )

            if self._client is None:
                raise RuntimeError("No underlying async HTTP client configured")

            call_kwargs: dict[str, Any] = dict(kwargs)
            if params is not None:
                call_kwargs["params"] = params
            if headers is not None:
                call_kwargs["headers"] = headers
            if json is not None:
                call_kwargs["json"] = json
            if content is not None:
                call_kwargs["content"] = content
            if data is not None:
                call_kwargs["data"] = data

            stream_fn = getattr(self._client, "stream", None)
            if callable(stream_fn):
                live_ctx = stream_fn(method, url, **call_kwargs)
                live_resp = await live_ctx.__aenter__()

                async def _close_ctx(exc_type: Any, exc: Any, tb: Any) -> None:
                    await live_ctx.__aexit__(exc_type, exc, tb)

                return self._wrap_live_streaming_response(
                    live_resp=live_resp,
                    live_close=_close_ctx,
                    eff_provider=eff_provider,
                    req_payload=req_payload,
                    meta_req=meta_req,
                )

            if callable(getattr(self._client, "send", None)):
                built_req = self.build_request(method, url, **call_kwargs)
                live_resp = await self._client.send(built_req, stream=True)

                async def _close_send(_exc_type: Any, _exc: Any, _tb: Any) -> None:
                    await _aclose_if_possible(live_resp)

                return self._wrap_live_streaming_response(
                    live_resp=live_resp,
                    live_close=_close_send,
                    eff_provider=eff_provider,
                    req_payload=req_payload,
                    meta_req=meta_req,
                )

            raise RuntimeError(
                "Underlying async HTTP client does not implement stream() or send()"
            )

        return AsyncVCRStreamContext(_enter)

    async def send(
        self,
        request: Any,
        *,
        stream: bool = False,
        **kwargs: Any,
    ) -> AsyncVCRHttpResponse:
        method = str(getattr(request, "method", "GET")).upper()
        raw_url = str(getattr(request, "url", ""))
        req_headers = _extract_headers_dict(getattr(request, "headers", None))

        raw_content: Any = None
        try:
            raw_content = getattr(request, "content", None)
        except Exception:
            raw_content = None
        if raw_content is None:
            aread = getattr(request, "aread", None)
            if callable(aread):
                raw_content = await aread()
            else:
                read = getattr(request, "read", None)
                if callable(read):
                    raw_content = read()

        eff_provider, req_payload, meta_req = self._build_request_record(
            method=method,
            url=raw_url,
            headers=req_headers or None,
            content=raw_content,
            merge_client_defaults=False,
        )

        if stream and self._vcr.is_recording_effective_mode():
            if self._client is None or not callable(getattr(self._client, "send", None)):
                raise RuntimeError("Underlying async HTTP client does not implement send()")
            live_resp = await self._client.send(request, stream=True, **kwargs)

            async def _close_send(_exc_type: Any, _exc: Any, _tb: Any) -> None:
                await _aclose_if_possible(live_resp)

            return self._wrap_live_streaming_response(
                live_resp=live_resp,
                live_close=_close_send,
                eff_provider=eff_provider,
                req_payload=req_payload,
                meta_req=meta_req,
            )

        async def _execute() -> dict[str, Any]:
            if self._client is None or not callable(getattr(self._client, "send", None)):
                raise RuntimeError("Underlying async HTTP client does not implement send()")
            live_resp = await self._client.send(request, stream=False, **kwargs)
            try:
                status = int(getattr(live_resp, "status_code", getattr(live_resp, "status", 200)))
                resp_headers = _extract_headers_dict(
                    getattr(live_resp, "headers", None), strip_hop_by_hop=True
                )
                raw_bytes = await _read_live_non_stream_bytes(live_resp)
            finally:
                await _aclose_if_possible(live_resp)
            return _build_buffered_response_record(
                status_code=status,
                headers=resp_headers,
                raw_bytes=raw_bytes,
                scrub_enabled=self._vcr.scrub_enabled,
            )

        interaction = await self._vcr.ainteract("http.fetch", eff_provider, req_payload, _execute)
        return self._interaction_to_response(
            interaction, request_meta=meta_req, pre_read=not stream
        )

    async def get(self, url: Any, **kwargs: Any) -> AsyncVCRHttpResponse:
        return await self.request("GET", url, **kwargs)

    async def post(self, url: Any, **kwargs: Any) -> AsyncVCRHttpResponse:
        return await self.request("POST", url, **kwargs)

    async def put(self, url: Any, **kwargs: Any) -> AsyncVCRHttpResponse:
        return await self.request("PUT", url, **kwargs)

    async def patch(self, url: Any, **kwargs: Any) -> AsyncVCRHttpResponse:
        return await self.request("PATCH", url, **kwargs)

    async def delete(self, url: Any, **kwargs: Any) -> AsyncVCRHttpResponse:
        return await self.request("DELETE", url, **kwargs)

    async def head(self, url: Any, **kwargs: Any) -> AsyncVCRHttpResponse:
        return await self.request("HEAD", url, **kwargs)

    async def options(self, url: Any, **kwargs: Any) -> AsyncVCRHttpResponse:
        return await self.request("OPTIONS", url, **kwargs)

    async def aclose(self) -> None:
        self._closed = True
        if self._client is not None:
            await _aclose_if_possible(self._client)

    async def __aenter__(self) -> AsyncVCRHttpClient:
        aenter = getattr(self._client, "__aenter__", None)
        if callable(aenter):
            await aenter()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self._closed = True
        aexit = getattr(self._client, "__aexit__", None)
        if callable(aexit):
            await aexit(exc_type, exc, tb)
        else:
            await self.aclose()


def wrap_async_http_client(
    vcr: CassetteVCR,
    client: Any,
    *,
    provider: str | None = None,
) -> AsyncVCRHttpClient:
    """Wrap an httpx.AsyncClient-compatible client for async HTTP & streaming VCR replay."""
    return AsyncVCRHttpClient(vcr, client, provider=provider)
