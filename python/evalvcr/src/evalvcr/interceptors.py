# python/evalvcr/src/evalvcr/interceptors.py
# language: Python >= 3.10 | zero external deps | MCP JSON-RPC, HTTP, and LLM client wrappers

from __future__ import annotations

import copy
import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

from evalvcr.cassette import CassetteVCR

_TRANSPORT_ONLY_KWARGS: frozenset[str] = frozenset({"extra_headers", "timeout"})


def _is_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _is_number(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool)


def _default_http_transport(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    body: Any = None,
    timeout: float = 30.0,
) -> dict[str, Any]:
    data_bytes: bytes | None = None
    req_headers = dict(headers or {})
    if body is not None:
        if isinstance(body, (bytes, bytearray)):
            data_bytes = bytes(body)
        elif isinstance(body, str):
            data_bytes = body.encode("utf-8")
        else:
            data_bytes = json.dumps(body, ensure_ascii=False).encode("utf-8")
            req_headers.setdefault("content-type", "application/json")

    req = urllib.request.Request(
        url=url,
        data=data_bytes,
        headers=req_headers,
        method=method.upper(),
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw_text = resp.read().decode("utf-8", errors="replace")
            try:
                parsed_body: Any = json.loads(raw_text)
            except json.JSONDecodeError:
                parsed_body = raw_text
            return {
                "status": resp.status,
                "headers": {k.lower(): v for k, v in resp.headers.items()},
                "body": parsed_body,
            }
    except urllib.error.HTTPError as err:
        raw_text = err.read().decode("utf-8", errors="replace") if err.fp else ""
        try:
            parsed_err: Any = json.loads(raw_text) if raw_text else raw_text
        except json.JSONDecodeError:
            parsed_err = raw_text
        return {
            "status": err.code,
            "headers": {k.lower(): v for k, v in err.headers.items()} if err.headers else {},
            "body": parsed_err,
        }


def wrap_http_call(
    vcr: CassetteVCR,
    transport: Callable[..., dict[str, Any]] | None = None,
    *,
    provider: str | None = None,
) -> Callable[..., dict[str, Any]]:
    sender = transport or _default_http_transport

    def _call(
        url: str,
        *,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        body: Any = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        req_payload: dict[str, Any] = {"method": method.upper(), "target": url}
        if headers is not None:
            req_payload["headers"] = dict(headers)
        if body is not None:
            req_payload["body"] = body
        eff_provider = provider or (urllib.parse.urlparse(url).hostname or "http")

        def _execute() -> dict[str, Any]:
            res = sender(method.upper(), url, headers=headers, body=body, **kwargs)
            return {
                "response": {
                    "status": res.get("status", 200),
                    "headers": res.get("headers", {}),
                    "body": res.get("body"),
                }
            }

        interaction = vcr.interact("http.fetch", eff_provider, req_payload, _execute)
        return _safe_deepcopy(dict(interaction["response"]))

    return _call


def _wrap_mcp(
    vcr: CassetteVCR,
    handler: Callable[[dict[str, Any]], dict[str, Any]],
    *,
    kind: str,
    transport_name: str,
    provider: str,
    target: str,
) -> Callable[..., dict[str, Any]]:
    next_id = 0

    def _call(
        method: str,
        params: Any = None,
        *,
        request_id: str | int | None = None,
    ) -> dict[str, Any]:
        nonlocal next_id
        if request_id is None:
            next_id += 1
            rpc_id: str | int = next_id
        else:
            rpc_id = request_id

        rpc_payload: dict[str, Any] = {"jsonrpc": "2.0", "id": rpc_id, "method": method}
        if params is not None:
            rpc_payload["params"] = params

        req_record: dict[str, Any] = {
            "method": "POST",
            "target": target,
            "mcp": {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "method": method,
                **({"params": params} if params is not None else {}),
                "transport": transport_name,
            },
        }

        def _execute() -> dict[str, Any]:
            raw_resp = handler(rpc_payload)
            mcp_resp: dict[str, Any] = {"jsonrpc": "2.0", "id": raw_resp.get("id", rpc_id)}
            if "error" in raw_resp and raw_resp["error"] is not None:
                mcp_resp["error"] = raw_resp["error"]
            else:
                mcp_resp["result"] = raw_resp.get("result")
            return {"response": {"mcp": mcp_resp}}

        interaction = vcr.interact(kind, provider, req_record, _execute)
        mcp_out = _safe_deepcopy(dict(interaction["response"].get("mcp") or {}))
        mcp_out["id"] = rpc_id
        return mcp_out

    return _call


def wrap_mcp_stdio(
    vcr: CassetteVCR,
    handler: Callable[[dict[str, Any]], dict[str, Any]],
    *,
    provider: str = "mcp-stdio",
    target: str = "stdio://mcp",
) -> Callable[..., dict[str, Any]]:
    return _wrap_mcp(
        vcr,
        handler,
        kind="mcp.stdio",
        transport_name="stdio",
        provider=provider,
        target=target,
    )


def wrap_mcp_http(
    vcr: CassetteVCR,
    handler: Callable[[dict[str, Any]], dict[str, Any]],
    *,
    provider: str = "mcp-http",
    target: str = "http://localhost/mcp",
) -> Callable[..., dict[str, Any]]:
    return _wrap_mcp(
        vcr,
        handler,
        kind="mcp.http",
        transport_name="streamable-http",
        provider=provider,
        target=target,
    )


def _safe_deepcopy(value: Any) -> Any:
    try:
        return copy.deepcopy(value)
    except Exception:
        try:
            return json.loads(json.dumps(value))
        except Exception:
            return value


def _extract_usage(resp: Any) -> dict[str, Any] | None:
    if not isinstance(resp, dict):
        return None
    usage = resp.get("usage")
    if not isinstance(usage, dict):
        return None
    raw_in = next(
        (usage[k] for k in ("inputTokens", "input_tokens", "prompt_tokens") if _is_int(usage.get(k))),
        None,
    )
    raw_out = next(
        (usage[k] for k in ("outputTokens", "output_tokens", "completion_tokens") if _is_int(usage.get(k))),
        None,
    )
    raw_total = next(
        (usage[k] for k in ("totalTokens", "total_tokens") if _is_int(usage.get(k))),
        None,
    )
    if raw_total is None and raw_in is not None and raw_out is not None:
        raw_total = raw_in + raw_out
    raw_cost = next(
        (usage[k] for k in ("costUsd", "cost_usd") if _is_number(usage.get(k))),
        None,
    )
    if raw_in is None and raw_out is None and raw_total is None and raw_cost is None:
        return None
    out: dict[str, Any] = {}
    if raw_in is not None:
        out["inputTokens"] = raw_in
    if raw_out is not None:
        out["outputTokens"] = raw_out
    if raw_total is not None:
        out["totalTokens"] = raw_total
    if raw_cost is not None:
        out["costUsd"] = float(raw_cost)
    return out


class _ReplayObject(dict):
    """Dict that also supports nested attribute access for replayed SDK bodies."""

    def __getattr__(self, name: str) -> Any:
        try:
            value = self[name]
        except KeyError as exc:
            raise AttributeError(name) from exc
        return _as_replay_object(value)

    def __getitem__(self, key: Any) -> Any:
        return _as_replay_object(dict.__getitem__(self, key))


def _as_replay_object(value: Any) -> Any:
    if isinstance(value, _ReplayObject):
        return value
    if isinstance(value, dict):
        return _ReplayObject(value)
    if isinstance(value, list):
        return [_as_replay_object(item) for item in value]
    return value


class _WrappedNamespace:
    def __init__(
        self,
        attrs: dict[str, Any],
        target: Any = None,
        *,
        passthrough: bool = False,
    ) -> None:
        self._evalvcr_target = target
        self._evalvcr_passthrough = passthrough
        for k, v in attrs.items():
            setattr(self, k, v)

    def __getattr__(self, name: str) -> Any:
        if name.startswith("_"):
            raise AttributeError(name)
        target = object.__getattribute__(self, "_evalvcr_target")
        passthrough = object.__getattribute__(self, "_evalvcr_passthrough")
        if target is None or target is self or not passthrough:
            raise AttributeError(f"{type(self).__name__!r} object has no attribute {name!r}")
        return getattr(target, name)


class _ReplayStream:
    """Iterator and context manager wrapper matching OpenAI/Anthropic Python streams."""

    def __init__(self, chunks: list[Any], final_text: str = "") -> None:
        self._chunks = [_safe_deepcopy(c) for c in chunks]
        self._iter = iter(self._chunks)
        self._final_text = final_text

    def __iter__(self) -> _ReplayStream:
        return self

    def __next__(self) -> Any:
        return _as_replay_object(next(self._iter))

    def __enter__(self) -> _ReplayStream:
        return self

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> bool:
        return False

    @property
    def text_stream(self) -> Any:
        for item in self:
            if not isinstance(item, dict):
                continue
            if item.get("type") == "content_block_delta":
                delta = item.get("delta")
                if isinstance(delta, dict) and isinstance(delta.get("text"), str):
                    yield delta["text"]
                continue
            t, _fb, _fin, _u = _extract_openai_chunk(item, {})
            if t is not None:
                yield t

    def get_final_text(self) -> str:
        if self._final_text:
            return self._final_text
        extracted, _calls, _finish, _usage = _extract_stream_meta(self._chunks)
        return extracted or ""

    def get_final_message(self) -> dict[str, Any]:
        text = self._final_text
        tool_calls: list[dict[str, Any]] = []
        finish_reason: str | None = None
        if self._chunks:
            extracted, calls, finish, _usage = _extract_stream_meta(self._chunks)
            if not text and isinstance(extracted, str):
                text = extracted
            tool_calls = calls
            finish_reason = finish
        message: dict[str, Any] = {"role": "assistant", "content": text}
        if tool_calls:
            message["tool_calls"] = tool_calls
        if finish_reason is not None:
            message["finish_reason"] = finish_reason
        return message

    def close(self) -> None:
        self._iter = iter(())


def _parse_tool_args_json(raw_args: Any) -> Any:
    if not isinstance(raw_args, str):
        return raw_args if raw_args is not None else {}
    trimmed = raw_args.strip()
    if not trimmed:
        return {}
    try:
        return json.loads(trimmed)
    except json.JSONDecodeError:
        return raw_args


def _serialize_stream_chunk(chunk: Any) -> Any:
    if isinstance(chunk, dict):
        return chunk
    if callable(getattr(chunk, "model_dump", None)):
        try:
            return chunk.model_dump(mode="json", exclude_none=True)
        except TypeError:
            return chunk.model_dump()
    if callable(getattr(chunk, "to_json_dict", None)):
        return chunk.to_json_dict()
    return chunk


def _get_recorded_stream_chunks(interaction: dict[str, Any]) -> list[Any]:
    resp = interaction.get("response")
    if not isinstance(resp, dict):
        return []
    sdk = resp.get("sdk")
    if isinstance(sdk, dict) and isinstance(sdk.get("chunks"), list):
        return list(sdk["chunks"])
    body = resp.get("body")
    if isinstance(body, list):
        return list(body)
    return []


def _merge_openai_delta_tools(delta: Any, acc: dict[int, dict[str, Any]]) -> None:
    if not isinstance(delta, dict) or not isinstance(delta.get("tool_calls"), list):
        return
    for i, tc in enumerate(delta["tool_calls"]):
        if not isinstance(tc, dict):
            continue
        idx = tc["index"] if _is_int(tc.get("index")) else i
        entry = acc.setdefault(idx, {"id": None, "ids": set(), "name": "", "args": []})
        if isinstance(tc.get("id"), str) and tc["id"]:
            entry["id"] = tc["id"]
            entry["ids"].add(tc["id"])
        fn = tc.get("function")
        if isinstance(fn, dict):
            if isinstance(fn.get("name"), str) and fn["name"]:
                entry["name"] = fn["name"]
            if isinstance(fn.get("arguments"), str):
                entry["args"].append(fn["arguments"])


def _merge_responses_stream_tool_call(item: dict[str, Any], tool_acc: dict[int, dict[str, Any]]) -> None:
    raw_item = item.get("item", item)
    call_item = raw_item if isinstance(raw_item, dict) else item
    if call_item.get("type") != "function_call" and not isinstance(call_item.get("arguments"), str):
        return
    aliases = [
        value
        for value in (
            call_item.get("call_id"),
            call_item.get("item_id"),
            call_item.get("id"),
            item.get("call_id"),
            item.get("item_id"),
            item.get("id"),
        )
        if isinstance(value, str) and value
    ]
    call_key = next(
        (value for value in (call_item.get("call_id"), item.get("call_id"), *aliases) if isinstance(value, str) and value),
        None,
    )
    idx = next(
        (
            k
            for k, existing in tool_acc.items()
            if any(alias == existing.get("id") or alias in existing.get("ids", ()) for alias in aliases)
        ),
        None,
    ) if aliases else None
    if idx is None:
        idx = len(tool_acc)
    entry = tool_acc.setdefault(idx, {"id": call_key, "ids": set(), "name": "", "args": []})
    entry.setdefault("ids", set()).update(aliases)
    if isinstance(call_item.get("call_id"), str) and call_item["call_id"]:
        entry["id"] = call_item["call_id"]
    elif isinstance(item.get("call_id"), str) and item["call_id"]:
        entry["id"] = item["call_id"]
    elif not entry.get("id") and call_key:
        entry["id"] = call_key
    if isinstance(call_item.get("name"), str):
        entry["name"] = call_item["name"]
    if isinstance(call_item.get("arguments"), str):
        entry["args"] = [call_item["arguments"]]


def _extract_openai_chunk(
    item: dict[str, Any],
    tool_acc: dict[int, dict[str, Any]],
) -> tuple[str | None, str | None, str | None, dict[str, Any] | None]:
    text: str | None = None
    fallback_text: str | None = None
    finish_reason: str | None = None
    usage = _extract_usage(item)

    choices = item.get("choices")
    if isinstance(choices, list) and choices and isinstance(choices[0], dict):
        first = choices[0]
        delta = first.get("delta")
        if isinstance(delta, dict) and isinstance(delta.get("content"), str):
            text = delta["content"]
        _merge_openai_delta_tools(delta, tool_acc)
        if isinstance(first.get("finish_reason"), str):
            finish_reason = first["finish_reason"]

    ev_type = item.get("type") if isinstance(item.get("type"), str) else None
    if text is None:
        if isinstance(item.get("delta"), str) and ev_type in (None, "response.output_text.delta"):
            text = item["delta"]
        elif isinstance(item.get("output_text"), str):
            fallback_text = item["output_text"]
    if ev_type in {"response.output_item.done", "response.function_call_arguments.done"}:
        _merge_responses_stream_tool_call(item, tool_acc)

    if isinstance(item.get("status"), str):
        finish_reason = item["status"]

    nested = item.get("response")
    if isinstance(nested, dict):
        if isinstance(nested.get("status"), str):
            finish_reason = nested["status"]
        nested_usage = _extract_usage(nested)
        if nested_usage is not None:
            usage = nested_usage

    return text, fallback_text, finish_reason, usage


def _update_anthropic_tool_acc(item: dict[str, Any], acc: dict[int, dict[str, Any]]) -> None:
    idx = item["index"] if _is_int(item.get("index")) else 0
    if item.get("type") == "content_block_start":
        block = item.get("content_block")
        if isinstance(block, dict) and block.get("type") == "tool_use":
            acc[idx] = {
                "id": block.get("id") if isinstance(block.get("id"), str) else None,
                "name": block["name"] if isinstance(block.get("name"), str) else "unknown",
                "initial": block.get("input"),
                "args": [],
            }
        return
    if item.get("type") == "content_block_delta":
        delta = item.get("delta")
        if (
            isinstance(delta, dict)
            and delta.get("type") == "input_json_delta"
            and isinstance(delta.get("partial_json"), str)
            and idx in acc
        ):
            acc[idx]["args"].append(delta["partial_json"])


def _extract_anthropic_event(
    item: dict[str, Any],
) -> tuple[str | None, str | None, int | None, int | None]:
    ev_type = item.get("type")
    if ev_type == "content_block_delta":
        delta = item.get("delta")
        text = delta.get("text") if isinstance(delta, dict) else None
        return (text if isinstance(text, str) else None), None, None, None
    if ev_type == "message_start":
        msg = item.get("message")
        usage = msg.get("usage") if isinstance(msg, dict) else None
        in_tok = usage.get("input_tokens") if isinstance(usage, dict) else None
        return None, None, (in_tok if _is_int(in_tok) else None), None
    if ev_type == "message_delta":
        delta = item.get("delta")
        stop = delta.get("stop_reason") if isinstance(delta, dict) else None
        usage = item.get("usage")
        out_tok = usage.get("output_tokens") if isinstance(usage, dict) else None
        return (
            None,
            (stop if isinstance(stop, str) else None),
            None,
            (out_tok if _is_int(out_tok) else None),
        )
    return None, None, None, None


def _build_token_usage(in_tok: int | None, out_tok: int | None) -> dict[str, Any] | None:
    if in_tok is None and out_tok is None:
        return None
    usage: dict[str, Any] = {}
    if in_tok is not None:
        usage["inputTokens"] = in_tok
    if out_tok is not None:
        usage["outputTokens"] = out_tok
    if in_tok is not None and out_tok is not None:
        usage["totalTokens"] = in_tok + out_tok
    return usage


def _finalize_stream_tools(acc: dict[int, dict[str, Any]]) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []
    for idx in sorted(acc):
        entry = acc[idx]
        joined = "".join(entry["args"])
        parsed_args = _parse_tool_args_json(joined) if joined else (entry.get("initial") or {})
        call: dict[str, Any] = {
            "name": entry["name"] or "unknown",
            "args": parsed_args,
        }
        emitted = entry.get("id") if isinstance(entry.get("id"), str) and entry.get("id") else None
        if emitted:
            call["id"] = emitted
        calls.append(call)
    return calls


def _extract_stream_meta(
    chunks: list[Any],
) -> tuple[str | None, list[dict[str, Any]], str | None, dict[str, Any] | None]:
    texts: list[str] = []
    fallback_text: str | None = None
    finish_reason: str | None = None
    usage: dict[str, Any] | None = None
    ant_in: int | None = None
    ant_out: int | None = None
    tool_acc: dict[int, dict[str, Any]] = {}

    for item in chunks:
        if not isinstance(item, dict):
            continue
        if item.get("type") in {"content_block_start", "content_block_delta", "message_start", "message_delta"}:
            _update_anthropic_tool_acc(item, tool_acc)
            t, fin, in_t, out_t = _extract_anthropic_event(item)
            if t is not None:
                texts.append(t)
            if fin is not None:
                finish_reason = fin
            if in_t is not None:
                ant_in = in_t
            if out_t is not None:
                ant_out = out_t
        else:
            t, fb, fin, chunk_usage = _extract_openai_chunk(item, tool_acc)
            if t is not None:
                texts.append(t)
            if fb is not None:
                fallback_text = fb
            if fin is not None:
                finish_reason = fin
            if chunk_usage is not None:
                usage = chunk_usage

    if usage is None:
        usage = _build_token_usage(ant_in, ant_out)
    resolved_text = "".join(texts) if texts else fallback_text
    return resolved_text, _finalize_stream_tools(tool_acc), finish_reason, usage


def _extract_non_stream_sdk(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        return {}
    sdk_resp: dict[str, Any] = {}
    if isinstance(raw.get("text"), str):
        sdk_resp["text"] = raw["text"]
    if isinstance(raw.get("toolCalls"), list):
        sdk_resp["toolCalls"] = raw["toolCalls"]
    if isinstance(raw.get("finishReason"), str):
        sdk_resp["finishReason"] = raw["finishReason"]
    if isinstance(raw.get("stop_reason"), str) and "finishReason" not in sdk_resp:
        sdk_resp["finishReason"] = raw["stop_reason"]
    if isinstance(raw.get("status"), str) and "finishReason" not in sdk_resp:
        sdk_resp["finishReason"] = raw["status"]
    if isinstance(raw.get("output"), list):
        texts: list[str] = []
        calls: list[dict[str, Any]] = []
        for item in raw["output"]:
            if not isinstance(item, dict):
                continue
            if item.get("type") in {"function_call", "tool_call"}:
                calls.append({
                    **({"id": item["call_id"]} if isinstance(item.get("call_id"), str) else {"id": item["id"]} if isinstance(item.get("id"), str) else {}),
                    "name": str(item.get("name") or item.get("tool_name") or "unknown"),
                    "args": _parse_tool_args_json(item.get("arguments", item.get("input"))),
                })
            if isinstance(item.get("text"), str):
                texts.append(item["text"])
            content = item.get("content")
            if isinstance(content, list):
                texts.extend(
                    part["text"]
                    for part in content
                    if isinstance(part, dict) and isinstance(part.get("text"), str)
                )
        if texts:
            sdk_resp["text"] = "".join(texts)
        elif isinstance(raw.get("output_text"), str) and "text" not in sdk_resp:
            sdk_resp["text"] = raw["output_text"]
        if calls and "toolCalls" not in sdk_resp:
            sdk_resp["toolCalls"] = calls
    elif isinstance(raw.get("output_text"), str) and "text" not in sdk_resp:
        sdk_resp["text"] = raw["output_text"]

    choices = raw.get("choices")
    if isinstance(choices, list) and choices and isinstance(choices[0], dict):
        msg = choices[0].get("message")
        if isinstance(msg, dict) and isinstance(msg.get("content"), str) and "text" not in sdk_resp:
            sdk_resp["text"] = msg["content"]
        if isinstance(choices[0].get("finish_reason"), str) and "finishReason" not in sdk_resp:
            sdk_resp["finishReason"] = choices[0]["finish_reason"]
        if isinstance(msg, dict) and isinstance(msg.get("tool_calls"), list) and "toolCalls" not in sdk_resp:
            calls = []
            for tc in msg["tool_calls"]:
                if not isinstance(tc, dict):
                    continue
                fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
                calls.append({
                    **({"id": tc["id"]} if isinstance(tc.get("id"), str) else {}),
                    "name": str(fn.get("name") or tc.get("name") or "unknown"),
                    "args": _parse_tool_args_json(fn.get("arguments")),
                })
            if calls:
                sdk_resp["toolCalls"] = calls

    content = raw.get("content")
    if isinstance(content, list):
        if "text" not in sdk_resp:
            parts = [b["text"] for b in content if isinstance(b, dict) and b.get("type") == "text" and isinstance(b.get("text"), str)]
            if parts:
                sdk_resp["text"] = "".join(parts)
        if "toolCalls" not in sdk_resp:
            calls = []
            for block in content:
                if not isinstance(block, dict) or block.get("type") not in ("tool_use", "tool-call"):
                    continue
                calls.append({
                    **({"id": block["id"]} if isinstance(block.get("id"), str) else {}),
                    "name": str(block.get("name") or block.get("toolName") or "unknown"),
                    "args": block.get("input") if block.get("input") is not None else block.get("args") or {},
                })
            if calls:
                sdk_resp["toolCalls"] = calls
    return sdk_resp


def wrap_client(
    vcr: CassetteVCR,
    client: Any,
    *,
    adapter: str = "custom",
    provider: str | None = None,
) -> Any:
    """Wrap an OpenAI, Anthropic, Google GenAI, or generic callable LLM client with CassetteVCR."""

    def _invoke(
        fn: Callable[..., Any],
        *,
        kind: str,
        operation: str,
        target: str,
        kwargs: dict[str, Any],
        default_adapter: str,
        default_model: str | None,
        force_stream: bool = False,
    ) -> Any:
        eff_adapter = default_adapter if adapter == "custom" else adapter
        eff_provider = provider or eff_adapter
        raw_model = kwargs.get("model")
        model = raw_model if isinstance(raw_model, str) else default_model
        is_stream = force_stream or bool(kwargs.get("stream") is True)
        clean_kwargs = {k: v for k, v in kwargs.items() if k not in _TRANSPORT_ONLY_KWARGS}
        forward_kwargs = dict(kwargs)
        if force_stream and forward_kwargs.get("stream") is False:
            forward_kwargs.pop("stream", None)
        body_payload = {**clean_kwargs, "stream": True} if force_stream else clean_kwargs
        op_name = f"{operation}.stream" if (is_stream and not operation.endswith(".stream")) else operation
        req_record: dict[str, Any] = {
            "method": "POST",
            "target": target,
            "body": body_payload,
            "sdk": {
                "adapter": eff_adapter,
                "model": model,
                "operation": op_name,
            },
        }

        def _execute() -> dict[str, Any]:
            raw = fn(**forward_kwargs)
            if is_stream:
                if hasattr(raw, "__enter__") and hasattr(raw, "__exit__"):
                    with raw as stream_obj:
                        chunks = [_serialize_stream_chunk(item) for item in stream_obj]
                else:
                    chunks = [_serialize_stream_chunk(item) for item in raw]
                stream_text, stream_tools, finish_reason, stream_usage = _extract_stream_meta(chunks)
                sdk_resp: dict[str, Any] = {"chunks": chunks}
                if stream_text is not None:
                    sdk_resp["text"] = stream_text
                if stream_tools:
                    sdk_resp["toolCalls"] = stream_tools
                if finish_reason is not None:
                    sdk_resp["finishReason"] = finish_reason
                return {
                    "response": {"body": chunks, "sdk": sdk_resp},
                    **({"usage": stream_usage} if stream_usage is not None else {}),
                }

            serialized = _serialize_stream_chunk(raw)
            usage = _extract_usage(serialized)
            sdk_resp = _extract_non_stream_sdk(serialized)
            return {
                "response": {
                    "body": serialized,
                    **({"sdk": sdk_resp} if sdk_resp else {}),
                },
                **({"usage": usage} if usage is not None else {}),
            }

        interaction = vcr.interact(kind, eff_provider, req_record, _execute)
        if is_stream:
            recorded = _get_recorded_stream_chunks(interaction)
            sdk_block = interaction["response"].get("sdk")
            final_text = sdk_block.get("text", "") if isinstance(sdk_block, dict) else ""
            return _ReplayStream(recorded, final_text=final_text if isinstance(final_text, str) else "")
        body = interaction["response"].get("body")
        copied = _safe_deepcopy(body)
        if isinstance(copied, dict):
            replay = _as_replay_object(copied)
            if "output_text" not in replay and isinstance(replay.get("output"), list):
                texts = []
                for item in replay["output"]:
                    if not isinstance(item, dict):
                        continue
                    if isinstance(item.get("text"), str):
                        texts.append(item["text"])
                    content = item.get("content")
                    if isinstance(content, list):
                        texts.extend(
                            part["text"]
                            for part in content
                            if isinstance(part, dict) and isinstance(part.get("text"), str)
                        )
                if texts:
                    replay["output_text"] = "".join(texts)
            return replay
        return copied

    models_ns = getattr(client, "models", None)
    has_gemini_models = models_ns is not None and (
        hasattr(models_ns, "generate_content") or hasattr(models_ns, "generate_content_stream")
    )
    has_sdk_ns = (
        hasattr(client, "messages")
        or hasattr(client, "chat")
        or hasattr(client, "responses")
        or has_gemini_models
    )
    if callable(client) and not has_sdk_ns:
        def _wrapped_callable(**kwargs: Any) -> Any:
            return _invoke(
                client,
                kind="llm.chat",
                operation="generate",
                target=f"sdk://{provider or adapter}/generate",
                kwargs=kwargs,
                default_adapter=adapter,
                default_model=None,
            )

        return _wrapped_callable

    attrs: dict[str, Any] = {}
    if hasattr(client, "messages") and (
        hasattr(client.messages, "create") or hasattr(client.messages, "stream")
    ):
        msg_attrs: dict[str, Any] = {}
        if hasattr(client.messages, "create"):
            msg_create = client.messages.create
            msg_attrs["create"] = lambda **kwargs: _invoke(
                msg_create,
                kind="llm.chat",
                operation="messages.create",
                target="https://api.anthropic.com/v1/messages",
                kwargs=kwargs,
                default_adapter="anthropic",
                default_model="claude",
            )
        if hasattr(client.messages, "stream"):
            msg_stream = client.messages.stream
            msg_attrs["stream"] = lambda **kwargs: _invoke(
                msg_stream,
                kind="llm.chat",
                operation="messages.stream",
                target="https://api.anthropic.com/v1/messages",
                kwargs=kwargs,
                default_adapter="anthropic",
                default_model="claude",
                force_stream=True,
            )
        attrs["messages"] = _WrappedNamespace(msg_attrs, target=client.messages)

    if hasattr(client, "chat") and hasattr(client.chat, "completions") and hasattr(
        client.chat.completions, "create"
    ):
        comp_create = client.chat.completions.create
        attrs["chat"] = _WrappedNamespace(
            {
                "completions": _WrappedNamespace(
                    {
                        "create": lambda **kwargs: _invoke(
                            comp_create,
                            kind="llm.chat",
                            operation="chat.completions.create",
                            target="https://api.openai.com/v1/chat/completions",
                            kwargs=kwargs,
                            default_adapter="openai",
                            default_model="gpt",
                        )
                    },
                    target=client.chat.completions,
                )
            },
            target=client.chat,
        )

    if hasattr(client, "responses") and hasattr(client.responses, "create"):
        resp_create = client.responses.create
        attrs["responses"] = _WrappedNamespace(
            {
                "create": lambda **kwargs: _invoke(
                    resp_create,
                    kind="llm.responses",
                    operation="responses.create",
                    target="https://api.openai.com/v1/responses",
                    kwargs=kwargs,
                    default_adapter="openai",
                    default_model="gpt",
                )
            },
            target=client.responses,
        )

    if hasattr(client, "models") and (
        hasattr(client.models, "generate_content")
        or hasattr(client.models, "generate_content_stream")
    ):
        gemini_wrapped = wrap_google_genai(vcr, client)
        attrs["models"] = gemini_wrapped.models

    return _WrappedNamespace(attrs)


class GeminiReplayResponse(dict[str, Any]):
    """JSON-serializable dict supporting attribute access matching `google-genai` responses."""

    def __getattr__(self, name: str) -> Any:
        aliases = {
            "function_calls": ("functionCalls", "function_calls"),
            "usage_metadata": ("usageMetadata", "usage_metadata"),
            "candidates": ("candidates",),
        }
        if name in aliases:
            for key in aliases[name]:
                if key in self:
                    return _as_replay_object(self[key])
            return [] if name != "usage_metadata" else None
        snake = "".join("_" + ch.lower() if ch.isupper() else ch for ch in name).lstrip("_")
        camel = "".join(part.capitalize() if idx else part for idx, part in enumerate(name.split("_")))
        for key in (name, snake, camel):
            if key in self:
                return _as_replay_object(self[key])
        raise AttributeError(name)

    @property
    def text(self) -> str | None:
        val = self.get("text")
        return val if isinstance(val, str) else None

    @property
    def candidates(self) -> list[Any]:
        val = self.get("candidates")
        return val if isinstance(val, list) else []

    @property
    def function_calls(self) -> list[Any]:
        val = self.get("functionCalls", self.get("function_calls"))
        return val if isinstance(val, list) else []

    @property
    def usage_metadata(self) -> dict[str, Any] | None:
        val = self.get("usageMetadata", self.get("usage_metadata"))
        return val if isinstance(val, dict) else None


def _normalize_gemini_model(raw_model: Any) -> str:
    if not isinstance(raw_model, str) or not raw_model.strip():
        return "gemini"
    trimmed = raw_model.strip()
    stripped = trimmed[7:].strip() if trimmed.startswith("models/") else trimmed
    return stripped or "gemini"


def _extract_gemini_usage(resp: dict[str, Any]) -> dict[str, Any] | None:
    usage = resp.get("usageMetadata") or resp.get("usage_metadata")
    if not isinstance(usage, dict):
        return None
    in_tok = usage.get("promptTokenCount", usage.get("prompt_token_count"))
    out_tok = usage.get("candidatesTokenCount", usage.get("candidates_token_count"))
    total_tok = usage.get("totalTokenCount", usage.get("total_token_count"))
    if total_tok is None and _is_int(in_tok) and _is_int(out_tok):
        total_tok = in_tok + out_tok
    if in_tok is None and out_tok is None and total_tok is None:
        return None
    out: dict[str, Any] = {}
    if _is_int(in_tok):
        out["inputTokens"] = in_tok
    if _is_int(out_tok):
        out["outputTokens"] = out_tok
    if _is_int(total_tok):
        out["totalTokens"] = total_tok
    return out or None


def _extract_gemini_parts(resp: dict[str, Any]) -> tuple[list[str], list[dict[str, Any]], str | None]:
    candidates = resp.get("candidates")
    if not isinstance(candidates, list) or not candidates or not isinstance(candidates[0], dict):
        return [], [], None
    first = candidates[0]
    finish_reason = first.get("finishReason", first.get("finish_reason"))
    content = first.get("content")
    parts = content.get("parts") if isinstance(content, dict) else None
    if not isinstance(parts, list):
        return [], [], finish_reason if isinstance(finish_reason, str) else None

    texts: list[str] = []
    tool_calls: list[dict[str, Any]] = []
    for part in parts:
        if not isinstance(part, dict):
            continue
        if isinstance(part.get("text"), str) and part.get("thought") is not True:
            texts.append(part["text"])
        fc = part.get("functionCall", part.get("function_call"))
        if isinstance(fc, dict):
            fc_name = fc.get("name")
            call: dict[str, Any] = {
                "name": fc_name if isinstance(fc_name, str) else "unknown",
                "args": fc.get("args") if fc.get("args") is not None else {},
            }
            if isinstance(fc.get("id"), str):
                call["id"] = fc["id"]
            tool_calls.append(call)
    return texts, tool_calls, finish_reason if isinstance(finish_reason, str) else None


def _extract_gemini_sdk_info(resp: dict[str, Any]) -> dict[str, Any]:
    texts, cand_calls, finish_reason = _extract_gemini_parts(resp)
    direct_text = resp.get("text") if isinstance(resp.get("text"), str) else None
    text = direct_text if direct_text is not None else ("".join(texts) if texts else None)

    prop_calls_raw = resp.get("functionCalls", resp.get("function_calls"))
    prop_calls: list[dict[str, Any]] = []
    if isinstance(prop_calls_raw, list):
        for item in prop_calls_raw:
            if isinstance(item, dict):
                item_name = item.get("name")
                call: dict[str, Any] = {
                    "name": item_name if isinstance(item_name, str) else "unknown",
                    "args": item.get("args") if item.get("args") is not None else {},
                }
                if isinstance(item.get("id"), str):
                    call["id"] = item["id"]
                prop_calls.append(call)

    tool_calls = prop_calls if prop_calls else cand_calls
    info: dict[str, Any] = {}
    if text is not None:
        info["text"] = text
    if tool_calls:
        info["toolCalls"] = tool_calls
    if finish_reason is not None:
        info["finishReason"] = finish_reason
    return info


def _serialize_gemini_response(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        data = dict(raw)
    elif callable(getattr(raw, "model_dump", None)):
        try:
            data = raw.model_dump(mode="json", by_alias=True, exclude_none=True)
        except TypeError:
            data = raw.model_dump()
    elif callable(getattr(raw, "to_json_dict", None)):
        data = dict(raw.to_json_dict())
    else:
        data = {}
        for attr, key in (
            ("text", "text"),
            ("candidates", "candidates"),
            ("function_calls", "functionCalls"),
            ("functionCalls", "functionCalls"),
            ("usage_metadata", "usageMetadata"),
            ("usageMetadata", "usageMetadata"),
            ("model_version", "modelVersion"),
            ("modelVersion", "modelVersion"),
        ):
            try:
                val = getattr(raw, attr, None)
            except Exception:
                val = None
            if val is not None and key not in data:
                data[key] = val

    if not isinstance(raw, dict):
        try:
            raw_text = getattr(raw, "text", None)
        except Exception:
            raw_text = None
        if isinstance(raw_text, str) and "text" not in data:
            data["text"] = raw_text

    sdk_info = _extract_gemini_sdk_info(data)
    if "text" in sdk_info and "text" not in data:
        data["text"] = sdk_info["text"]
    if "toolCalls" in sdk_info and "functionCalls" not in data:
        data["functionCalls"] = sdk_info["toolCalls"]
    return data


def _build_gemini_fallback(model: str, sdk_resp: dict[str, Any] | None) -> GeminiReplayResponse:
    sdk = sdk_resp or {}
    parts: list[dict[str, Any]] = []
    sdk_text = sdk.get("text")
    if isinstance(sdk_text, str):
        parts.append({"text": sdk_text})
    for tc in sdk.get("toolCalls") or []:
        if isinstance(tc, dict):
            tc_name = tc.get("name")
            parts.append(
                {
                    "functionCall": {
                        **({"id": tc["id"]} if isinstance(tc.get("id"), str) else {}),
                        "name": tc_name if isinstance(tc_name, str) else "unknown",
                        "args": tc.get("args") if tc.get("args") is not None else {},
                    }
                }
            )
    fin = sdk.get("finishReason")
    payload: dict[str, Any] = {
        "modelVersion": model,
        "text": sdk_text if isinstance(sdk_text, str) else "",
        "candidates": [
            {
                "content": {"role": "model", "parts": parts},
                "finishReason": fin if isinstance(fin, str) else "STOP",
            }
        ],
    }
    if sdk.get("toolCalls"):
        payload["functionCalls"] = sdk["toolCalls"]
    return GeminiReplayResponse(payload)


def wrap_google_genai(vcr: CassetteVCR, client: Any, *, passthrough: bool | None = None) -> Any:
    """Wrap a `google-genai` Client (`client.models.generate_content` & `generate_content_stream`)."""
    models_obj = getattr(client, "models", None)
    if models_obj is None:
        raise TypeError("Expected a google-genai client with a .models attribute")

    model_attrs: dict[str, Any] = {}

    if hasattr(models_obj, "generate_content"):
        orig_generate = models_obj.generate_content

        def _generate_content(**kwargs: Any) -> GeminiReplayResponse:
            model = _normalize_gemini_model(kwargs.get("model"))
            req_record: dict[str, Any] = {
                "method": "POST",
                "target": f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
                "body": kwargs,
                "sdk": {
                    "adapter": "google-genai",
                    "model": model,
                    "operation": "models.generateContent",
                },
            }

            def _execute() -> dict[str, Any]:
                raw = orig_generate(**kwargs)
                serialized = _serialize_gemini_response(raw)
                sdk_info = _extract_gemini_sdk_info(serialized)
                usage = _extract_gemini_usage(serialized)
                return {
                    "response": {
                        "body": serialized,
                        **({"sdk": sdk_info} if sdk_info else {}),
                    },
                    **({"usage": usage} if usage is not None else {}),
                }

            interaction = vcr.interact("llm.chat", "google", req_record, _execute)
            body = interaction["response"].get("body")
            if isinstance(body, dict):
                return GeminiReplayResponse(_safe_deepcopy(body))
            return _build_gemini_fallback(model, interaction["response"].get("sdk"))

        model_attrs["generate_content"] = _generate_content

    if hasattr(models_obj, "generate_content_stream"):
        orig_stream = models_obj.generate_content_stream

        def _generate_content_stream(**kwargs: Any) -> Any:
            model = _normalize_gemini_model(kwargs.get("model"))
            req_record: dict[str, Any] = {
                "method": "POST",
                "target": f"https://generativelanguage.googleapis.com/v1beta/models/{model}:streamGenerateContent",
                "body": kwargs,
                "sdk": {
                    "adapter": "google-genai",
                    "model": model,
                    "operation": "models.generateContentStream",
                },
            }

            def _execute() -> dict[str, Any]:
                chunks: list[dict[str, Any]] = []
                texts: list[str] = []
                tool_calls: list[dict[str, Any]] = []
                finish_reason: str | None = None
                usage: dict[str, Any] | None = None

                for raw_chunk in orig_stream(**kwargs):
                    chunk = _serialize_gemini_response(raw_chunk)
                    chunks.append(chunk)
                    info = _extract_gemini_sdk_info(chunk)
                    if isinstance(info.get("text"), str):
                        texts.append(info["text"])
                    if isinstance(info.get("toolCalls"), list):
                        tool_calls.extend(info["toolCalls"])
                    if isinstance(info.get("finishReason"), str):
                        finish_reason = info["finishReason"]
                    chunk_usage = _extract_gemini_usage(chunk)
                    if chunk_usage is not None:
                        usage = chunk_usage

                sdk_resp: dict[str, Any] = {"chunks": chunks}
                if texts:
                    sdk_resp["text"] = "".join(texts)
                if tool_calls:
                    sdk_resp["toolCalls"] = tool_calls
                if finish_reason is not None:
                    sdk_resp["finishReason"] = finish_reason

                return {
                    "response": {"body": chunks, "sdk": sdk_resp},
                    **({"usage": usage} if usage is not None else {}),
                }

            interaction = vcr.interact("llm.chat", "google", req_record, _execute)
            recorded = _get_recorded_stream_chunks(interaction)

            def _replay_iter() -> Any:
                for item in recorded:
                    yield GeminiReplayResponse(_safe_deepcopy(item)) if isinstance(item, dict) else item

            return _replay_iter()

        model_attrs["generate_content_stream"] = _generate_content_stream

    allow_passthrough = (
        vcr.is_recording_effective_mode() if passthrough is None else bool(passthrough)
    )
    return _WrappedNamespace(
        {"models": _WrappedNamespace(model_attrs, target=models_obj, passthrough=allow_passthrough)},
        target=client,
        passthrough=allow_passthrough,
    )


from evalvcr.async_http import (  # noqa: E402, F401
    AsyncVCRHttpClient,
    AsyncVCRHttpResponse,
    AsyncVCRStreamContext,
    wrap_async_http_client,
)
