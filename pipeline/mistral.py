"""Let the Anthropic SDK talk to Mistral.

Mistral has no Anthropic-compatible endpoint. This httpx transport sits below the
SDK and translates each Messages request into a Chat Completions request, and the
answer back, so the tool runner and all agents work unchanged.
"""
from __future__ import annotations

import json
from typing import Any

import httpx

MISTRAL_HOST = "api.mistral.ai"

_STOP_REASONS = {
    "stop": "end_turn",
    "tool_calls": "tool_use",
    "length": "max_tokens",
    "model_length": "max_tokens",
}


def is_mistral(base_url: str) -> bool:
    return httpx.URL(base_url).host == MISTRAL_HOST


def _text(content: Any) -> str:
    if isinstance(content, str):
        return content
    return "\n".join(b.get("text", "") for b in content or [] if b.get("type") == "text")


def _assistant_message(blocks: list[dict]) -> dict:
    content: list[dict] = []
    calls: list[dict] = []
    for block in blocks:
        kind = block.get("type")
        if kind == "text":
            content.append({"type": "text", "text": block["text"]})
        elif kind == "thinking":
            # The model needs its own reasoning back to continue after a tool call.
            content.append(
                {"type": "thinking", "thinking": [{"type": "text", "text": block["thinking"]}]}
            )
        elif kind == "tool_use":
            calls.append({
                "id": block["id"],
                "type": "function",
                "function": {
                    "name": block["name"],
                    "arguments": json.dumps(block["input"], ensure_ascii=False),
                },
            })
    message: dict[str, Any] = {"role": "assistant", "content": content or ""}
    if calls:
        message["tool_calls"] = calls
    return message


def to_mistral(body: dict) -> dict:
    """Translate an Anthropic Messages request body."""
    if body.get("stream"):
        raise NotImplementedError("streaming is not supported for Mistral")

    messages: list[dict] = []
    if system := _text(body.get("system")):
        messages.append({"role": "system", "content": system})
    for message in body["messages"]:
        content = message["content"]
        if message["role"] == "assistant" and not isinstance(content, str):
            messages.append(_assistant_message(content))
            continue
        if not isinstance(content, str):
            for block in content:
                if block.get("type") == "tool_result":
                    result = _text(block.get("content"))
                    if block.get("is_error"):
                        result = f"Error: {result}"
                    messages.append(
                        {"role": "tool", "tool_call_id": block["tool_use_id"], "content": result}
                    )
        if text := _text(content):
            messages.append({"role": message["role"], "content": text})

    request: dict[str, Any] = {
        "model": body["model"],
        "max_tokens": body["max_tokens"],
        "messages": messages,
    }
    if tools := body.get("tools"):
        request["tools"] = [
            {
                "type": "function",
                "function": {
                    "name": tool["name"],
                    "description": tool.get("description", ""),
                    "parameters": tool["input_schema"],
                },
            }
            for tool in tools
        ]
    if effort := body.get("reasoning_effort"):
        request["reasoning_effort"] = effort
    elif (body.get("thinking") or {}).get("type") == "disabled":
        # Models that always reason reject this with a clear error.
        request["reasoning_effort"] = "none"
    return request


def _tool_input(arguments: Any, properties: dict) -> dict:
    try:
        parsed = arguments if isinstance(arguments, dict) else json.loads(arguments or "{}")
    except json.JSONDecodeError:
        parsed = None
    if isinstance(parsed, dict):
        # Some tools take JSON text; Mistral tends to send the object itself.
        for name, value in parsed.items():
            if isinstance(value, (dict, list)) and properties.get(name, {}).get("type") == "string":
                parsed[name] = json.dumps(value, ensure_ascii=False)
    # An unknown argument makes the tool runner report an error to the model.
    return parsed if isinstance(parsed, dict) else {"invalid_json_arguments": str(arguments)}


def from_mistral(data: dict, tools: list[dict] | None = None) -> dict:
    """Translate a Chat Completions response body; ``tools`` are the request's."""
    properties = {t["name"]: t["input_schema"].get("properties", {}) for t in tools or []}
    choice = data["choices"][0]
    message = choice["message"]
    content: list[dict] = []
    chunks = message.get("content") or []
    if isinstance(chunks, str):
        chunks = [{"type": "text", "text": chunks}]
    for chunk in chunks:
        if chunk.get("type") == "text":
            content.append({"type": "text", "text": chunk["text"]})
        elif chunk.get("type") == "thinking":
            content.append(
                {"type": "thinking", "thinking": _text(chunk.get("thinking")), "signature": ""}
            )
    for call in message.get("tool_calls") or []:
        content.append({
            "type": "tool_use",
            "id": call["id"],
            "name": call["function"]["name"],
            "input": _tool_input(
                call["function"].get("arguments"), properties.get(call["function"]["name"], {})
            ),
        })

    usage = data.get("usage") or {}
    cached = (usage.get("prompt_tokens_details") or {}).get("cached_tokens") or 0
    reason = choice.get("finish_reason")
    return {
        "id": data["id"],
        "type": "message",
        "role": "assistant",
        "model": data["model"],
        "content": content,
        "stop_reason": _STOP_REASONS.get(reason, reason),
        "stop_sequence": None,
        "usage": {
            "input_tokens": usage.get("prompt_tokens", 0) - cached,
            "cache_read_input_tokens": cached,
            "output_tokens": usage.get("completion_tokens", 0),  # includes reasoning
        },
    }


class MistralTransport(httpx.BaseTransport):
    def __init__(self, client: httpx.Client | None = None) -> None:
        # A client, not a bare transport: only a client honours the system proxy.
        self._client = client or httpx.Client()

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.read())
        upstream = self._client.send(httpx.Request(
            "POST",
            f"https://{MISTRAL_HOST}/v1/chat/completions",
            headers={"Authorization": f"Bearer {request.headers['x-api-key']}"},
            json=to_mistral(body),
            extensions=request.extensions,
        ))
        # The body is already decoded and replaced, so drop the headers describing it.
        headers = {
            k: v for k, v in upstream.headers.items()
            if k not in ("content-encoding", "content-length", "transfer-encoding")
        }
        if upstream.status_code != 200:
            return httpx.Response(upstream.status_code, headers=headers, content=upstream.content)
        headers["content-type"] = "application/json"
        answer = from_mistral(upstream.json(), body.get("tools"))
        return httpx.Response(200, headers=headers, content=json.dumps(answer).encode())

    def close(self) -> None:
        self._client.close()
