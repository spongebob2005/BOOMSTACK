"""Put values back into the replies of the two API styles, complete ones and streams.

Reasoning text (``thinking``) keeps its placeholders. It is signed by the service and has to be
sent back exactly as it came.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterable, Iterator
from typing import Any

from ..untrusted import parse_json
from .answers import AnswerText, restore_value
from .body import kind_of
from .guard import Placeholders
from .services import Format

_OPENAI_TEXTS = ("content", "refusal", "reasoning_content", "reasoning")
_TOOL_USES = frozenset({"tool_use", "server_tool_use", "mcp_tool_use"})
_MAX_EVENT_BYTES = 16 * 1024 * 1024


# What each service calls the tokens of the question and of the answer.
_TOKENS: dict[str, dict[str, tuple[str, ...]]] = {
    "openai": {"input": ("prompt_tokens",), "output": ("completion_tokens",)},
    "anthropic": {
        "input": ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens"),
        "output": ("output_tokens",),
    },
}
_MOST_TOKENS = 10**9  # more is a mistake of the service


class BadReply(Exception):
    """The service's reply cannot be read, so it cannot be passed on."""


class Reply:
    """Handles the reply to one call. ``found`` counts what was removed from it."""

    def __init__(
        self,
        style: Format,
        placeholders: Placeholders,
        *,
        json_text: bool = False,
        clean: bool = False,
    ) -> None:
        self._style = style
        self._placeholders = placeholders
        self._json_text = json_text
        self._clean = clean
        self.found: Counter[str] = Counter()
        self.tokens: dict[str, int] | None = None
        self._running: dict[tuple, AnswerText] = {}

    def _count(self, usage: Any) -> None:
        """Keep the token counts. In a stream they come in parts, and the last one is the total."""
        if not isinstance(usage, dict):
            return
        counted = {}
        for name, fields in _TOKENS[self._style].items():
            values = [usage[f] for f in fields if type(usage.get(f)) is int and usage[f] >= 0]
            if values:
                counted[name] = min(sum(values), _MOST_TOKENS)
        if counted:
            self.tokens = {"input": 0, "output": 0, **(self.tokens or {}), **counted}

    def _text(self, *, tool: bool = False) -> AnswerText:
        return AnswerText(
            self._placeholders,
            in_json=tool or self._json_text,
            for_tool=tool,
            clean=self._clean,
            found=self.found,
        )

    def _whole(self, text: str, *, tool: bool = False) -> str:
        running = self._text(tool=tool)
        return running.feed(text) + running.finish()

    # Complete replies

    def complete(self, reply: Any) -> Any:
        if not isinstance(reply, dict):
            raise BadReply("the service's answer is not a JSON object")
        self._count(reply.get("usage"))
        if self._style == "anthropic":
            if isinstance(reply.get("content"), list):
                reply["content"] = [self._block(b) for b in reply["content"]]
            return reply
        for choice in _dicts(reply.get("choices")):
            if isinstance(message := choice.get("message"), dict):
                self._message(message)
        return reply

    def _block(self, block: Any) -> Any:
        if not isinstance(block, dict):
            return block
        if kind_of(block) == "text" and isinstance(block.get("text"), str):
            return {**block, "text": self._whole(block["text"])}
        if kind_of(block) in _TOOL_USES:
            return {**block, "input": restore_value(block.get("input"), self._placeholders)}
        return block

    def _message(self, message: dict[str, Any]) -> None:
        for name in _OPENAI_TEXTS:
            if isinstance(message.get(name), str):
                message[name] = self._whole(message[name])
        if isinstance(message.get("content"), list):
            message["content"] = [self._block(part) for part in message["content"]]
        for function in _functions(message):
            if isinstance(function.get("arguments"), str):
                function["arguments"] = self._whole(function["arguments"], tool=True)

    # Streams

    def stream(self, chunks: Iterable[bytes]) -> Iterator[bytes]:
        """The events of a stream with values put back. What is held back comes out later."""
        last: dict[str, Any] = {}
        for name, data in _events(chunks):
            if data.strip() == "[DONE]":
                yield from self._leftovers(last)
                yield b"data: [DONE]\n\n"
                continue
            try:
                event = parse_json(data)
            except ValueError as exc:
                raise BadReply("the service sent an event that is not JSON") from exc
            if not isinstance(event, dict):
                raise BadReply("the service sent an event that is not a JSON object")
            self._count(event.get("usage"))
            if isinstance(event.get("message"), dict):  # the first event of an Anthropic stream
                self._count(event["message"].get("usage"))
            if self._style == "anthropic":
                yield from self._anthropic_event(name, event)
            else:
                last = event if event.get("choices") else last
                self._openai_chunk(event)
                yield _encode(name, event)
        yield from self._leftovers(last)

    def _run(self, key: tuple, text: str, *, tool: bool = False) -> str:
        if key not in self._running:
            self._running[key] = self._text(tool=tool)
        return self._running[key].feed(text)

    def _finish(self, first: Any) -> Iterator[tuple[tuple, str]]:
        """What is still held back for one block or choice."""
        for key in [k for k in self._running if k[0] == first]:
            if rest := self._running.pop(key).finish():
                yield key, rest

    def _anthropic_event(self, name: str, event: dict[str, Any]) -> Iterator[bytes]:
        kind, index, delta = kind_of(event), _index(event), event.get("delta")
        if kind == "content_block_start" and isinstance(event.get("content_block"), dict):
            block = event["content_block"]
            if kind_of(block) == "text" and isinstance(block.get("text"), str):
                block["text"] = self._run((index, "text_delta", "text"), block["text"])
            elif kind_of(block) in _TOOL_USES:
                event["content_block"] = self._block(block)
        elif kind == "content_block_delta" and isinstance(delta, dict):
            for style, field in (("text_delta", "text"), ("input_json_delta", "partial_json")):
                if delta.get("type") == style and isinstance(delta.get(field), str):
                    tool = style == "input_json_delta"
                    delta[field] = self._run((index, style, field), delta[field], tool=tool)
        elif kind == "content_block_stop":
            yield from self._anthropic_rest(index)
        elif kind in ("message_delta", "message_stop"):  # a tool block can stay open until here
            for open_index in dict.fromkeys(key[0] for key in list(self._running)):
                yield from self._anthropic_rest(open_index)
        yield _encode(name, event)

    def _anthropic_rest(self, index: Any) -> Iterator[bytes]:
        for (_, style, field), rest in self._finish(index):
            delta = {"type": style, field: rest}
            event = {"type": "content_block_delta", "index": index, "delta": delta}
            yield _encode("content_block_delta", event)

    def _openai_chunk(self, event: dict[str, Any]) -> None:
        for choice in _dicts(event.get("choices")):
            index = _index(choice)
            delta = choice.get("delta")
            if not isinstance(delta, dict):
                delta = choice["delta"] = {}
            for field in _OPENAI_TEXTS:
                if isinstance(delta.get(field), str):
                    delta[field] = self._run((index, field), delta[field])
            for call in _dicts(delta.get("tool_calls")):
                function = call.get("function")
                if isinstance(function, dict) and isinstance(function.get("arguments"), str):
                    key = (index, "tool_calls", _index(call))
                    function["arguments"] = self._run(key, function["arguments"], tool=True)
            legacy = delta.get("function_call")
            if isinstance(legacy, dict) and isinstance(legacy.get("arguments"), str):
                key = (index, "function_call")
                legacy["arguments"] = self._run(key, legacy["arguments"], tool=True)
            if choice.get("finish_reason") is not None:
                for key, rest in self._finish(index):
                    _add_to_delta(delta, key, rest)

    def _leftovers(self, last: dict[str, Any]) -> Iterator[bytes]:
        """Text still held back when a stream ends without saying that a block or choice ended."""
        for first in dict.fromkeys(key[0] for key in list(self._running)):
            if self._style == "anthropic":
                yield from self._anthropic_rest(first)
                continue
            delta: dict[str, Any] = {}
            for key, rest in self._finish(first):
                _add_to_delta(delta, key, rest)
            if delta:
                choice = {"index": first, "delta": delta, "finish_reason": None}
                yield _encode("", {**last, "choices": [choice]})


def _add_to_delta(delta: dict[str, Any], key: tuple, rest: str) -> None:
    field = key[1]
    if field == "tool_calls":
        calls = delta.get("tool_calls")
        calls = delta["tool_calls"] = calls if isinstance(calls, list) else []
        for call in _dicts(calls):
            if _index(call) == key[2] and isinstance(call.get("function"), dict):
                call["function"]["arguments"] = (call["function"].get("arguments") or "") + rest
                return
        calls.append({"index": key[2], "function": {"arguments": rest}})
    elif field == "function_call":
        legacy = delta.get("function_call")
        legacy = delta["function_call"] = legacy if isinstance(legacy, dict) else {}
        legacy["arguments"] = (legacy.get("arguments") or "") + rest
    else:
        delta[field] = (delta.get(field) or "") + rest


def _index(item: dict[str, Any]) -> int:
    index = item.get("index")
    return index if isinstance(index, int) else 0


def _dicts(value: Any) -> list[dict[str, Any]]:
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _functions(message: dict[str, Any]) -> list[dict[str, Any]]:
    calls = [call.get("function") for call in _dicts(message.get("tool_calls"))]
    return [f for f in (*calls, message.get("function_call")) if isinstance(f, dict)]


def _encode(name: str, event: dict[str, Any]) -> bytes:
    head = f"event: {name}\n" if name else ""
    # ASCII escapes, so no character of the text can be taken for the end of a line.
    return f"{head}data: {json.dumps(event, separators=(',', ':'))}\n\n".encode()


def _events(chunks: Iterable[bytes]) -> Iterator[tuple[str, str]]:
    """(event name, data) for each server-sent event. Comments and empty events are dropped."""
    name, data, size = "", [], 0
    for line in _lines(chunks):
        if line:
            field, _, value = line.partition(":")
            value = value.removeprefix(" ")
            if field == "event":
                name = "".join(c for c in value if c.isalnum() or c in "_.-")[:100]
            elif field == "data":
                data.append(value)
                size += len(value)
                if size > _MAX_EVENT_BYTES:
                    raise BadReply("the service sent an event that is too large")
            continue
        if data:
            yield name, "\n".join(data)
        name, data, size = "", [], 0
    if data:  # a stream may end without the closing empty line
        yield name, "\n".join(data)


def _lines(chunks: Iterable[bytes]) -> Iterator[str]:
    waiting = bytearray()
    for chunk in chunks:
        waiting += chunk
        if b"\n" in chunk:
            *lines, rest = waiting.split(b"\n")
            waiting = bytearray(rest)
            for line in lines:
                yield line.rstrip(b"\r").decode("utf-8", "replace")
        if len(waiting) > _MAX_EVENT_BYTES:
            raise BadReply("the service sent an event that is too large")
    if waiting:
        yield waiting.rstrip(b"\r").decode("utf-8", "replace")
