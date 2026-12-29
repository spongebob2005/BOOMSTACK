"""Walk and change the JSON body of an AI call.

Every string in the body is visited, whatever its field is called, so a new field of an API cannot
carry text past the checks. Only three things are left alone: the encoded bytes of files, which
are reported as files instead, and the signatures and encrypted parts a service gave out itself
and wants back unchanged.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from typing import Any

# (text, field name, path) -> replacement
Visit = Callable[[str, str, str], str]

FILE_REMOVED = "[file removed by BOOM STACK]"
CONTENT_REMOVED = "[removed by BOOM STACK]"

_FILE_TYPES = frozenset(
    {
        "image",
        "image_url",
        "input_image",
        "document",
        "file",
        "input_file",
        "input_audio",
        "audio",
        "video",
        "video_url",
        "container_upload",
    }
)
_TEXT_SOURCES = frozenset({"text", "content"})
_TOOL_FIELDS = frozenset(
    {
        "tools",
        "tool_choice",
        "functions",
        "function_call",
        "parallel_tool_calls",
        "mcp_servers",
        "web_search_options",
        "container",
    }
)
# Fields the checks and guardrails find by name.
_READ_FIELDS = _TOOL_FIELDS | {
    *("model", "messages", "system", "role", "content", "type", "text", "source"),
    *("tool_calls", "tool_call_id", "response_format", "output_config", "output_format"),
}
_OPAQUE_FIELDS = frozenset({"signature", "encrypted_content", "encrypted_index"})
_OPAQUE_RE = re.compile(r"[A-Za-z0-9+/=_-]*")
_THINKING_TYPES = frozenset({"thinking", "redacted_thinking"})
_BLOB_RE = re.compile(r"[A-Za-z0-9+/_\r\n-]{1024,}+={0,2}\s*")
_DATA_URL_RE = re.compile(
    r"\s*data:[^,\s]{0,200};base64,[A-Za-z0-9+/_\r\n-]*={0,2}\s*", re.IGNORECASE
)
# Smaller numbers cannot hold an identity number, a card or a phone number.
_SMALLEST_IDENTIFIER = 10**9
# The order in which placeholders are numbered. A chat grows at the end of its messages, so with
# everything else before them the numbers of earlier messages never change.
_FIRST = ("system", "tools")
_LAST = "messages"


def is_blob(text: str) -> bool:
    """True for the encoded bytes of a file, which text patterns cannot read."""
    return _DATA_URL_RE.fullmatch(text) is not None or (
        len(text) >= 1024 and _BLOB_RE.fullmatch(text) is not None
    )


def kind_of(item: Any) -> str:
    """The ``type`` of a part of a call or an answer; empty if it has none that is text."""
    kind = item.get("type") if isinstance(item, dict) else None
    return kind if isinstance(kind, str) else ""


def _is_opaque(parent: dict[str, Any], field: str, value: Any) -> bool:
    """True for a value a service gave out itself and wants back unchanged.

    The name of the field is not enough: any app can call a field "signature". The value must also
    look like one and be in a typed part, as these are in the APIs.
    """
    kind = kind_of(parent)
    named = field in _OPAQUE_FIELDS or (kind == "redacted_thinking" and field == "data")
    return (
        named and bool(kind) and isinstance(value, str) and _OPAQUE_RE.fullmatch(value) is not None
    )


def _is_file_part(item: Any) -> bool:
    if kind_of(item) not in _FILE_TYPES:
        return False
    # A document can also be plain text inside the call; that is read like any other text.
    return kind_of(item.get("source")) not in _TEXT_SOURCES


def has_disguised_field(body: dict[str, Any]) -> bool:
    """True if a field is a known one but for its letters' case, such as "Model".

    Readers written in Go, such as Ollama, take it for the known one, and the last of the two wins.
    Only the parts whose fields have a meaning are looked at, not the app's own data in tools.
    """
    waiting: list[Any] = [body, body.get("messages"), body.get("system")]
    while waiting:
        node = waiting.pop()
        if isinstance(node, list):
            waiting += node
        elif isinstance(node, dict):
            if any(k not in _READ_FIELDS and k.casefold() in _READ_FIELDS for k in node):
                return True
            waiting += [node.get("content"), node.get("source")]
    return False


def rewrite(body: dict[str, Any], visit: Visit) -> dict[str, Any]:
    """A copy of ``body`` with every readable string replaced by what ``visit`` returns."""
    rest = [k for k in body if k not in _FIRST and k != _LAST]
    order = [k for k in (*_FIRST, *rest, _LAST) if k in body]
    done = {key: _rewrite(body[key], key, key, visit) for key in order}
    return {visit(key, "", key): done[key] for key in body}


def _rewrite(node: Any, field: str, path: str, visit: Visit) -> Any:
    if isinstance(node, str):
        return node if is_blob(node) else visit(node, field, path)
    if isinstance(node, dict):
        return {
            visit(key, "", path): value
            if _is_opaque(node, key, value)
            else _rewrite(value, key, f"{path}.{key}", visit)
            for key, value in node.items()
        }
    if isinstance(node, list):
        return [_rewrite(item, field, f"{path}[{i}]", visit) for i, item in enumerate(node)]
    if isinstance(node, int) and not isinstance(node, bool) and abs(node) >= _SMALLEST_IDENTIFIER:
        text = str(node)
        changed = visit(text, field, path)
        return node if changed == text else changed
    return node


def find_files(node: Any, path: str = "") -> list[str]:
    """Paths of the parts of a body that hold, or point to, something that cannot be read."""
    if isinstance(node, str):
        return [path] if is_blob(node) else []
    found: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            if not _is_opaque(node, key, value):
                found += find_files(value, f"{path}.{key}" if path else key)
    elif isinstance(node, list):
        for i, item in enumerate(node):
            where = f"{path}[{i}]"
            found += [where] if _is_file_part(item) else find_files(item, where)
    return found


def strip_files(node: Any) -> Any:
    """Replace every file, image and recording with a line of text saying it was removed."""
    if isinstance(node, dict):
        return {key: strip_files(value) for key, value in node.items()}
    if isinstance(node, list):
        return [
            {"type": "text", "text": FILE_REMOVED} if _is_file_part(i) else strip_files(i)
            for i in node
        ]
    return node


def has_tools(body: dict[str, Any]) -> bool:
    return any(body.get(field) for field in _TOOL_FIELDS)


def strip_tools(body: dict[str, Any]) -> dict[str, Any]:
    """Take away every tool, and turn earlier tool use in the chat into plain text.

    A chat that mentions tools without defining them is an error for some services. Signed
    reasoning is left out, because it is only valid after exactly the messages it followed.
    """
    kept = {key: value for key, value in body.items() if key not in _TOOL_FIELDS}
    messages = kept.get("messages")
    if isinstance(messages, list):
        kept["messages"] = [_plain_message(m) if isinstance(m, dict) else m for m in messages]
    return kept


def _plain_message(message: dict[str, Any]) -> dict[str, Any]:
    plain = dict(message)
    given = plain.pop("tool_calls", None)
    calls = [c for c in given if isinstance(c, dict)] if isinstance(given, list) else []
    if isinstance(legacy := plain.pop("function_call", None), dict):
        calls.append(legacy)
    plain.pop("tool_call_id", None)
    content = plain.get("content")
    if plain.get("role") in ("tool", "function"):
        plain.pop("name", None)
        plain["role"] = "user"
        return {**plain, "content": f"[tool result] {_text_of(content)}"}
    if isinstance(content, list):
        parts = []
        for part in content:
            kind = kind_of(part)
            if kind in _THINKING_TYPES:
                continue
            if "tool" in kind:
                parts.append({"type": "text", "text": _tool_text(part)})
            else:
                parts.append(part)
        plain["content"] = parts or [{"type": "text", "text": CONTENT_REMOVED}]
    if calls:
        functions = [c["function"] if isinstance(c.get("function"), dict) else c for c in calls]
        lines = [_tool_text(function) for function in functions]
        plain["content"] = "\n".join(filter(None, [_text_of(plain.get("content")), *lines]))
    return plain


def _tool_text(part: dict[str, Any]) -> str:
    if "content" in part:
        return f"[tool result] {_text_of(part['content'])}"
    given = part.get("arguments", part.get("input"))
    given = given if isinstance(given, str) else json.dumps(given, ensure_ascii=False)
    return f"[tool call {part.get('name', '')}] {given}"


def _text_of(content: Any) -> str:
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(
            p["text"] if isinstance(p, dict) and isinstance(p.get("text"), str) else _text_of(p)
            for p in content
        )
    return json.dumps(content, ensure_ascii=False)


def wants_json(body: dict[str, Any]) -> bool:
    """True if the answer's text will be a JSON document rather than prose."""
    response = body.get("response_format")
    output = body.get("output_config")
    return (
        (isinstance(response, dict) and response.get("type") in ("json_object", "json_schema"))
        or (isinstance(output, dict) and bool(output.get("format")))
        or bool(body.get("output_format"))
    )
