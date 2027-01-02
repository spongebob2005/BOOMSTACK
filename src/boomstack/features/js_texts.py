"""What the functions of JavaScript make of a text that is known.

Code that hides what it does puts its words together from parts, or keeps them encoded. ``js_reach``
works out the plain cases with this, so that ``require(atob("aHR0cHM="))`` loads "https" there as
well. What cannot be worked out is None. Numbers are texts here, written as they are in the code.
"""

from __future__ import annotations

import base64
import re
from collections.abc import Callable, Iterable, Mapping
from urllib.parse import unquote

MAX_CHARS = 100_000
_MAX_PIECES = 1_000
_BASE64 = frozenset({"base64", "base64url"})
_PLAIN = frozenset({"utf8", "utf-8", "latin1", "binary", "ascii"})
_NO_BASE64_RE = re.compile(r"[^\w+/-]", re.ASCII)
_PERCENT_U_RE = re.compile(r"%u([0-9a-fA-F]{4})")


def decoded(text: str, encoding: str) -> str | None:
    """``Buffer.from(text, encoding)``, read as UTF-8."""
    encoding = encoding.lower()
    if encoding in _PLAIN:
        return text
    try:
        if encoding == "hex":
            return bytes.fromhex(text).decode("utf-8", "replace")
        if encoding in _BASE64:
            text = _NO_BASE64_RE.sub("", text).replace("-", "+").replace("_", "/")
            return base64.b64decode(text + "=" * (-len(text) % 4)).decode("utf-8", "replace")
    except ValueError:
        pass
    return None


def unescaped(text: str) -> str:
    """``unescape(text)`` and ``decodeURIComponent(text)``"""
    return unquote(_PERCENT_U_RE.sub(lambda match: chr(int(match.group(1), 16)), text))


def from_codes(codes: Iterable[str | None]) -> str | None:
    """``String.fromCharCode(104, 105)``"""
    numbers = [_number(code) for code in codes]
    if any(number is None or not 0 <= number < 0x110000 for number in numbers):
        return None
    return "".join(map(chr, numbers))


def after_call(text: str, name: str, given: list[str | None]) -> str | list[str] | None:
    """What the method ``name`` of a text gives for these arguments."""
    if None in given or len(text) > MAX_CHARS:
        return None
    return METHODS[name](text, given)


def _number(text: str | None) -> int | None:
    try:
        return int(text, 0) if text else None
    except ValueError:
        return None


def _encoded(text: str, given: list[str]) -> str | None:
    encoding = given[0].lower() if given else "utf8"
    if encoding == "base64":
        return base64.b64encode(text.encode("utf-8", "replace")).decode()
    return text if encoding in _PLAIN else None


def _split(text: str, given: list[str]) -> list[str] | None:
    if not given:
        return [text]
    pieces = text.split(given[0]) if given[0] else list(text)
    return pieces if len(pieces) <= _MAX_PIECES else None


def _replace(text: str, given: list[str], count: int = 1) -> str | None:
    if len(given) != 2 or "$" in given[1] or len(text) * (len(given[1]) + 1) > MAX_CHARS:
        return None
    return text.replace(*given, count)


def _slice(text: str, given: list[str]) -> str | None:
    places = [_number(place) for place in given[:2]]
    if None in places:
        return None
    start, end, *_ = [*places, *([0, None] if not places else [None])]
    return text[start:end]


METHODS: Mapping[str, Callable[[str, list[str]], str | list[str] | None]] = {
    "toString": _encoded,
    "valueOf": lambda text, _: text,
    "trim": lambda text, _: text.strip(),
    "toLowerCase": lambda text, _: text.lower(),
    "toUpperCase": lambda text, _: text.upper(),
    "concat": lambda text, given: text + "".join(given),
    "split": _split,
    "replace": _replace,
    "replaceAll": lambda text, given: _replace(text, given, -1),
    "slice": _slice,
    "substring": _slice,
}
