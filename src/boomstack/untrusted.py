"""Parsing helpers for data that comes from the network or from inside a package.

Every parse of untrusted JSON goes through ``parse_json``, which reports all failures as
``ValueError`` and lets callers handle a single exception type.

Nesting is limited here and not left to the ``json`` module. How deep that module goes before it
raises ``RecursionError`` depends on the Python version and the operating system, and a document
it accepts could still exhaust the stack of code that handles the result. A size cap does not
help: a few kilobytes of brackets are enough.
"""

from __future__ import annotations

import ipaddress
import json
from typing import Any

# Registry documents and lockfiles of large packages nest about six levels deep.
MAX_JSON_DEPTH = 100
# More digits than any real size. Python refuses to convert very long ones.
_MAX_LENGTH_DIGITS = 18


def parse_json(text: str | bytes) -> Any:
    """Parse untrusted JSON. Raises ``ValueError`` for anything that is not a usable document."""
    if isinstance(text, str):
        # npm, Node and pip all skip the mark that some editors put first; json.loads refuses it.
        text = text.removeprefix("\ufeff")
    try:
        document = json.loads(text)
    except RecursionError as exc:
        raise ValueError("JSON nesting is too deep") from exc
    if _deeper_than(document, MAX_JSON_DEPTH):
        raise ValueError("JSON nesting is too deep")
    return document


def is_this_machine(host: str) -> bool:
    """True for a loopback address, which no other machine can be behind."""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def parse_length(header: str) -> int | None:
    """The size a ``Content-Length`` header declares, or None if it is not a usable number.

    Only good for refusing a large body early. A server can declare anything, so whoever reads
    the body must count its bytes too.
    """
    # isdigit alone accepts characters such as a superscript two, which int refuses.
    if header.isascii() and header.isdigit() and len(header) <= _MAX_LENGTH_DIGITS:
        return int(header)
    return None


def _deeper_than(document: Any, limit: int) -> bool:
    # Level by level, because a recursive walk would fail on the input it is meant to refuse.
    level = [document] if isinstance(document, (dict, list)) else []
    for _ in range(limit):
        if not level:
            return False
        level = [
            child
            for parent in level
            for child in (parent.values() if isinstance(parent, dict) else parent)
            if isinstance(child, (dict, list))
        ]
    return bool(level)
