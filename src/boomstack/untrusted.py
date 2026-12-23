"""Parsing helpers for data that comes from the network or from inside a package.

Every parse of untrusted JSON goes through ``parse_json``, which reports all failures as
``ValueError`` and lets callers handle a single exception type.

Nesting is limited here and not left to the ``json`` module. How deep that module goes before it
raises ``RecursionError`` depends on the Python version and the operating system, and a document
it accepts could still exhaust the stack of code that handles the result. A size cap does not
help: a few kilobytes of brackets are enough.
"""

from __future__ import annotations

import json
from typing import Any

# Registry documents and lockfiles of large packages nest about six levels deep.
MAX_JSON_DEPTH = 100


def parse_json(text: str | bytes) -> Any:
    """Parse untrusted JSON. Raises ``ValueError`` for anything that is not a usable document."""
    try:
        document = json.loads(text)
    except RecursionError as exc:
        raise ValueError("JSON nesting is too deep") from exc
    if _deeper_than(document, MAX_JSON_DEPTH):
        raise ValueError("JSON nesting is too deep")
    return document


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
