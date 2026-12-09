"""Parsing helpers for data that comes from the network or from inside a package.

Python's ``json`` module raises ``RecursionError``, not ``ValueError``, for deeply nested input
such as ``[[[[...]]]]``. A size cap does not prevent that (two megabytes of brackets is enough),
so every parse of untrusted JSON goes through ``parse_json``, which reports all parse failures as
``ValueError`` and lets callers handle a single exception type.
"""

from __future__ import annotations

import json
from typing import Any


def parse_json(text: str | bytes) -> Any:
    """Parse untrusted JSON. Raises ``ValueError`` for anything that is not a usable document."""
    try:
        return json.loads(text)
    except RecursionError as exc:
        raise ValueError("JSON nesting is too deep") from exc
