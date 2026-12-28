"""Read what the settings for TypeScript in a package say about where modules are.

Bun looks at the "paths" and the "baseUrl" of the nearest tsconfig.json or jsconfig.json for every
specifier, in installed packages too. A package can use them to load a file under a name that says
nothing about it, or to put a file of its own in the place of a dependency.

These files are JSON with comments and commas at the end of lists.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from ..untrusted import parse_json

# A string, or something to leave out: a comment, or a comma with nothing after it.
_COMMENT = r"//[^\n]*+|/\*(?:[^*]|\*(?!/))*+(?:\*/|\Z)"
_COMMENTS_RE = re.compile(rf'("(?:[^"\\]|\\.)*+"?)|{_COMMENT}', re.DOTALL)
_LAST_COMMA_RE = re.compile(r'("(?:[^"\\]|\\.)*+"?)|,(?=\s*+[]}])', re.DOTALL)


@dataclass(frozen=True, slots=True)
class PathMap:
    home: str  # the folder of the settings
    base: str  # what the targets are relative to
    has_base: bool  # whether names of packages are looked up there as well
    table: Mapping[str, Any] | None  # None if it could not be read, and may say anything


def read_path_map(home: str, text: str | None) -> PathMap:
    """The settings in ``text``, or in a file that was not read (None)."""
    unknown = PathMap(home, home, False, None)
    if text is None:
        return unknown
    try:
        settings = parse_json(_plain_json(text.removeprefix("\ufeff")))
    except ValueError:
        return unknown if "paths" in text or "baseUrl" in text or "\\u" in text else _nothing(home)
    if any(text.count(f'"{key}"') > 1 for key in ("compilerOptions", "paths", "baseUrl")):
        return unknown  # which one counts is up to the reader
    options = settings.get("compilerOptions") if isinstance(settings, dict) else None
    if not isinstance(options, dict):
        return _nothing(home)
    paths, base = options.get("paths"), options.get("baseUrl")
    has_base = isinstance(base, str)
    return PathMap(
        home,
        f"{home}/{base}" if has_base else home,
        has_base,
        paths if isinstance(paths, dict) else {},
    )


def _nothing(home: str) -> PathMap:
    return PathMap(home, home, False, {})


def _plain_json(text: str) -> str:
    text = _COMMENTS_RE.sub(lambda match: match.group(1) or " ", text)
    return _LAST_COMMA_RE.sub(lambda match: match.group(1) or "", text)
