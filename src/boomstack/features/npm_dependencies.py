"""Dependencies that npm gets from an address in package.json instead of from the registry.

What such an address gives can change at any time, nobody else can see what it gave, and the scan of
the package says nothing about it. npm runs its install scripts like those of any other dependency.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator, Mapping
from typing import Any

from .schema import KIND_DEPENDENCY_ADDRESS, KIND_DEPENDENCY_REPOSITORY, Observation

# npm installs neither the development dependencies of a package that somebody uses, nor takes
# peer dependencies from an address without a conflict.
_SECTIONS = ("dependencies", "optionalDependencies")
_WEB_RE = re.compile(r"https?://", re.IGNORECASE)
_REPOSITORY_RE = re.compile(
    r"https?://(?:[^/@\s]*@)?(?:www\.|codeload\.)?(?:github\.com|gitlab\.com|bitbucket\.org)/"
    r"|git(?:\+\w+)?:|(?:github|gitlab|bitbucket|gist):|ssh://|git@"
    r"|(?![.~/@])[\w.-]+/[\w.-]+(?:#|\Z)",
    re.IGNORECASE,
)
_PASSWORD_RE = re.compile(r"//[^/@\s]*@")
_MAX_LISTED = 50
_MAX_EXCERPT = 200


def dependency_addresses(
    manifest: Mapping[str, Any], text: str, path: str
) -> Iterator[Observation]:
    listed = 0
    for section in _SECTIONS:
        wanted = manifest.get(section)
        if not isinstance(wanted, dict):
            continue
        for name, version in wanted.items():
            kind = _kind(version)
            if kind is None:
                continue
            listed += 1
            if listed > _MAX_LISTED:
                return
            shown = _PASSWORD_RE.sub("//***@", version.strip())
            excerpt = f"{name}: {shown}"[:_MAX_EXCERPT]
            line = _line_of(text, section, name)
            yield Observation(kind, path, line, excerpt, detail=name, capability=None)


def _kind(version: object) -> str | None:
    if not isinstance(version, str):
        return None
    version = version.strip()
    if _REPOSITORY_RE.match(version):
        return KIND_DEPENDENCY_REPOSITORY
    return KIND_DEPENDENCY_ADDRESS if _WEB_RE.match(version) else None


def _line_of(text: str, section: str, name: str) -> int:
    """1-based, or 0 if the name is written with escapes."""
    at = text.find(json.dumps(name, ensure_ascii=False), max(0, text.find(f'"{section}"')))
    return text.count("\n", 0, at) + 1 if at >= 0 else 0
