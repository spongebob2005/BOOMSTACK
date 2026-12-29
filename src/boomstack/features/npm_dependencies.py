"""Dependencies that npm gets from an address in package.json instead of from the registry.

What such an address gives can change at any time, nobody else can see what it gave, and the scan of
the package says nothing about it. npm runs its install scripts like those of any other dependency.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Iterator, Mapping
from typing import Any

from .schema import KIND_DEPENDENCY_ADDRESS, KIND_DEPENDENCY_REPOSITORY, Observation

# npm installs neither the development dependencies of a package that somebody uses, nor takes
# peer dependencies from an address without a conflict.
_SECTIONS = ("dependencies", "optionalDependencies")
# Like a browser, npm takes any number of "/" and "\\" after the scheme, and none as well. A user
# name ends at the last "@" of the part that names the host.
_WEB_RE = re.compile(r"https?:", re.IGNORECASE)
_USER = r"[^/\\?#\s]*@"
_REPOSITORY_RE = re.compile(
    rf"https?:[/\\]*(?:{_USER})?(?:www\.|codeload\.)?(?:github\.com|gitlab\.com|bitbucket\.org)/"
    r"|git(?:\+\w+)?:|(?:github|gitlab|bitbucket|gist):|ssh://|git@"
    r"|(?![.~/@])[\w.-]+/[\w.-]+(?:#|\Z)",
    re.IGNORECASE,
)
# "npm:other@1" is another package, and what stands before the "@" is its name.
_PASSWORD_RE = re.compile(rf"\A((?!npm:)[\w+]*+:[/\\]*){_USER}", re.IGNORECASE)
_MAX_LISTED = 50  # of each kind, so that many of one cannot hide the other
_MAX_EXCERPT = 200


def dependency_addresses(
    manifest: Mapping[str, Any], text: str, path: str
) -> Iterator[Observation]:
    listed: Counter[str] = Counter()
    for section in _SECTIONS:
        wanted = manifest.get(section)
        if not isinstance(wanted, dict):
            continue
        for name, version in wanted.items():
            kind = address_kind(version)
            if kind is None:
                continue
            listed[kind] += 1
            if listed[kind] > _MAX_LISTED:
                continue
            excerpt = f"{name}: {without_password(version.strip())}"[:_MAX_EXCERPT]
            line = _line_of(text, section, name)
            yield Observation(kind, path, line, excerpt, detail=name, capability=None)


def without_password(address: str) -> str:
    return _PASSWORD_RE.sub(r"\1***@", address)


def address_kind(version: object) -> str | None:
    """None if it is not an address, but for example a range of versions."""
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
