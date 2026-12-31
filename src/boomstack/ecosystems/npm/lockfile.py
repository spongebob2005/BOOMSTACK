"""Read the lockfile that a package brings for its own dependencies.

If the registry's entry says that there is one, npm up to version 11 installs what the lockfile
names below the package, whatever its package.json asks for: another version, another package under
the name of a dependency, or one that nothing asks for. npm 12 and Bun ignore it.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote

from ...untrusted import parse_json

SHRINKWRAP = "npm-shrinkwrap.json"
# npm leaves this one out of what it publishes, but reads it if another tool does not.
PACKAGE_LOCK = "package-lock.json"

_MODULES = "node_modules/"
# npm asks the configured registry instead of the first one. The second is a copy of it.
_PUBLIC_RE = re.compile(r"https?://registry\.(?:npmjs\.org|yarnpkg\.com)/", re.IGNORECASE)
# "other@https://..." and "other@npm:..." mean what stands behind the name.
_NAMED_RE = re.compile(r"\A(?:@[^/@:]+/)?[^/@:]+@(?=(?:git\+)?[a-z]+:)", re.IGNORECASE)
_FILE_RE = re.compile(r"((?:@[^/\\?#]+/)?[^@/\\?#][^/\\?#]*)/-/[^/\\?#]+")


@dataclass(frozen=True, slots=True)
class LockedPackage:
    name: str  # under which code finds it
    says: str  # the name of the package, as the lockfile has it
    address: str  # empty if there is none, and "npm:other@1.0.0" for another package
    is_direct: bool  # it lies where the dependencies of the package itself do


def read_lockfile(text: str) -> list[LockedPackage]:
    """Raises ``ValueError``."""
    document = parse_json(text)
    if not isinstance(document, dict):
        raise ValueError("a lockfile has to be an object")
    # Version 2 has both tables, and npm versions differ in which one they read.
    return [*_by_place(_table(document.get("packages"))), *_nested(document)]


def registry_name(address: str, registry: str) -> str | None:
    """The package that an address in a registry belongs to, "" if that is not clear.

    None if the address is somewhere else.
    """
    if target := alias_target(address):
        return target
    if registry and address.startswith(f"{registry}/"):
        path = address[len(registry) + 1 :]
    elif match := _PUBLIC_RE.match(address):
        path = address[match.end() :]
    else:
        return None
    match = _FILE_RE.fullmatch(unquote(path.partition("#")[0]))
    return match[1] if match else ""


def _by_place(packages: Mapping[str, Any]) -> Iterator[LockedPackage]:
    """Lockfile version 2 and 3. The name is in the place, and in the entry if it is another."""
    for place, entry in packages.items():
        # npm makes a path of it, which on Windows can have the other slash.
        place = posixpath.normpath(place.replace("\\", "/"))
        if not isinstance(entry, dict) or _MODULES not in place or entry.get("link"):
            continue
        name = place.rpartition(_MODULES)[2]
        says, version = entry.get("name"), entry.get("version")
        says = says if isinstance(says, str) else name
        for address in _addresses(entry.get("resolved"), version):
            yield LockedPackage(name, says, address, place == f"{_MODULES}{name}")


def _nested(document: Mapping[str, Any]) -> Iterator[LockedPackage]:
    """Lockfile version 1. The version is "npm:other@1.0.0" there if the name is another one."""
    waiting = [(document, True)]
    while waiting:
        parent, is_direct = waiting.pop()
        for name, entry in _table(parent.get("dependencies")).items():
            if not isinstance(entry, dict):
                continue
            version = entry.get("version")
            target = alias_target(version) if isinstance(version, str) else ""
            for address in _addresses(entry.get("resolved"), version):
                yield LockedPackage(name, target or name, address, is_direct)
            waiting.append((entry, False))


def _addresses(resolved: Any, version: Any) -> list[str]:
    """Where an entry gets the package from.

    If npm cannot use the first, it takes the second, which can be an address as well.
    """
    return [_NAMED_RE.sub("", a) for a in (resolved, version) if isinstance(a, str)] or [""]


def alias_target(wanted: str) -> str:
    """``other`` for "npm:other@^1.0.0", which installs that package under the name asked for."""
    if not wanted.lower().startswith("npm:"):
        return ""
    target = wanted[4:]
    name, _, _ = target[1:].partition("@")
    return target[:1] + name


def _table(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, dict) else {}
