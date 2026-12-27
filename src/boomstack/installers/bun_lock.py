"""Read ``bun.lock``, the lockfile of Bun, as Bun itself writes it.

It is JSON with a comma after every last element. ``packages`` has the whole tree. The key of a
package is the way to it by names: ``a/@team/b`` is the ``@team/b`` that only ``a`` gets. A name
can be an alias, so what a package really is stands first in its value::

    "a": ["real-name@1.0.0", "address", {"dependencies": {...}, "os": "linux"}, "sha512-..."]

The address is empty for the usual one in the registry that Bun is told to use. Packages from
elsewhere have an address or path in place of the version, and other values after it.

A project can bring any lockfile. Bun writes the one that is read here anew from what it has
understood, so there is only one way to read it.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from typing import Any

from ..ecosystems.npm.spec import is_exact_version, is_valid_name
from ..untrusted import parse_json
from .node_project import MODULES, is_inside_project, shown, table

# The names on the way to a package.
Key = tuple[str, ...]

# A string, or a comma that JSON does not allow. The "+" that never go back keep this linear.
_LAST_COMMA_RE = re.compile(r'("(?:[^"\\]++|\\.?)*+"?)|,(?=\s*+[}\]])', re.DOTALL)
_IDENTITY_RE = re.compile(r"(@?[^@]+)@(.+)", re.DOTALL)
_NEEDS = ("dependencies", "optionalDependencies", "peerDependencies")
# Windows allows 260 characters and Linux 4,096, for the whole path of a file.
_MAX_KEY = 1_000
# Packages, and what they need, together. The largest trees in use have about 10,000.
_MAX_SIZE = 100_000


@dataclass(frozen=True, slots=True)
class LockedPackage:
    name: str  # its own, not that of an alias
    source: str  # the version, or where else it comes from
    values: tuple[Any, ...]  # what follows, in the order of Bun

    @property
    def is_release(self) -> bool:
        """Whether it is a version in a registry."""
        return is_exact_version(self.source)

    @property
    def workspace(self) -> str | None:
        """The folder in the project that it is, or None. The project itself is ``""``."""
        kind, _, path = self.source.partition(":")
        return path if kind in ("workspace", "root") else None

    @property
    def details(self) -> Mapping[str, Any]:
        return next((value for value in self.values if isinstance(value, dict)), {})

    @property
    def label(self) -> str:
        return shown(f"{self.name}@{self.source}")


@dataclass(frozen=True, slots=True)
class BunLock:
    packages: Mapping[Key, LockedPackage]
    patched: bool  # the project changes packages after they are installed
    isolated: bool  # the layout that Bun chooses for a project without node_modules

    def needs(self, key: Key) -> Iterator[Key]:
        """The packages that this one finds its dependencies in."""
        details = self.packages[key].details
        for name in {name for section in _NEEDS for name in table(details.get(section))}:
            for length in range(len(key), -1, -1):
                if (found := (*key[:length], name)) in self.packages:
                    yield found
                    break

    def folder(self, key: Key) -> str:
        """Where a package is in the usual layout, such as ``node_modules/a/node_modules/b``."""
        place = ""
        for length, name in enumerate(key, start=1):
            package = self.packages.get(key[:length])
            if package is not None and package.workspace is not None:
                place = package.workspace
            else:
                place = f"{place}/{MODULES}/{name}" if place else f"{MODULES}/{name}"
        return place


def parse_bun_lock(raw: bytes) -> BunLock:
    """Raises ``ValueError`` if it is not a lockfile that Bun would write."""
    try:
        lock = parse_json(_LAST_COMMA_RE.sub(lambda found: found[1] or "", raw.decode("utf-8")))
    except ValueError as exc:
        raise ValueError("it is not valid") from exc
    if not isinstance(lock, dict) or not isinstance(lock.get("workspaces"), dict):
        raise ValueError("it has no list of workspaces")
    entries = lock.get("packages", {})
    if not isinstance(entries, dict):
        raise ValueError("it has no list of packages")
    packages = {}
    size = 0
    for text, entry in entries.items():
        package = _read_package(text, entry)
        size += 1 + sum(len(table(package.details.get(section))) for section in _NEEDS)
        if size > _MAX_SIZE:
            raise ValueError("it has too many packages and dependencies")
        packages[_read_key(text)] = package
    # Since version 1.3 Bun keeps the packages of workspaces apart, except in older projects.
    version = lock.get("configVersion")
    isolated = isinstance(version, int) and version > 0 and len(lock["workspaces"]) > 1
    return BunLock(packages, bool(lock.get("patchedDependencies")), isolated)


def _read_key(text: str) -> Key:
    if len(text) > _MAX_KEY:
        raise ValueError("it has a package with a name that is too long")
    names = []
    parts = iter(text.split("/"))
    for part in parts:
        names.append(f"{part}/{next(parts, '')}" if part.startswith("@") else part)
    if not all(is_valid_name(name) and name.lower() != MODULES for name in names):
        raise ValueError(f"it has a malformed entry for {shown(text)}")
    return tuple(names)


def _read_package(text: str, entry: Any) -> LockedPackage:
    identity = entry[0] if isinstance(entry, list) and entry else None
    found = _IDENTITY_RE.fullmatch(identity) if isinstance(identity, str) else None
    if found is None or not is_valid_name(found[1]):
        raise ValueError(f"it has a malformed entry for {shown(text)}")
    package = LockedPackage(found[1], found[2], tuple(entry[1:]))
    folder = package.workspace
    if folder and not is_inside_project(folder.split("/")):
        raise ValueError(f"it has a workspace outside of the project: {shown(folder)}")
    return package
