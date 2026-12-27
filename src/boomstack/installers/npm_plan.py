"""Find in a lockfile what an install would put into ``node_modules``.

npm writes down the whole tree. Most of it can be in place already, a part is for other systems, and
the rest is what the install would add or change. That rest is what has to be scanned, so whatever
is not known for certain to be in place, or to stay out, belongs to it.

* **In place** is a package that npm recorded in ``node_modules`` itself with the same version and
  hash, and whose folder is there. The lockfile of the project says nothing about that: after a
  ``git clone`` it lists everything, and nothing is there. A link to a folder elsewhere does not
  count, as npm removes it and installs the package again.
* **For other systems** are optional packages with another ``os`` or ``cpu``. npm skips those.
* **Bundled** packages come inside the archive of another one and are scanned with it. Which ones
  these are follows from ``bundleDependencies``, as it does for npm. An entry that only calls itself
  bundled would be downloaded.
* **Everything else** has to be one file of the registry with a hash. A repository, an address or a
  folder can hold something else tomorrow, so an install that would add one is refused.

The lockfile can come from a stranger's project and repeats what packages say about themselves.
"""

from __future__ import annotations

import os
import posixpath
import re
import stat
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..acquisition.integrity import parse_sri
from ..ecosystems.npm.spec import PackageSpec, is_exact_version, is_valid_name
from ..untrusted import parse_json
from .gate import InstallError
from .npm import MANIFEST, MAX_LOCKFILE_BYTES, Platform, parse_lockfile, same_integrity
from .npm_resolve import ResolvedTree, resolve
from .plan import InstallPlan, PlannedPackage

MODULES = "node_modules"
# Where npm keeps what it installed; written by npm only.
_RECORD = f"{MODULES}/.package-lock.json"
_MAX_MANIFEST_BYTES = 16 * 1024 * 1024
# Windows allows 260 characters and Linux 4,096, for the whole path of a file.
_MAX_PLACE = 1_000
# Packages, and what they need, together. The largest trees in use have about 10,000.
_MAX_SIZE = 100_000
_MAX_SHOWN = 200
_NEEDS = ("dependencies", "optionalDependencies", "peerDependencies")
# Windows has two kinds of links, and not every Python tells the second from a folder.
_LINKS = (stat.IO_REPARSE_TAG_SYMLINK, stat.IO_REPARSE_TAG_MOUNT_POINT) if os.name == "nt" else ()
_URL_RE = re.compile(r"[A-Za-z0-9@/._~%+:-]{1,2000}\.tgz")
_REPOSITORY_RE = re.compile(r"git[+:@]|ssh:|(?:github|gitlab|bitbucket|gist):", re.IGNORECASE)

Entry = Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class NpmPlan:
    install: InstallPlan
    tree: ResolvedTree
    # By folder, such as "node_modules/a/node_modules/b". One package can go to several.
    places: Mapping[str, PlannedPackage]
    replaced: Mapping[PlannedPackage, tuple[str, ...]]  # the versions in these folders now
    wanted: str  # the folder of the package that was asked for
    in_place: frozenset[str]  # folders that stay as they are
    links: frozenset[str]  # to folders of the project, and to packages with a folder of their own


def plan_install(
    spec: PackageSpec,
    project: Path,
    npm: Path,
    *,
    registry: str,
    environ: Mapping[str, str],
    timeout_s: int,
) -> NpmPlan:
    """What ``npm install`` would add to ``project`` for ``spec``. Changes nothing.

    Raises ``InstallError`` if npm finds no answer, or one that cannot be installed safely.
    """
    tree = resolve(spec, project, npm, registry=registry, environ=environ, timeout_s=timeout_s)
    try:
        return read_plan(tree, spec, project, registry=registry)
    except ValueError as exc:
        raise InstallError(f"npm's plan for {spec} cannot be used: {exc}", "tool") from exc


def read_plan(tree: ResolvedTree, spec: PackageSpec, project: Path, *, registry: str) -> NpmPlan:
    """The plan in the lockfile of ``tree``. Raises ``ValueError`` if a part of it is not as it
    should be, or would not come from ``registry``."""
    entries = _read_entries(tree.packages)
    before = read_record(project)
    bundled = _bundled(entries)
    wanted = f"{MODULES}/{spec.name}"
    _require_asked_for(entries.get(wanted), spec)

    places: dict[str, PlannedPackage] = {}
    planned: dict[tuple[str, ...], list[str]] = {}
    replaced: dict[tuple[str, ...], list[str]] = {}
    kept: set[str] = set()
    links: set[str] = set()
    elsewhere: set[str] = set()
    for place, entry in entries.items():
        if place in bundled:
            continue
        if _is_known_link(entry, entries):
            links.add(place)
            continue
        if _is_in_place(project, place, entry, before.get(place)):
            kept.add(place)
        elif _is_for_another(tree.npm.platform, entry):
            if place == wanted:
                raise ValueError(f"{spec.name} is not for this system")
            elsewhere.add(_label(place, entry))
        else:
            found = _registry_file(place, entry, registry)
            planned.setdefault(found, []).append(place)
            old = _installed_version(project, place)
            if old not in (None, found[1]):
                replaced.setdefault(found, []).append(old)

    packages = {}
    for (name, version, url, integrity), folders in planned.items():
        package = PlannedPackage(
            name, version, posixpath.basename(url), url, integrity, requested=wanted in folders
        )
        packages[name, version, url, integrity] = package
        places.update(dict.fromkeys(folders, package))
    used = {_name(place, entries[place]) for place in _needed_by(places, entries) if place in kept}
    if wanted in kept:
        used.add(spec.name)
    return NpmPlan(
        InstallPlan(
            tuple(packages.values()),
            tuple(sorted(used)),
            f"npm {tree.npm.version}",
            tuple(sorted(elsewhere)),
        ),
        tree,
        places,
        {packages[key]: tuple(dict.fromkeys(versions)) for key, versions in replaced.items()},
        wanted,
        frozenset(kept),
        frozenset(links),
    )


def _read_entries(packages: Mapping[str, Any]) -> dict[str, Entry]:
    """The entries for folders in ``node_modules``. The others are folders of the project."""
    entries = {}
    size = 0
    for place, entry in packages.items():
        if len(place) > _MAX_PLACE:
            raise ValueError("it has a folder with a name that is too long")
        parts = place.split("/")
        # Windows and macOS do not tell "Node_Modules" from "node_modules".
        if MODULES not in [part.lower() for part in parts]:
            continue
        if not isinstance(entry, dict) or not _is_valid_place(parts):
            raise ValueError(f"it has a malformed entry for {_shown(place)}")
        size += 1 + sum(len(_table(entry.get(section))) for section in _NEEDS)
        if size > _MAX_SIZE:
            raise ValueError("it has too many packages and dependencies")
        entries[place] = entry
    return entries


def _is_valid_place(parts: list[str]) -> bool:
    """Whether it is ``node_modules/<name>``, any number of times, in a folder of the project."""
    if MODULES not in parts:
        return False
    first = parts.index(MODULES)
    if not _is_inside_project(parts[:first]):
        return False
    rest = parts[first:]
    while rest:
        length = 3 if len(rest) > 1 and rest[1].startswith("@") else 2
        name = "/".join(rest[1:length])
        if rest[0] != MODULES or not is_valid_name(name) or name.lower() == MODULES:
            return False
        rest = rest[length:]
    return True


def _is_inside_project(parts: list[str]) -> bool:
    """For a folder of the project itself, as npm writes it on every system."""
    return not any(
        part in ("", ".", "..") or part.lower() == MODULES or "\\" in part or ":" in part
        for part in parts
    )


def _table(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, dict) else {}


def _shown(value: Any) -> str:
    text = str(value)
    return text if len(text) <= _MAX_SHOWN else text[:_MAX_SHOWN] + "..."


def _name(place: str, entry: Entry) -> str:
    """The package in this folder. An alias has a folder of another name."""
    name = entry.get("name", place.rpartition(f"{MODULES}/")[2])
    if not isinstance(name, str) or not is_valid_name(name):
        raise ValueError(f"it has a package without a valid name in {place}")
    return name


def _label(place: str, entry: Entry) -> str:
    return f"{_name(place, entry)}@{_shown(entry.get('version'))}"


def _require_asked_for(entry: Entry | None, spec: PackageSpec) -> None:
    if entry is None:
        raise ValueError(f"it does not contain {spec.name}")
    if entry.get("link"):
        raise ValueError(f"{spec.name} is a folder of this project")
    found = _label(f"{MODULES}/{spec.name}", entry)
    # The registry leaves out what follows a "+".
    expected = spec.selector.partition("+")[0]
    if _name(f"{MODULES}/{spec.name}", entry) != spec.name or (
        spec.kind == "version" and str(entry.get("version")).partition("+")[0] != expected
    ):
        raise ValueError(f"it is for {found}")


def _is_known_link(entry: Entry, entries: Mapping[str, Entry]) -> bool:
    """Whether npm would only link to a folder of the project, such as a workspace, or to a package
    with an entry of its own, as it does if packages need each other in a circle."""
    target = entry.get("resolved")
    if entry.get("link") is not True or not isinstance(target, str):
        return False
    if target in entries:
        return not entries[target].get("link")
    return _is_inside_project(target.split("/"))


# In place


def read_record(project: Path) -> Mapping[str, Any]:
    """What npm says it installed, by folder. Empty if it says nothing."""
    try:
        with (project / _RECORD).open("rb") as stream:
            raw = stream.read(MAX_LOCKFILE_BYTES + 1)
    except OSError:
        return {}
    lock, _ = parse_lockfile(raw, _RECORD)
    return lock["packages"] if lock else {}


def folder_id(project: Path, place: str) -> int | None:
    """A number that another folder in this place would not have, or None if there is no folder.

    Nor is there one if a link leads to it, from ``node_modules`` on.
    """
    parts = place.split("/")
    first = parts.index(MODULES)
    folder = project.joinpath(*parts[:first])
    try:
        for part in parts[first:]:
            folder /= part
            found = folder.lstat()
            if not stat.S_ISDIR(found.st_mode) or (_LINKS and found.st_reparse_tag in _LINKS):
                return None
    except OSError:
        return None
    return found.st_ino


def _is_in_place(project: Path, place: str, entry: Entry, old: Any) -> bool:
    if not isinstance(old, dict):
        return False
    if any(old.get(key) != entry.get(key) for key in ("version", "name", "link")):
        return False
    if entry.get("link"):
        return old.get("resolved") == entry.get("resolved") and (project / place).exists()
    hashes = (entry.get("integrity"), old.get("integrity"))
    if hashes == (None, None):  # from a repository, for example
        same = old.get("resolved") == entry.get("resolved")
    else:
        same = all(isinstance(value, str) for value in hashes) and same_integrity(*hashes)
    if not same or folder_id(project, place) is None:
        return False
    version = _installed_version(project, place)
    return version is not None and version == entry.get("version")


def _installed_version(project: Path, place: str) -> str | None:
    try:
        with (project / place / MANIFEST).open("rb") as stream:
            manifest = parse_json(stream.read(_MAX_MANIFEST_BYTES))
    except (OSError, ValueError):
        return None
    version = _table(manifest).get("version")
    return _shown(version) if isinstance(version, str) else None


# For other systems


def _is_for_another(platform: Platform | None, entry: Entry) -> bool:
    if platform is None or entry.get("optional") is not True:
        return False
    # The third condition of npm, the C library, is left out: Node.js can be linked to another
    # one than this Python, and a package too many is scanned, not one too few.
    return not (_fits(platform.os, entry.get("os")) and _fits(platform.cpu, entry.get("cpu")))


def _fits(value: str, listed: Any) -> bool:
    """As npm decides it. ``["!win32"]`` means any but that one."""
    names = [listed] if isinstance(listed, str) else listed
    if not names or not isinstance(names, list) or not all(isinstance(n, str) for n in names):
        return True
    excluded = [name[1:] for name in names if name.startswith("!")]
    if names == ["any"]:
        return True
    return value not in excluded and (value in names or len(excluded) == len(names))


# Bundled


def _bundled(entries: Mapping[str, Entry]) -> set[str]:
    """The folders that come inside the archive of a package further up."""
    found: set[str] = set()
    for place, entry in entries.items():
        names = entry.get("bundleDependencies")
        if not isinstance(names, list):
            continue
        inside = f"{place}/{MODULES}/"
        unread = [f"{inside}{name}" for name in names if isinstance(name, str)]
        while unread:
            other = unread.pop()
            # With an address of its own, npm could download it.
            if other in found or other not in entries or entries[other].get("resolved"):
                continue
            found.add(other)
            unread += [need for need in _needs(other, entries) if need.startswith(inside)]
    return found


def _needs(place: str, entries: Mapping[str, Entry]) -> Iterator[str]:
    """The folders that Node.js finds the dependencies of a package in."""
    entry = entries[place]
    for name in {name for section in _NEEDS for name in _table(entry.get(section))}:
        folder = place
        while True:
            if (
                found := f"{folder}/{MODULES}/{name}" if folder else f"{MODULES}/{name}"
            ) in entries:
                yield found
                break
            if not folder:
                break
            folder = folder.rpartition(f"{MODULES}/")[0].rstrip("/")


def _needed_by(places: Mapping[str, Any], entries: Mapping[str, Entry]) -> set[str]:
    return {need for place in places for need in _needs(place, entries)}


# From the registry


def _registry_file(place: str, entry: Entry, registry: str) -> tuple[str, str, str, str]:
    """Name, version, address and hash of the file that npm would download."""
    name, version = _name(place, entry), entry.get("version")
    if entry.get("link"):
        raise ValueError(f"{name} would come from {_shown(entry.get('resolved'))}, a folder")
    url, integrity = entry.get("resolved"), entry.get("integrity")
    if not isinstance(version, str) or not is_exact_version(version):
        raise ValueError(f"it has no valid version for {name}")
    if not isinstance(url, str):
        raise ValueError(f"it does not say where {name}@{version} comes from")
    if not url.startswith(f"{registry}/"):
        what = "a source repository" if _REPOSITORY_RE.match(url) else _shown(url)
        raise ValueError(f"{name}@{version} would come from {what}, not from {registry}")
    if not _URL_RE.fullmatch(url) or ".." in url:
        raise ValueError(f"the address of {name}@{version} is not that of a package")
    if not isinstance(integrity, str) or not parse_sri(integrity):
        raise ValueError(f"it has no hash for {name}@{version}")
    return name, version, url, integrity
