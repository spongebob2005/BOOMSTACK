"""Find in ``bun.lock`` what an install would put into ``node_modules``.

The lockfile has the whole tree. Whatever is not known for certain to be in place, or to stay out,
has to be scanned.

* **In place** is a package whose folder is there with the right name and version. Bun has no
  record of what it installed. It looks at the same two things, and keeps the folder if they are
  right, whatever else is in it, and also if it is only a link.
* **For other systems** are packages with another ``os`` or ``cpu``. Bun skips those, also if they
  are not optional.
* **Bundled** packages come inside the archive of the one that they are below, and are scanned with
  it. Bun does not download them.
* **Everything else** has to be one file of the registry with a hash.

Bun has two layouts. In the usual one the folders follow the lockfile, but not always: if a package
is skipped, what it needs is too, and another version can take the free place. In the isolated one
every package has a folder of its own in ``node_modules/.bun``, and links to what it needs. So the
plan is certain about the packages, and whoever checks an install has to go by them, not by folder.
"""

from __future__ import annotations

import posixpath
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from ..ecosystems.npm.spec import PackageSpec
from .bun import LOCKFILE
from .bun_lock import BunLock, Key, LockedPackage, parse_bun_lock
from .bun_resolve import ResolvedTree, resolve
from .gate import InstallError
from .node_project import (
    MODULES,
    Platform,
    fits,
    installed_package,
    is_inside_project,
    registry_file,
)
from .plan import InstallPlan, PlannedPackage

_STORE = f"{MODULES}/.bun"


@dataclass(frozen=True, slots=True)
class BunPlan:
    install: InstallPlan
    tree: ResolvedTree
    isolated: bool  # the layout to install with
    # By folder, such as "node_modules/a/node_modules/b". One package can go to several. In the
    # isolated layout Bun adds a hash to the folder of a package with peer dependencies.
    places: Mapping[str, PlannedPackage]
    replaced: Mapping[PlannedPackage, tuple[str, ...]]  # the versions in these folders now
    in_place: frozenset[str]  # folders that stay as they are


def plan_install(
    spec: PackageSpec,
    project: Path,
    bun: Path,
    *,
    registry: str,
    environ: Mapping[str, str],
    timeout_s: int,
) -> BunPlan:
    """What ``bun add`` would add to ``project`` for ``spec``. Changes nothing.

    Raises ``InstallError`` if Bun finds no answer, or one that cannot be installed safely.
    """
    tree = resolve(spec, project, bun, registry=registry, environ=environ, timeout_s=timeout_s)
    try:
        return read_plan(tree, spec, project, registry=registry)
    except ValueError as exc:
        raise InstallError(f"Bun's plan for {spec} cannot be used: {exc}", "tool") from exc


def read_plan(tree: ResolvedTree, spec: PackageSpec, project: Path, *, registry: str) -> BunPlan:
    """The plan in the lockfile of ``tree``. Raises ``ValueError`` if a part of it is not as it
    should be, or would not come from ``registry``."""
    lock = tree.lock
    wanted = (spec.name,)
    _require_asked_for(lock.packages.get(wanted), spec)
    isolated = _is_isolated(project, lock)
    before = _locked_before(tree)
    # In the isolated layout their folders have a hash of what they get for these in the name.
    unsure = _with_peers(lock) if isolated else set()

    planned: dict[tuple[str, ...], list[str]] = {}
    replaced: dict[tuple[str, ...], list[str]] = {}
    keys: dict[Key, tuple[str, ...]] = {}
    kept: dict[Key, str] = {}
    elsewhere: set[str] = set()
    for key, package in lock.packages.items():
        if _is_own_folder(package) or _is_bundled(key, lock):
            continue
        place = _store_folder(package) if isolated else lock.folder(key)
        there = installed_package(project, place)
        if _is_for_another(tree.bun.platform, package):
            if key == wanted:
                raise ValueError(f"{spec.name} is not for this system")
            elsewhere.add(package.label)
        elif key not in unsure and _is_in_place(there, package, before.get(key)):
            kept[key] = place
        else:
            found = keys[key] = _registry_file(package, registry)
            folders = planned.setdefault(found, [])
            if place not in folders:
                folders.append(place)
                if there is not None and there != found[:2]:
                    replaced.setdefault(found, []).append(there[1])

    places: dict[str, PlannedPackage] = {}
    packages = {}
    for (name, version, url, integrity), folders in planned.items():
        package = PlannedPackage(
            name,
            version,
            posixpath.basename(url),
            url,
            integrity,
            requested=keys.get(wanted) == (name, version, url, integrity),
        )
        packages[name, version, url, integrity] = package
        places.update(dict.fromkeys(folders, package))
    used = {need for key in keys for need in lock.needs(key)} | {wanted}
    return BunPlan(
        InstallPlan(
            tuple(packages.values()),
            tuple(sorted({lock.packages[key].name for key in used if key in kept})),
            f"bun {tree.bun.version}",
            tuple(sorted(elsewhere)),
        ),
        tree,
        isolated,
        places,
        {packages[key]: tuple(dict.fromkeys(versions)) for key, versions in replaced.items()},
        frozenset(kept.values()) - places.keys(),
    )


def _require_asked_for(package: LockedPackage | None, spec: PackageSpec) -> None:
    if package is None:
        raise ValueError(f"it does not contain {spec.name}")
    if package.workspace is not None:
        raise ValueError(f"{spec.name} is a folder of this project")
    # The registry leaves out what follows a "+".
    versions = {package.source.partition("+")[0], spec.selector.partition("+")[0]}
    if package.name != spec.name or (spec.kind == "version" and len(versions) > 1):
        raise ValueError(f"it is for {package.label}")


def _is_own_folder(package: LockedPackage) -> bool:
    """Whether it is a part of the project: a workspace, or a folder that a manifest names."""
    if package.workspace is not None:
        return True
    kind, _, path = package.source.partition(":")
    parts = path.removeprefix("./").split("/")
    # An archive in the project is not read by anyone, so it is refused like one from elsewhere.
    return kind == "file" and is_inside_project(parts) and not path.endswith((".tgz", ".tar.gz"))


def _is_bundled(key: Key, lock: BunLock) -> bool:
    if lock.packages[key].details.get("bundled") is not True:
        return False
    around = lock.packages.get(key[:-1])
    return around is not None and around.is_release


def _is_for_another(platform: Platform, package: LockedPackage) -> bool:
    details = package.details
    # The third condition of Bun, the C library, is left out: a package too many is scanned, not
    # one too few.
    return not (fits(platform.os, details.get("os")) and fits(platform.cpu, details.get("cpu")))


# In place


def _is_isolated(project: Path, lock: BunLock) -> bool:
    """The layout that ``node_modules`` has now, so that Bun does not install all of it again."""
    if (project / _STORE).is_dir():
        return True
    return lock.isolated and not (project / MODULES).is_dir()


def _store_folder(package: LockedPackage) -> str:
    own = f"{package.name.replace('/', '+')}@{package.source}"
    return f"{_STORE}/{own}/{MODULES}/{package.name}"


def _is_in_place(
    there: tuple[str, str] | None, package: LockedPackage, before: LockedPackage | None
) -> bool:
    if there is None or there[0] != package.name:
        return False
    # Nothing in the folder says which commit or archive it is from.
    return there[1] == package.source if package.is_release else package == before


def _locked_before(tree: ResolvedTree) -> Mapping[Key, LockedPackage]:
    try:
        return parse_bun_lock(tree.before[LOCKFILE]).packages
    except (KeyError, ValueError):
        return {}


def _with_peers(lock: BunLock) -> set[Key]:
    """The packages that have peer dependencies, or need one that has."""
    needed_by: dict[Key, list[Key]] = {}
    for key in lock.packages:
        for need in lock.needs(key):
            needed_by.setdefault(need, []).append(key)
    unread = [key for key, found in lock.packages.items() if found.details.get("peerDependencies")]
    found = set(unread)
    while unread:
        new = set(needed_by.get(unread.pop(), ())) - found
        found |= new
        unread += new
    return found


# From the registry


def _registry_file(package: LockedPackage, registry: str) -> tuple[str, str, str, str]:
    """Name, version, address and hash of the file that Bun would download."""
    name, version = package.name, package.source
    if not package.is_release:
        raise ValueError(f"{name} would come from {package.label}, not from {registry}")
    if len(package.values) != 3:
        raise ValueError(f"it has a malformed entry for {package.label}")
    url, _, integrity = package.values
    if url == "":
        url = f"{registry}/{name}/-/{name.rpartition('/')[2]}-{version}.tgz"
    return registry_file(name, version, url, integrity, registry)
