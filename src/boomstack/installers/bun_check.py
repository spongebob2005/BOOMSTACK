"""Confirm that Bun has put the scanned files in place, all of them, and added nothing else.

Bun keeps no record of what it installed, and it can put a package in another folder than the
lockfile says. So what counts is not where a folder is, but what is in it. Each one that is new has
to have the name and the files of a scanned package, or to come from the archive of the package
around it, or from the project itself. A link has to lead to such a folder, or to one that was in
place before.

An optional package that cannot be downloaded is left out, and Bun ends as if all was well. It also
leaves out what only bundled packages need. Those are the only reasons for a planned package to be
missing, and the check says which ones are.
"""

from __future__ import annotations

import os
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from ..models import PostCheck
from ..tree import PackageScan
from .bun_plan import STORE, BunPlan, own_folder, without_hash
from .folders import MODULES, as_is, is_folder
from .node_install import Confirmation, summary
from .node_project import MANIFEST, installed_package, installed_version
from .plan import PlannedPackage, named
from .unpacked import OwnFiles, ScannedFiles, Source, is_from, own_files

# Values that another folder or file in the same place would not have.
Mark = tuple[int, ...]


@dataclass(frozen=True, slots=True)
class Modules:
    """What is in every ``node_modules`` of a project at one moment, by place."""

    folders: dict[str, Mark] = field(default_factory=dict)  # of packages
    links: dict[str, str] = field(default_factory=dict)  # and where in the project they lead
    files: dict[str, Mark] = field(default_factory=dict)  # that are in no package


# What is there


def look_at(project: Path, plan: BunPlan) -> Modules:
    found = Modules()
    unread = _top_folders(plan)
    while unread:
        unread += _read_modules(project, unread.pop(), found)
    return found


def _top_folders(plan: BunPlan) -> list[str]:
    """The ``node_modules`` that are not in a package: of the project and its workspaces."""
    workspaces = {package.workspace for package in plan.tree.lock.packages.values()}
    return [MODULES, *(f"{place}/{MODULES}" for place in sorted(workspaces - {None, ""}))]


def _read_modules(project: Path, place: str, found: Modules) -> Iterator[str]:
    """Add what is in one ``node_modules``, or in a scope of it. Yields what is to be read next."""
    here = os.path.join(as_is(project), *place.split("/"))
    try:
        if not is_folder(os.lstat(here)):
            return
    except OSError:
        return
    in_scope = place.rpartition("/")[2].startswith("@")
    for name in sorted(os.listdir(here)):
        path, inner = os.path.join(here, name), f"{place}/{name}"
        entry = os.lstat(path)
        if is_folder(entry):
            if inner == STORE:
                yield from (_inside(inner, each) for each in os.listdir(path))
            elif name.startswith("@") and not in_scope:
                yield inner
            elif not name.startswith("."):  # there are programs, and what other tools keep
                found.folders[inner] = _mark(entry, os.path.join(path, MANIFEST))
                yield f"{inner}/{MODULES}"
        elif not name.startswith("."):
            if os.path.isfile(path) and not os.path.islink(path):
                found.files[inner] = _mark(entry)
            else:
                found.links[inner] = _where_to(project, inner)


def _inside(store: str, name: str) -> str:
    # The packages that all others can find are in a folder without a package of its own.
    return f"{store}/{name}" if name == MODULES else f"{store}/{name}/{MODULES}"


def _mark(entry: os.stat_result, manifest: str = "") -> Mark:
    # A system can give the number of a folder that was deleted to the next one. It is not likely
    # to do that for a file in it as well.
    mark = (entry.st_ino,)
    if not manifest:
        return (*mark, entry.st_size, entry.st_mtime_ns)
    try:
        inner = os.lstat(manifest)
    except OSError:
        return mark
    return (*mark, inner.st_ino, inner.st_size, inner.st_mtime_ns)


def _where_to(project: Path, place: str) -> str:
    target = Path(os.path.realpath(project / place))
    top = Path(os.path.realpath(project))
    return target.relative_to(top).as_posix() if target.is_relative_to(top) else str(target)


def _name(place: str) -> str:
    return place.rpartition(f"{MODULES}/")[2]


def _around(place: str) -> str:
    """The folder of the package that this one is inside of, or ""."""
    return place.rpartition(f"/{MODULES}/")[0]


# Before the install


def in_the_way(
    project: Path, plan: BunPlan, scans: Sequence[PackageScan], now: Modules
) -> str | None:
    """What keeps Bun from installing the plan as it was scanned."""
    for place in (*_top_folders(plan), *plan.places, *plan.in_place):
        if link := _link_on_the_way(project, place):
            return _remove_link(link, "change")
    expected = _Expected(project, plan, scans)
    for place in now.links:
        if expected.is_planned(place) and expected.says_it_is_planned(place):
            return _remove_link(place, "keep in place of the scanned package")
    kept = [
        expected.label(place)
        for place in now.folders
        if expected.is_planned(place)
        and (plan.isolated or expected.says_it_is_planned(place))
        and expected.source_of(place) is None
    ]
    if not kept:
        return None
    return (
        f"{MODULES} has folders for {named(kept)} with other files than those that were scanned, "
        f"and Bun would keep them. Delete {MODULES} and run the command again"
    )


def _remove_link(link: str, what_bun_does: str) -> str:
    return (
        f"{link} is only a link to another folder, which Bun could {what_bun_does}. Remove the "
        "link and run the command again"
    )


def _link_on_the_way(project: Path, place: str) -> str | None:
    parts = place.split("/")
    # A link in the place of the package itself does no harm. It stays or is replaced, and nothing
    # happens to its folder. Only in the isolated layout this depends on the version of Bun.
    is_package = parts[-1] != MODULES and not place.startswith(STORE)
    last = len(parts) - 1 if is_package else len(parts)
    for count in range(parts.index(MODULES) + 1, last + 1):
        try:
            found = os.lstat(project.joinpath(*parts[:count]))
        except OSError:
            return None
        if not is_folder(found):
            return "/".join(parts[:count])
    return None


# After it


class _Expected:
    """Which files the folders can have."""

    def __init__(self, project: Path, plan: BunPlan, scans: Sequence[PackageScan]) -> None:
        self._project = project
        self._plan = plan
        self._files = {scan.package: scan.files for scan in scans}
        self._read: dict[PlannedPackage, ScannedFiles] = {}
        self._by_name: dict[str, dict[PlannedPackage, None]] = {}
        for place, package in plan.places.items():
            self._by_name.setdefault(_name(place), {})[package] = None
        self.own: dict[str, str] = {}  # the folders of the project, by the name of the package
        for key, package in plan.tree.lock.packages.items():
            if (folder := own_folder(package)) is not None:
                self.own[key[-1]] = self.own[package.name] = folder or "."

    def is_planned(self, place: str) -> bool:
        return without_hash(place) in self._plan.places

    def label(self, place: str) -> str:
        package = self._plan.places.get(without_hash(place))
        if package is None:
            package = next(iter(self._by_name[_name(place)]))
        return _label(package)

    def says_it_is_planned(self, place: str) -> bool:
        """Whether Bun would take the folder for the planned package, and keep it."""
        package = self._plan.places[without_hash(place)]
        return installed_package(self._project, place) == (package.name, package.version)

    def bundled(self, place: str) -> PlannedPackage | None:
        """The planned package that a folder has in the version of another archive. An older Bun
        then does not install the planned one."""
        there = installed_package(self._project, place)
        candidates = self._by_name.get(_name(place), ())
        return next((p for p in candidates if (p.name, p.version) == there), None)

    def names(self, place: str) -> bool:
        return _name(place) in self._by_name

    def source_of(self, place: str) -> tuple[PlannedPackage, ScannedFiles] | None:
        """The scanned package whose files are in this folder."""
        folder = self._project / place
        if not os.path.isfile(os.path.join(as_is(folder), MANIFEST)):
            return None
        for package in self._by_name.get(_name(place), ()):
            files = self._read.get(package)
            if files is None:
                files = self._read[package] = ScannedFiles.of(self._files.get(package, {}))
            if is_from(files, folder):
                return package, files
        return None

    def other_source_of(self, place: str, around: Source | None) -> Source | None:
        """The same for a folder that came with the package around it, or from the project."""
        if bundle := self.bundle_of(place, around):
            return bundle
        if (name := _name(place)) in self.own:
            own = OwnFiles(self._project / self.own[name])
            return own if is_from(own, self._project / place) else None
        return None

    def bundle_of(self, place: str, around: Source | None) -> Source | None:
        """``around`` as the source of a folder in it, if that has only files from there."""
        inner = around.inside(_name(place)) if around else None
        return inner if inner is not None and is_from(inner, self._project / place) else None


def confirm(
    project: Path, plan: BunPlan, scans: Sequence[PackageScan], before: Modules, after: Modules
) -> Confirmation:
    """Whether what is there after the install is what was planned, and nothing else changed."""
    expected = _Expected(project, plan, scans)
    found: dict[PlannedPackage, None] = {}
    sources: dict[str, Source] = {}
    old, others, besides = [], [], []
    for place in sorted(after.folders, key=len):  # what is around a folder comes first
        unchanged = after.folders[place] == before.folders.get(place)
        if unchanged and not expected.is_planned(place):
            continue
        around = sources.get(_around(place))
        if planned := expected.source_of(place):
            found[planned[0]] = None
            # The same files can also be from the archive around them, and only that one has the
            # packages in there as well.
            sources[place] = expected.bundle_of(place, around) or planned[1]
        elif other := expected.other_source_of(place, around):
            sources[place] = other
            if bundled := expected.bundled(place):
                found[bundled] = None
        elif next(own_files(project / place), None) is None:
            continue
        elif not expected.names(place):
            besides.append(place)
        else:
            (old if unchanged else others).append(expected.label(place))

    for place, mark in after.files.items():
        folder = _around(place)
        source, path = sources.get(folder), place[len(folder) + 1 :]
        if mark != before.files.get(place) and not (
            source and source.has(path, os.path.join(as_is(project), *place.split("/")))
        ):
            besides.append(place)
    # A package that was in place can be a link itself.
    in_place = {after.links.get(place, place) for place in plan.in_place}
    known = {*sources, *in_place, *expected.own.values()}
    for place, target in after.links.items():
        is_own = target.startswith(f"{STORE}/") and _name(target) in expected.own
        if target != before.links.get(place) and target not in known and not is_own:
            besides.append(place)
    lost = [
        place
        for place in before.folders
        if place in plan.in_place and place not in after.folders and place not in after.links
    ]

    reported = {*old, *others}
    absent = [p for p in plan.install.packages if p not in found and _label(p) not in reported]
    optional = [_label(package) for package in absent if package in plan.optional]
    needed = [_label(package) for package in absent if package not in plan.optional]
    problems = []
    if needed:
        problems.append(f"Bun did not install {named(needed)}")
    if old:
        problems.append(f"Bun kept a folder that was there before for {named(old)}")
    if others:
        problems.append(f"Bun installed another file than the scanned one for {named(others)}")
    if besides:
        problems.append(f"{named(besides)} changed at the same time and was not scanned")
    if lost:
        problems.append(f"Bun removed {named(lost)}")
    requested = plan.install.requested
    status, detail = "failed", "; ".join(problems)
    if not problems:
        status, detail = "passed", summary("Bun", len(plan.install.packages), optional)
    return Confirmation(
        PostCheck(
            status,
            installed_version(project, plan.wanted),
            requested.integrity if requested in found else None,
            detail,
        ),
        len(besides),
    )


def is_in_every_place(project: Path, plan: BunPlan, now: Modules) -> bool:
    """Whether every planned folder has its package, by name and version."""
    there = {without_hash(place): installed_package(project, place) for place in now.folders}
    return all(there.get(place) == (p.name, p.version) for place, p in plan.places.items())


def left_out(project: Path, plan: BunPlan, now: Modules) -> list[str]:
    """The packages that Bun did not install and that nothing needs."""
    there = {
        (_name(place), installed_package(project, place))
        for place in now.folders.keys() - plan.in_place
    }
    found = {
        package
        for place, package in plan.places.items()
        if (_name(place), (package.name, package.version)) in there
    }
    return [_label(p) for p in plan.install.packages if p in plan.optional - found]


def _label(package: PlannedPackage) -> str:
    return f"{package.name}@{package.version}"
