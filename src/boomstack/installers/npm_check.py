"""Confirm that npm has put the scanned files in place, all of them, and added nothing else.

npm checks the hash of every file that it downloads, but not of what is there already. If its record
of the installed packages is missing, it takes the hash from the lockfile and writes it down beside
a folder that anyone could have changed. So a planned package has to be in npm's record with the
planned hash, and its folder has to be another one than before.

The record is not enough either. npm writes down the hash of the archive, and can change the files
after that, as it does with a patch that a project has for a package. So they are compared with the
scanned ones as well.

An optional package that cannot be installed is left out, and npm ends as if all was well. It also
leaves out what its own lockfile calls extraneous, because nothing needs it. Those are the only
reasons for a planned package to be missing, and the check says which ones are.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..models import PostCheck
from ..tree import PackageScan
from .folders import MODULES
from .node_install import Confirmation, summary
from .npm import same_integrity
from .npm_plan import NpmPlan, folder_id, read_record
from .plan import named
from .unpacked import FilesFromNpm, is_as_npm_unpacks_it

# Values of the record are shown in the report; real versions and hashes are far shorter.
_MAX_SHOWN = 200
_ORIGIN = ("name", "version", "resolved", "link")


@dataclass(frozen=True, slots=True)
class Modules:
    """The packages of a project at one moment, by their place."""

    record: Mapping[str, Any]  # what npm says; empty if it says nothing
    folders: Mapping[str, int | None]  # see ``folder_id``


def look_at(project: Path, plan: NpmPlan) -> Modules:
    places = (*plan.places, *plan.in_place)
    return Modules(read_record(project), {place: folder_id(project, place) for place in places})


def would_be_kept(plan: NpmPlan, now: Modules) -> list[str]:
    """The planned packages of which npm would leave a folder as it is, whatever is in it.

    It does so if its record says that they are installed, or has nothing about a folder that is
    there. The plan has them because the folder does not agree, or because nothing says what it is.
    """
    return [
        _label(plan, place)
        for place in plan.places
        if now.folders[place] is not None
        and (place not in now.record or _is_planned_file(plan, place, now.record[place]))
    ]


def left_out(plan: NpmPlan, now: Modules) -> list[str]:
    """The packages that npm did not install and that nothing needs."""
    return [
        _label(plan, place)
        for place in plan.places
        if now.folders[place] is None
        and place not in now.record
        and any(plan.tree.packages[place].get(name) is True for name in ("optional", "extraneous"))
        and place != plan.wanted
    ]


def confirm(
    project: Path, plan: NpmPlan, scans: Sequence[PackageScan], before: Modules, after: Modules
) -> Confirmation:
    """Whether what is there after the install is what was planned, and nothing else changed."""
    if not after.record:
        check = PostCheck("skipped", detail="npm did not write down what it installed")
        return Confirmation(check, 0)

    optional = left_out(plan, after)
    scanned = {scan.package: FilesFromNpm.of(scan.files) for scan in scans}
    missing, old, others = [], [], []
    for place in plan.places:
        entry, folder = after.record.get(place), after.folders[place]
        if not isinstance(entry, dict) or folder is None:
            missing.append(_label(plan, place))
        elif folder == before.folders[place]:
            old.append(_label(plan, place))
        elif not _is_planned_file(plan, place, entry) or not _has_only_scanned_files(
            project, plan, place, scanned[plan.places[place]]
        ):
            others.append(_label(plan, place))
    missing = [label for label in missing if label not in optional]
    besides = [place for place in after.record if not _is_expected(place, plan, before, after)]

    problems = []
    if missing:
        problems.append(f"npm did not install {named(missing)}")
    if old:
        problems.append(f"npm kept a folder that was there before for {named(old)}")
    if others:
        problems.append(f"npm installed another file than the scanned one for {named(others)}")
    if besides:
        problems.append(f"{named(besides)} changed at the same time and was not scanned")
    asked_for = after.record.get(plan.wanted)
    found = asked_for if isinstance(asked_for, dict) else {}
    status, detail = "failed", "; ".join(problems)
    if not problems:
        status, detail = "passed", summary("npm", len(plan.install.packages), optional)
    return Confirmation(
        PostCheck(status, _shown(found.get("version")), _shown(found.get("integrity")), detail),
        len(besides),
    )


def _is_same(entry: Mapping[str, Any], other: Mapping[str, Any]) -> bool:
    return all(entry.get(key) == other.get(key) for key in _ORIGIN)


def _is_planned_file(plan: NpmPlan, place: str, entry: Any) -> bool:
    return (
        isinstance(entry, dict)
        and _is_same(entry, plan.tree.packages[place])
        and same_integrity(entry.get("integrity"), plan.places[place].integrity)
    )


def _has_only_scanned_files(project: Path, plan: NpmPlan, place: str, files: FilesFromNpm) -> bool:
    def is_other(path: str) -> bool:
        inner = f"{place}/{path}"
        return inner in plan.places or inner in plan.in_place or inner in plan.links

    return is_as_npm_unpacks_it(files, project / place, is_other)


def _is_expected(place: str, plan: NpmPlan, before: Modules, after: Modules) -> bool:
    """Whether the plan accounts for an entry in npm's record."""
    if place in plan.places or MODULES not in place.split("/"):  # else a folder of the project
        return True
    entry = after.record[place]
    if not isinstance(entry, dict):
        return False
    if place in plan.in_place:
        unchanged = after.folders[place] == before.folders[place]
        return unchanged and _is_same(entry, before.record[place])
    if place in plan.links:
        return _is_same(entry, plan.tree.packages[place])
    # What came inside the archive of another package was scanned with it. For everything that npm
    # downloads it writes down from where.
    return not any(entry.get(key) for key in ("resolved", "integrity", "link")) and any(
        outer in plan.places or outer in plan.in_place for outer in _around(place)
    )


def _around(place: str) -> Iterator[str]:
    """The folders of the packages that this one is inside of."""
    while f"/{MODULES}/" in place:
        place = place.rpartition(f"/{MODULES}/")[0]
        yield place


def _label(plan: NpmPlan, place: str) -> str:
    return f"{plan.places[place].name}@{plan.places[place].version}"


def _shown(value: Any) -> str | None:
    return value[:_MAX_SHOWN] if isinstance(value, str) else None
