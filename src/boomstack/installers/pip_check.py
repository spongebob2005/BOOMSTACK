"""Confirm that pip has put the scanned files in place, all of them, and changed nothing else.

pip compares the digest of every file that it installs. But it leaves out a package that is there
already in the wanted version, whatever file that came from, and ends as if all was well. So its own
report has to name every file of the plan, and afterwards the folder for packages has to hold each
of them once, in the planned version, and everything else as it was.

That folder is only looked at from outside. To ask the Python it belongs to would mean to start it,
and with it whatever the new packages run whenever Python starts.
"""

from __future__ import annotations

import os
import subprocess
from collections.abc import Collection, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from ..ecosystems.pypi.environment import PythonEnvironment
from ..ecosystems.pypi.spec import canonical_name, canonical_version, is_valid_name
from ..models import PostCheck
from ..untrusted import parse_json
from .conflicts import Owner, read_record
from .gate import InstallError
from .pip import pip_variables
from .pip_plan import read_installed
from .plan import InstallPlan, PlannedPackage

_TIMEOUT_S = 60
_MAX_NAMED = 3
_MAX_RECORD_BYTES = 32 * 1024 * 1024  # of a package with 15,000 files it has 2 MB

# Where pip installs to, worked out as pip does, and whether pip would refuse to.
_QUESTION = """
import json, os, sys, sysconfig
paths = sysconfig.get_paths(sysconfig.get_preferred_scheme("prefix"))
marker = os.path.join(sysconfig.get_path("stdlib"), "EXTERNALLY-MANAGED")
print()
print(json.dumps({
    "folders": [paths["purelib"], paths["platlib"]],
    "managed": sys.prefix == sys.base_prefix and os.path.isfile(marker),
}))
"""

# Versions by project. More than one means that the folder is broken: Python uses any of them.
Installed = Mapping[str, tuple[str, ...]]


@dataclass(frozen=True, slots=True)
class PackageFolders:
    """Where a Python has its packages: those in plain Python, and those for one platform."""

    paths: tuple[Path, ...]

    def read(self) -> Installed:
        """What is installed. Raises ``OSError`` if a folder cannot be read."""
        found: dict[str, list[str]] = {}
        for _, name, version in self._projects():
            found.setdefault(name, []).append(version)
        return {name: tuple(sorted(versions)) for name, versions in found.items()}

    def _projects(self) -> Iterator[tuple[Path, str, str]]:
        """Every folder with metadata, with the project and version in its name."""
        for path in self.paths:
            try:
                names = os.listdir(path)
            except FileNotFoundError:
                continue  # pip makes it when it is needed
            for name in names:
                if (project := _installed(name)) is not None:
                    yield path / name, *project

    def owners(self, places: Collection[str], besides: Collection[str]) -> dict[str, Owner]:
        """Which of ``places`` belong to a project that is installed, but not to ``besides``.

        A package without a list of its files is passed over. Raises ``OSError`` like ``read``.
        """
        found: dict[str, Owner] = {}
        for folder, project, _ in self._projects():
            if project in besides:
                continue
            try:
                with (folder / "RECORD").open("rb") as stream:
                    record = stream.read(_MAX_RECORD_BYTES)
            except OSError:
                continue
            for place, digest in read_record(record.decode("utf-8", "replace")).items():
                if place in places:
                    found[place] = (project, digest)
        return found


def _installed(name: str) -> tuple[str, str] | None:
    """The project and version in the name of a folder with metadata; None for any other name."""
    stem, ending = os.path.splitext(name)
    if ending.lower() == ".dist-info":
        # A version has no "-" here. A name can: pip accepts a wheel that does not write it as "_".
        project, _, version = stem.rpartition("-") if "-" in stem else (stem, "", "")
    elif ending.lower() == ".egg-info":  # the older kind; the version of Python can follow
        project, _, version = stem.partition("-")
    else:
        return None
    # pip renames what it is about to delete to "~...", and Python takes no notice of it.
    return (canonical_name(project), version) if is_valid_name(project) else None


def find_package_folders(
    python: PythonEnvironment, environ: Mapping[str, str], *, to_install: bool = True
) -> PackageFolders:
    """Where pip would install to. Raises ``InstallError`` if there is no answer, or if pip may not
    and that is what the answer is for.

    This starts the Python with all that is installed in it, as the pip that is run next does.
    """
    problem = InstallError(f"{python.python} did not say where its packages are", "tool")
    try:
        completed = subprocess.run(  # noqa: S603 - a Python the person chose, a fixed question
            [str(python.python), "-I", "-B", "-c", _QUESTION],
            cwd=python.python.parent,
            env=pip_variables(environ),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=_TIMEOUT_S,
            check=False,
        )
        # What is installed can have printed something first.
        answer = parse_json(completed.stdout.strip().rpartition(b"\n")[2])
        folders = [Path(folder) for folder in answer["folders"]]
        managed = answer["managed"]
    except (OSError, subprocess.TimeoutExpired, KeyError, TypeError, ValueError) as exc:
        raise problem from exc
    if completed.returncode != 0 or not folders or not all(f.is_absolute() for f in folders):
        raise problem
    if managed and to_install:
        raise InstallError(
            f"{python.python} belongs to the operating system, which manages its packages: make a "
            "virtual environment and activate it, or name it with --python PATH",
            "usage",
        )
    # Both are often the same one, on some systems by a link.
    return PackageFolders(tuple(dict.fromkeys(folder.resolve() for folder in folders)))


def changed(before: Installed, after: Installed) -> tuple[str, ...]:
    """The projects that were added, removed or replaced."""
    names = before.keys() | after.keys()
    return tuple(sorted(name for name in names if before.get(name) != after.get(name)))


def confirm(
    plan: InstallPlan, report: bytes | None, before: Installed, after: Installed
) -> PostCheck:
    """``report`` is what pip wrote about the install, the others what the folders held."""
    if report is None:
        return PostCheck("skipped", detail="pip did not say what it installed")
    try:
        said = read_installed(report)
    except (ValueError, RecursionError) as exc:
        return PostCheck("skipped", detail=f"pip's report of the install cannot be used: {exc}")

    wanted = {package.name: package for package in plan.packages}
    left_out = [name for name in wanted if name not in said]
    others = [name for name, file in said.items() if not _is_same_file(file, wanted.get(name))]
    misplaced = [
        name
        for name, package in wanted.items()
        if name in said and not _is_in_place(package.version, after.get(name, ()))
    ]
    besides = [name for name in changed(before, after) if name not in wanted]
    problems = []
    if left_out:
        problems.append(f"pip kept another file than the scanned one for {named(left_out)}")
    if others:
        problems.append(f"pip installed another file than the scanned one for {named(others)}")
    if misplaced:
        problems.append(f"not only the scanned version is in place for {named(misplaced)}")
    if besides:
        problems.append(f"{named(besides)} changed at the same time and was not scanned")
    if problems:
        return PostCheck("failed", detail="; ".join(problems))
    if len(wanted) == 1:
        [package] = plan.packages
        what = f"{package.name}=={package.version} is"
    else:
        what = f"all {len(wanted)} packages are"
    return PostCheck("passed", detail=f"{what} in place, and no other package has changed")


def _is_same_file(installed: PlannedPackage, planned: PlannedPackage | None) -> bool:
    return planned is not None and (installed.file_name, installed.integrity) == (
        planned.file_name,
        planned.integrity,
    )


def _is_in_place(version: str, found: Sequence[str]) -> bool:
    return [canonical_version(text) for text in found] == [canonical_version(version)]


def named(names: Sequence[str]) -> str:
    """The first few of them, for a sentence."""
    rest = len(names) - _MAX_NAMED
    return ", ".join(names[:_MAX_NAMED]) + (f" and {rest} more" if rest > 0 else "")
