"""Choose the version and the file that ``pip install`` would, without running pip.

A scan is only worth something for the file that ends up installed, so this follows pip 26.3 and
uses the ``packaging`` library that pip itself uses to read and compare versions. It answers for
pip without options: a setting such as ``--pre``, ``--no-binary`` or another index can lead to a
different file. So can a dependency that rules out the newest version.

The rules, in pip's order:

1. Leave out files this Python cannot use, by file name and by the ``Requires-Python`` of the index.
2. Keep the requested version. Without one, keep pre-releases only if nothing else is left.
3. Leave out withdrawn ("yanked") files, unless a requested version has no other files.
4. Take the newest version; within it, the wheel that fits this Python best, before a source
   distribution; then the highest build number; then the last one in the index.

Step 2 comes before step 3: a project whose only final release was withdrawn has no version to
install, even if it has a pre-release.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Literal

from packaging.specifiers import SpecifierSet
from packaging.utils import BuildTag
from packaging.version import Version

from ...deadline import NO_DEADLINE, Deadline
from ..errors import RegistryError, VersionNotFound
from .filenames import parse_file_name
from .index import IndexFile, Project
from .spec import ProjectSpec, canonical_version, is_exact_version
from .target import PythonTarget

# Everything the names of installable files consist of. The name of the chosen file ends up in
# reports and on command lines.
_PLAIN_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+!-]*\Z")
# The longest Requires-Python among 600,000 real files has 77 characters.
_MAX_SHOWN_REQUIREMENT = 100


@dataclass(frozen=True, slots=True)
class Resolution:
    name: str
    version: str
    file: IndexFile
    kind: Literal["wheel", "sdist"]


@dataclass(frozen=True, slots=True)
class _Candidate:
    # The tags of a wheel are not kept: a name of legal length can stand for thousands of them.
    file: IndexFile
    version: Version
    rank: int | None  # how well a wheel fits, 0 is best; None for a source distribution
    build: BuildTag

    def preference(self) -> tuple[Version, bool, int, BuildTag]:
        return self.version, self.rank is not None, -(self.rank or 0), self.build


def resolve(
    spec: ProjectSpec, project: Project, target: PythonTarget, deadline: Deadline = NO_DEADLINE
) -> Resolution:
    """The file pip would install for ``spec`` on ``target``.

    Raises ``VersionNotFound`` when pip would find nothing to install, ``RegistryError`` when it
    would pick a file with an unusable name, and ``OutOfTime``.
    """
    named: list[tuple[IndexFile, Version]] = []
    candidates: list[_Candidate] = []
    python_fits: dict[str | None, bool] = {}  # few distinct values in thousands of files
    for file in project.files:
        deadline.check()
        parsed = parse_file_name(file.name, project.name)
        if parsed is None:
            continue
        named.append((file, parsed.version))
        if file.requires_python not in python_fits:
            python_fits[file.requires_python] = target.satisfies(file.requires_python)
        rank = target.rank(parsed.tags)
        if python_fits[file.requires_python] and (parsed.kind == "sdist" or rank is not None):
            candidates.append(_Candidate(file, parsed.version, rank, parsed.build))

    requested = SpecifierSet("" if spec.version is None else f"=={spec.version}")
    matching = list(requested.filter(candidates, key=lambda c: c.version))
    available = [c for c in matching if not c.file.yanked]
    if not available and spec.version is not None:
        available = matching
    if not available:
        if matching:
            raise VersionNotFound(
                f"every version of {spec.name} that pip could install was withdrawn (yanked)"
            )
        raise VersionNotFound(_why_nothing_fits(spec, named, python_fits, target))

    # max keeps the first of equals and pip the last.
    best = max(reversed(available), key=_Candidate.preference)
    version = str(best.version)
    if not _PLAIN_NAME_RE.match(best.file.name) or not is_exact_version(version):
        raise RegistryError(f"pip would pick a file with an unusable name: {best.file.name!r}")
    kind = "sdist" if best.rank is None else "wheel"
    return Resolution(project.name, version, best.file, kind)


def _why_nothing_fits(
    spec: ProjectSpec,
    named: Sequence[tuple[IndexFile, Version]],
    python_fits: Mapping[str | None, bool],
    target: PythonTarget,
) -> str:
    if not named:
        return f"{spec.name} has no files on PyPI that pip can install"
    if spec.version is not None:
        wanted = canonical_version(spec.version)
        named = [(f, version) for f, version in named if canonical_version(str(version)) == wanted]
        if not named:
            return f"{spec} is not published on PyPI"
    requirements = {file.requires_python for file, _ in named}
    if len(requirements) == 1:
        only = requirements.pop()
        if only is not None and not python_fits[only] and len(only) <= _MAX_SHOWN_REQUIREMENT:
            return f"{spec} needs Python {only}, and this is {target.label}"
    return f"{spec} has no file for {target.label}"
