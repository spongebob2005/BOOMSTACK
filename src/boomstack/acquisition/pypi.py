"""Acquire Python packages: the file pip would install from PyPI, or a local file."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path

from packaging.version import Version

from ..advisories import AdvisoryLookup
from ..config import Config
from ..deadline import NO_DEADLINE, Deadline, OutOfTime
from ..ecosystems.errors import PackageNotFound, RegistryError, VersionNotFound
from ..ecosystems.pypi.core_metadata import (
    CoreMetadata,
    metadata_findings,
    missing_metadata,
    read_core_metadata,
    required_by,
)
from ..ecosystems.pypi.filenames import ArchiveType, archive_type, parse_file_name
from ..ecosystems.pypi.history import first_wheel, package_history, version_before_this
from ..ecosystems.pypi.index import PYPI, Project, fetch_metadata, fetch_project
from ..ecosystems.pypi.manifest import dependencies_of, read_manifests
from ..ecosystems.pypi.sdist import read_sdist
from ..ecosystems.pypi.select import Resolution, resolve
from ..ecosystems.pypi.spec import ProjectSpec, canonical_name, is_exact_version, is_valid_name
from ..ecosystems.pypi.target import PythonTarget
from ..ecosystems.pypi.wheel import read_wheel
from ..installers.plan import PlannedPackage
from ..models import (
    ArchiveContents,
    EarlierVersion,
    Manifests,
    PackageHistory,
    PackageIdentity,
    PluginFinding,
    Severity,
)
from .archive import MB, finding
from .fetch import Fetcher, FetchError, FetchTimedOut
from .integrity import sha256_sri, verify_sha256
from .pipeline import (
    UNKNOWN,
    Acquisition,
    LocalFileError,
    Reading,
    Release,
    acquire_file,
    acquire_release,
)

_DESCRIBED_AS = {"wheel": "wheel", "sdist": "source distribution"}
_BUILD_NOTE = (
    "This is a source distribution: to install it, pip first runs code of the package and of its "
    "build tools. What that code produces or downloads was not checked."
)


@dataclass(frozen=True, slots=True)
class _Choice:
    project: Project
    found: Resolution
    explained: str  # how the request led to this file, for the report
    notes: tuple[str, ...]


def acquire_pypi(
    spec: ProjectSpec,
    config: Config,
    fetcher: Fetcher,
    target: PythonTarget,
    advisories: AdvisoryLookup | None = None,
    deadline: Deadline = NO_DEADLINE,
) -> Acquisition:
    """Find the file pip would install for ``spec`` on ``target``, look it up, download and read it.

    The fetcher and the lookup have the deadline of their own; ``deadline`` limits choosing and
    reading the file. Raises ``PackageNotFound`` or ``VersionNotFound`` when pip would find nothing.
    """

    def choose() -> _Choice:
        project = _fetch(spec.name, config, fetcher)
        found = resolve(spec, project, target, deadline)
        explained = f"{spec} -> {found.version}, {found.file.name} for {target.label}"
        scope = _scope(found, f"pip without options would install on {target.label}")
        return _Choice(project, found, explained, (scope,))

    requested = PackageIdentity("pip", spec.name, UNKNOWN, PYPI)
    return _acquire(requested, choose, config, fetcher, target, advisories, deadline)


def acquire_planned(
    package: PlannedPackage,
    installer: str,
    asked: ProjectSpec | None,
    config: Config,
    fetcher: Fetcher,
    target: PythonTarget,
    advisories: AdvisoryLookup | None = None,
    deadline: Deadline = NO_DEADLINE,
) -> Acquisition:
    """Look up, download and read the file that pip put in its plan for ``target``.

    It can be another file than ``acquire_pypi`` would choose, because pip also considers what
    other packages need, and here only wheels. The index has to agree with the plan about it.
    ``installer`` names the pip that made the plan. ``asked`` is what the person asked for, or None
    if the package is only needed by another one.
    """

    def choose() -> _Choice:
        try:
            project = _fetch(package.name, config, fetcher)
        except PackageNotFound as exc:  # nobody mistyped a name here
            raise RegistryError(f"pip chose {package.file_name}, but {exc}") from exc
        found = _planned_file(package, project)
        explained = f"{found.name}=={found.version}, {found.file.name} for {target.label}"
        notes = [_scope(found, f"{installer} chose for {target.label}")]
        if asked is not None:
            notes += _newer_without_wheel(asked, found, project, target, deadline)
        return _Choice(project, found, f"{installer} chose {explained}", tuple(notes))

    planned = PackageIdentity("pip", package.name, package.version, PYPI)
    return _acquire(planned, choose, config, fetcher, target, advisories, deadline)


def _acquire(
    requested: PackageIdentity,
    choose: Callable[[], _Choice],
    config: Config,
    fetcher: Fetcher,
    target: PythonTarget,
    advisories: AdvisoryLookup | None,
    deadline: Deadline,
) -> Acquisition:
    def find_release() -> Release:
        try:
            choice = choose()
        except OutOfTime as exc:
            raise FetchTimedOut("the time limit for the scan was reached") from exc
        found = choice.found
        return Release(
            identity=PackageIdentity("pip", found.name, found.version, PYPI),
            url=found.file.url,
            integrity=sha256_sri(found.file.sha256),
            described_as=_DESCRIBED_AS[found.kind],
            resolved=choice.explained,
            check=lambda data: verify_sha256(data, found.file.sha256),
            read=lambda data: _read_release(data, choice, target, config, fetcher, deadline),
            findings=_index_findings(found),
        )

    return acquire_release(requested, find_release, config, fetcher, advisories)


def _fetch(name: str, config: Config, fetcher: Fetcher) -> Project:
    return fetch_project(
        name,
        fetcher=fetcher,
        max_bytes=config.limits.max_packument_mb * MB,
        max_parts=config.limits.max_packument_parts,
    )


def _scope(found: Resolution, chosen: str) -> str:
    return (
        f"Only {found.file.name} was checked, the file that {chosen}. Other files of version "
        f"{found.version}, for other systems or Python versions, can differ."
    )


def _planned_file(package: PlannedPackage, project: Project) -> Resolution:
    """The file of the plan as the index describes it."""
    name = package.file_name
    file = next((file for file in project.files if file.name == name), None)
    if file is None:
        raise RegistryError(f"pip chose {name}, which PyPI does not list")
    if (file.url, sha256_sri(file.sha256)) != (package.url, package.integrity):
        raise RegistryError(f"PyPI describes {name} to pip and to BoomStack in different ways")
    parsed = parse_file_name(name, project.name)
    if parsed is None:
        raise RegistryError(f"pip chose a file with an unusable name: {name!r}")
    return Resolution(project.name, str(parsed.version), file, parsed.kind)


def _newer_without_wheel(
    asked: ProjectSpec,
    found: Resolution,
    project: Project,
    target: PythonTarget,
    deadline: Deadline,
) -> list[str]:
    try:
        newest = resolve(asked, project, target, deadline)
    except (VersionNotFound, RegistryError):
        return []
    if newest.kind == "wheel" or Version(newest.version) <= Version(found.version):
        return []
    return [
        f"Version {newest.version} of {found.name} is newer, but PyPI has no wheel of it for "
        f"{target.label}. Only wheels are installed, because pip has to run a source distribution "
        "to build it."
    ]


def _index_findings(found: Resolution) -> tuple[PluginFinding, ...]:
    if not found.file.yanked:
        return ()
    return (
        finding(
            "release.yanked",
            Severity.INFO,  # usually a broken release, which says nothing about its intent
            f"files[{found.file.name}].yanked",
            "The file was withdrawn from PyPI. pip installs it only because this exact version was "
            "asked for.",
            found.file.yanked_reason or "",
        ),
    )


def _read_release(
    data: bytes,
    choice: _Choice,
    target: PythonTarget,
    config: Config,
    fetcher: Fetcher,
    deadline: Deadline,
) -> Reading:
    found = choice.found
    contents, metadata = _read(data, archive_type(found.file.name), config, deadline)
    problems = metadata_findings(contents, metadata, found, target)
    history, manifests = None, Manifests()
    try:
        manifests = read_manifests(contents, metadata, found, deadline)
        history = package_history(choice.project, found, metadata, deadline)
        earlier = _earlier_version(choice.project, history, config, fetcher, deadline)
        history = replace(history, earlier=earlier)
    except OutOfTime:
        problems.append(_out_of_time())
    build = (_BUILD_NOTE,) if found.kind == "sdist" else ()
    notes = (*choice.notes, *build)
    return Reading(contents, tuple(problems), not problems, history, notes, manifests)


def _earlier_version(
    project: Project,
    history: PackageHistory,
    config: Config,
    fetcher: Fetcher,
    deadline: Deadline,
) -> EarlierVersion | None:
    """The index does not say what a version depends on, so this asks for one more small file.

    Without it, the scan of this version is as complete as before. Raises ``OutOfTime``.
    """
    version = version_before_this(history)
    if version is None:
        return None
    wheel = first_wheel(project, version)
    if wheel is None:
        return EarlierVersion(version, None, "files", "PyPI lists no metadata of a wheel for it")
    source = f"files[{wheel.name}].core-metadata"
    try:
        text = fetch_metadata(wheel, fetcher=fetcher, max_bytes=config.limits.max_file_mb * MB)
    except (FetchError, RegistryError) as exc:
        return EarlierVersion(version, None, source, str(exc))
    return EarlierVersion(version, dependencies_of(required_by(text), deadline), source)


def _out_of_time() -> PluginFinding:
    return finding(
        "analysis.out_of_time",
        Severity.INFO,  # not checked is not the same as risky; the scan is incomplete
        "files",
        "The time limit for the scan was reached before everything that is said about the project "
        "was read.",
    )


def acquire_local_pypi(path: Path, config: Config, deadline: Deadline = NO_DEADLINE) -> Acquisition:
    """Read a local wheel or source distribution."""
    file_type = archive_type(path.name)
    if file_type is None:
        raise LocalFileError(
            f"{path} is not named like a wheel (.whl) or a source distribution (.tar.gz, .zip)"
        )

    def read(data: bytes) -> tuple[Reading, str, str]:
        contents, metadata = _read(data, file_type, config, deadline)
        problems = missing_metadata(contents) if metadata is None else []
        manifests = Manifests()
        try:
            manifests = read_manifests(contents, metadata, None, deadline)
        except OutOfTime:
            problems.append(_out_of_time())
        notes = (_BUILD_NOTE,) if file_type.kind == "sdist" else ()
        reading = Reading(contents, tuple(problems), not problems, notes=notes, manifests=manifests)
        return reading, *_claimed_identity(metadata)

    return acquire_file(path, "pip", config, read)


def _read(
    data: bytes, file_type: ArchiveType, config: Config, deadline: Deadline
) -> tuple[ArchiveContents, CoreMetadata | None]:
    if file_type.kind == "wheel":
        contents = read_wheel(data, config.limits, deadline)
    else:
        contents = read_sdist(data, file_type.extension, config.limits, deadline)
    return contents, read_core_metadata(contents, file_type.kind)


def _claimed_identity(metadata: CoreMetadata | None) -> tuple[str, str]:
    """Name and version from the file's own metadata, or "unknown" if they are not clear."""
    if metadata is None:
        return UNKNOWN, UNKNOWN
    names = {canonical_name(name) if is_valid_name(name) else UNKNOWN for name in metadata.names}
    versions = {
        str(Version(version)) if is_exact_version(version) else UNKNOWN
        for version in metadata.versions
    }
    return (
        names.pop() if len(names) == 1 else UNKNOWN,
        versions.pop() if len(versions) == 1 else UNKNOWN,
    )
