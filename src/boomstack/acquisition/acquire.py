"""Acquire npm packages: a spec on the registry, or a local tarball.

Bun installs the same ones, so every function also takes the package manager that would do it.
"""

from __future__ import annotations

import contextlib
import re
from pathlib import Path

from ..advisories import AdvisoryLookup
from ..config import Config
from ..deadline import NO_DEADLINE, Deadline
from ..ecosystems.errors import PackageNotFound, RegistryError, VersionNotFound
from ..ecosystems.npm.history import package_history
from ..ecosystems.npm.registry import Resolution, fetch_packument, resolve
from ..ecosystems.npm.spec import PackageSpec, is_exact_version, is_valid_name
from ..installers.plan import PlannedPackage
from ..models import (
    ArchiveContents,
    Evidence,
    PackageIdentity,
    PackageManager,
    PluginFinding,
    Severity,
)
from ..untrusted import parse_json
from .archive import MB
from .fetch import Fetcher
from .integrity import (
    ACQUISITION_PLUGIN_ID,
    ACQUISITION_VERSION,
    IntegrityResult,
    parse_sri,
    verify,
)
from .pipeline import UNKNOWN, Acquisition, Reading, Release, acquire_file, acquire_release
from .unpack import read_archive

_VERSION_PREFIX_RE = re.compile(r"^[v=\s]+")


def acquire_registry(
    spec: PackageSpec,
    config: Config,
    fetcher: Fetcher,
    advisories: AdvisoryLookup | None = None,
    deadline: Deadline = NO_DEADLINE,
    package_manager: PackageManager = "npm",
) -> Acquisition:
    """Resolve ``spec`` on the configured registry, look it up, download, verify and read it.

    ``advisories`` is the known-malicious lookup; with None no lookup runs. The fetcher and the
    lookup have the deadline of their own; ``deadline`` limits reading the archive. Raises
    ``PackageNotFound`` or ``VersionNotFound`` when the spec names nothing published.
    """

    def find_release() -> Release:
        resolution = look_up(spec, config, fetcher)
        return Release(
            identity=PackageIdentity(
                package_manager, resolution.name, resolution.version, config.registry
            ),
            url=resolution.tarball_url,
            integrity=resolution.integrity or resolution.shasum or "",
            described_as="package tarball",
            resolved=f"{spec} -> {resolution.version}",
            check=lambda data: verify(data, resolution.integrity, resolution.shasum),
            read=lambda data: _read_release(data, resolution, config, deadline),
        )

    requested = PackageIdentity(package_manager, spec.name, UNKNOWN, config.registry)
    return acquire_release(requested, find_release, config, fetcher, advisories)


def acquire_planned(
    package: PlannedPackage,
    installer: str,
    config: Config,
    fetcher: Fetcher,
    advisories: AdvisoryLookup | None = None,
    deadline: Deadline = NO_DEADLINE,
    package_manager: PackageManager = "npm",
) -> Acquisition:
    """Look up, download, verify and read the file that ``installer`` put in its plan.

    The plan can have its hash from a lockfile that came with the project, so the registry has to
    agree with it.
    """

    def find_release() -> Release:
        wanted = PackageSpec(package.name, package.version, "version")
        try:
            found = look_up(wanted, config, fetcher)
        except (PackageNotFound, VersionNotFound) as exc:  # nobody mistyped a name here
            raise RegistryError(f"{installer} chose {wanted}, but {exc}") from exc
        if not _names_the_same_file(package.integrity, found):
            raise RegistryError(
                f"the registry has another hash for {wanted} than the plan of {installer}"
            )
        return Release(
            identity=planned,
            url=package.url,
            integrity=package.integrity,
            described_as="package tarball",
            resolved=f"{installer} chose {wanted}",
            check=lambda data: _verify_planned(data, package.integrity, found),
            read=lambda data: _read_release(data, found, config, deadline),
        )

    planned = PackageIdentity(package_manager, package.name, package.version, config.registry)
    return acquire_release(planned, find_release, config, fetcher, advisories)


def _names_the_same_file(planned: str, found: Resolution) -> bool:
    """Whether the registry has the planned hash. Old lockfiles only have the sha1 of a package."""
    ours, listed = parse_sri(planned), parse_sri(found.integrity or "")
    if not listed and found.integrity:
        return False
    with contextlib.suppress(ValueError):
        listed.setdefault("sha1", [bytes.fromhex(found.shasum or "")])
    shared = ours.keys() & listed.keys()
    return bool(shared) and all(set(ours[name]) & set(listed[name]) for name in shared)


def _verify_planned(data: bytes, planned: str, found: Resolution) -> IntegrityResult:
    """Check the bytes against the registry's own hash, and against the one in the plan."""
    result = verify(data, found.integrity, found.shasum)
    return verify(data, planned, None) if result.ok else result


def look_up(spec: PackageSpec, config: Config, fetcher: Fetcher) -> Resolution:
    """What the registry says about one version of a package. Downloads no package."""
    packument = fetch_packument(
        spec.name,
        registry=config.registry,
        fetcher=fetcher,
        max_bytes=config.limits.max_packument_mb * MB,
    )
    return resolve(spec, packument)


def _read_release(
    data: bytes, resolution: Resolution, config: Config, deadline: Deadline
) -> Reading:
    contents = read_archive(data, config.limits, deadline)
    mismatch = _identity_mismatch(contents, resolution)
    return Reading(
        contents,
        findings=(mismatch,) if mismatch else (),
        complete=mismatch is None,
        history=package_history(resolution.packument, resolution.version),
    )


def acquire_local(
    path: Path,
    config: Config,
    deadline: Deadline = NO_DEADLINE,
    package_manager: PackageManager = "npm",
) -> Acquisition:
    """Read a local ``.tgz``."""

    def read(data: bytes) -> tuple[Reading, str, str]:
        contents = read_archive(data, config.limits, deadline)
        return Reading(contents), *_manifest_identity(contents)

    return acquire_file(path, package_manager, config, read)


def _read_manifest(contents: ArchiveContents) -> dict | None:
    """The tarball's own package.json as a dict, or None if it is missing or unreadable."""
    entry = contents.get(f"{contents.root}/package.json")
    if entry is None or entry.text is None:
        return None
    try:
        manifest = parse_json(entry.text)
    except ValueError:
        return None
    return manifest if isinstance(manifest, dict) else None


def _published_form(version: str) -> str:
    """The parts of a version that the registry's record and the tarball must agree on.

    npm cleans a version on publish ("v1.0.0" -> "1.0.0", build metadata dropped), so the two may
    legitimately differ in the rest.
    """
    return _VERSION_PREFIX_RE.sub("", version).partition("+")[0]


def _identity_mismatch(contents: ArchiveContents, resolution: Resolution) -> PluginFinding | None:
    """A finding when the tarball's package.json names another package or version.

    The registry's metadata and the tarball's manifest are separate documents, and the registry
    does not require them to agree. A tarball that claims a different identity must not be
    reported as a clean scan of the requested one. A missing or unreadable manifest is already
    reported by the archive reader.
    """
    manifest = _read_manifest(contents)
    if manifest is None:
        return None
    name = manifest.get("name")
    version = manifest.get("version")
    if (
        name == resolution.name
        and isinstance(version, str)
        and _published_form(version) == _published_form(resolution.version)
    ):
        return None
    return PluginFinding(
        plugin_id=ACQUISITION_PLUGIN_ID,
        plugin_version=ACQUISITION_VERSION,
        status="finding",
        signal_id="manifest.identity_mismatch",
        severity=Severity.HIGH,
        confidence=1.0,
        evidence=(
            Evidence(
                "file",
                f"{contents.root}/package.json",
                f"name {name!r}, version {version!r}",
            ),
        ),
        explanation=(
            f"The tarball's package.json does not name {resolution.name}@{resolution.version}, "
            "the package and version the registry resolved."
        ),
    )


def _manifest_identity(contents: ArchiveContents) -> tuple[str, str]:
    """Name and version from the tarball's own package.json, or "unknown" if they are invalid."""
    manifest = _read_manifest(contents) or {}
    name = manifest.get("name")
    version = manifest.get("version")
    return (
        name if isinstance(name, str) and is_valid_name(name) else UNKNOWN,
        version if isinstance(version, str) and is_exact_version(version) else UNKNOWN,
    )
