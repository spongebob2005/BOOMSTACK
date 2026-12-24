"""Acquire npm packages: a spec on the registry, or a local tarball."""

from __future__ import annotations

import re
from pathlib import Path

from ..advisories import AdvisoryLookup
from ..config import Config
from ..deadline import NO_DEADLINE, Deadline
from ..ecosystems.npm.history import package_history
from ..ecosystems.npm.registry import Resolution, fetch_packument, resolve
from ..ecosystems.npm.spec import PackageSpec, is_exact_version, is_valid_name
from ..models import ArchiveContents, Evidence, PackageIdentity, PluginFinding, Severity
from ..untrusted import parse_json
from .archive import MB
from .fetch import Fetcher
from .integrity import ACQUISITION_PLUGIN_ID, ACQUISITION_VERSION, verify
from .pipeline import UNKNOWN, Acquisition, Reading, Release, acquire_file, acquire_release
from .unpack import read_archive

_VERSION_PREFIX_RE = re.compile(r"^[v=\s]+")


def acquire_registry(
    spec: PackageSpec,
    config: Config,
    fetcher: Fetcher,
    advisories: AdvisoryLookup | None = None,
    deadline: Deadline = NO_DEADLINE,
) -> Acquisition:
    """Resolve ``spec`` on the configured registry, look it up, download, verify and read it.

    ``advisories`` is the known-malicious lookup; with None no lookup runs. The fetcher and the
    lookup have the deadline of their own; ``deadline`` limits reading the archive. Raises
    ``PackageNotFound`` or ``VersionNotFound`` when the spec names nothing published.
    """

    def find_release() -> Release:
        packument = fetch_packument(
            spec.name,
            registry=config.registry,
            fetcher=fetcher,
            max_bytes=config.limits.max_packument_mb * MB,
        )
        resolution = resolve(spec, packument)
        return Release(
            identity=PackageIdentity("npm", resolution.name, resolution.version, config.registry),
            url=resolution.tarball_url,
            integrity=resolution.integrity or resolution.shasum or "",
            described_as="package tarball",
            resolved=f"{spec} -> {resolution.version}",
            check=lambda data: verify(data, resolution.integrity, resolution.shasum),
            read=lambda data: _read_release(data, resolution, config, deadline),
        )

    requested = PackageIdentity("npm", spec.name, UNKNOWN, config.registry)
    return acquire_release(requested, find_release, config, fetcher, advisories)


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


def acquire_local(path: Path, config: Config, deadline: Deadline = NO_DEADLINE) -> Acquisition:
    """Read a local ``.tgz``."""

    def read(data: bytes) -> tuple[Reading, str, str]:
        contents = read_archive(data, config.limits, deadline)
        return Reading(contents), *_manifest_identity(contents)

    return acquire_file(path, "npm", config, read)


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
