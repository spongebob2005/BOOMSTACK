"""From a package spec or a local tarball to verified, inventoried archive contents.

The stages run in a fixed order: resolution (registry only), advisory lookup (registry only),
download, integrity, reading. A stage that fails stops the chain and is recorded as a finding with
``complete = False``, so later stages never analyse bytes that were not verified. Errors the user
must fix (an unknown package or version, an unreadable local path) are raised instead, for the CLI
to report as usage errors. Anything else the registry sends that cannot be used, malformed or
contradictory, is a failed stage, never an exception: registry data is untrusted input.

The advisory lookup is the exception to stopping: when it fails, the package is still downloaded
and analysed, but the scan stays incomplete. When it names the version as malicious, the chain
stops before the download, so known-malicious code is never fetched.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from pathlib import Path

from ..advisories import AdvisoryLookup, AdvisoryResult, advisory_findings
from ..config import Config
from ..deadline import NO_DEADLINE, Deadline
from ..ecosystems.errors import PackageNotFound, RegistryError, VersionNotFound
from ..ecosystems.npm.history import package_history
from ..ecosystems.npm.registry import Resolution, fetch_packument, resolve
from ..ecosystems.npm.spec import PackageSpec, is_exact_version, is_valid_name
from ..models import (
    ArchiveContents,
    Evidence,
    PackageArtifact,
    PackageHistory,
    PackageIdentity,
    PluginFinding,
    Severity,
    StageResult,
    StageStatus,
)
from ..untrusted import parse_json
from .archive import MB
from .fetch import Fetcher, FetchError
from .integrity import (
    ACQUISITION_PLUGIN_ID,
    ACQUISITION_VERSION,
    compute_sri,
    integrity_finding,
    verify,
)
from .unpack import read_archive

UNKNOWN = "unknown"

_VERSION_PREFIX_RE = re.compile(r"^[v=\s]+")


class LocalFileError(Exception):
    """A local tarball path cannot be read."""


@dataclass(frozen=True, slots=True)
class Acquisition:
    # What the scan is about, known even when nothing was downloaded. The version is "unknown"
    # until the registry has resolved it.
    identity: PackageIdentity
    artifact: PackageArtifact | None
    contents: ArchiveContents | None
    resolution: Resolution | None  # None for local files
    findings: tuple[PluginFinding, ...]
    stages: tuple[StageResult, ...]
    complete: bool
    advisories: AdvisoryResult | None = None  # None when no lookup ran
    history: PackageHistory | None = None  # None for a local file, or when nothing was read


class _Stages:
    def __init__(self) -> None:
        self.done: list[StageResult] = []
        self._started = time.perf_counter()

    def record(self, name: str, status: StageStatus, detail: str = "") -> None:
        now = time.perf_counter()
        elapsed = int((now - self._started) * 1000)
        self.done.append(StageResult(name, status, elapsed, detail))
        self._started = now


def _failure(signal: str, location: str, explanation: str, detail: str) -> PluginFinding:
    return PluginFinding(
        plugin_id=ACQUISITION_PLUGIN_ID,
        plugin_version=ACQUISITION_VERSION,
        status="finding",
        signal_id=signal,
        severity=Severity.HIGH,
        confidence=1.0,
        evidence=(Evidence("url", location, detail),),
        explanation=explanation,
    )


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
    stages = _Stages()
    limits = config.limits
    identity = PackageIdentity("npm", spec.name, UNKNOWN, config.registry)

    try:
        packument = fetch_packument(
            spec.name,
            registry=config.registry,
            fetcher=fetcher,
            max_bytes=limits.max_packument_mb * MB,
        )
        resolution = resolve(spec, packument)
    except (PackageNotFound, VersionNotFound):
        raise
    except FetchError as exc:
        # A plain FetchError is a network failure or an error status; subclasses (size cap,
        # redirect, refused URL) keep their own signal so the report says what happened.
        signal = "acquisition.registry_unreachable" if type(exc) is FetchError else exc.signal_id
        stages.record("resolution", "failed", str(exc))
        finding = _failure(
            signal,
            config.registry,
            "The registry did not return a usable answer, so the package was not checked.",
            str(exc),
        )
        return Acquisition(
            identity, None, None, None, (finding,), tuple(stages.done), complete=False
        )
    except RegistryError as exc:
        stages.record("resolution", "failed", str(exc))
        finding = _failure(
            "acquisition.registry_invalid",
            config.registry,
            "The registry's answer was malformed or contradicted itself, so the package was "
            "not checked.",
            str(exc),
        )
        return Acquisition(
            identity, None, None, None, (finding,), tuple(stages.done), complete=False
        )
    stages.record("resolution", "ok", f"{spec} -> {resolution.version}")

    identity = PackageIdentity("npm", resolution.name, resolution.version, config.registry)
    advisory: AdvisoryResult | None = None
    findings: list[PluginFinding] = []
    if advisories is not None:
        advisory = advisories.lookup(identity)
        findings.extend(advisory_findings(advisory, identity.spec))
        if advisory.status == "failed":
            status: StageStatus = "failed"
        else:
            status = "warn" if advisory.recorded_at is not None else "ok"
        stages.record("advisories", status, advisory.describe(identity.spec))
        if advisory.malicious:
            stages.record("acquisition", "skipped", "not downloaded: OSV lists it as malicious")
            # Complete stays False: nothing was analysed. The advisory alone decides the block.
            return Acquisition(
                identity,
                None,
                None,
                resolution,
                tuple(findings),
                tuple(stages.done),
                complete=False,
                advisories=advisory,
            )
    looked_up = advisory is None or advisory.status == "ok"

    try:
        data = fetcher.get(
            resolution.tarball_url,
            accept="application/octet-stream",
            max_bytes=limits.max_tarball_mb * MB,
        )
    except FetchError as exc:
        stages.record("acquisition", "failed", str(exc))
        finding = _failure(
            exc.signal_id,
            resolution.tarball_url,
            "The package tarball could not be downloaded safely, so it was not checked.",
            str(exc),
        )
        return Acquisition(
            identity,
            None,
            None,
            resolution,
            (*findings, finding),
            tuple(stages.done),
            complete=False,
            advisories=advisory,
        )
    stages.record("acquisition", "ok", f"{len(data)} bytes downloaded")

    check = verify(data, resolution.integrity, resolution.shasum)
    finding = integrity_finding(check)
    if finding:
        findings.append(finding)
    artifact = PackageArtifact(
        identity=identity,
        resolved_url=resolution.tarball_url,
        integrity=resolution.integrity or resolution.shasum or "",
        sha256=check.sha256,
        size_bytes=len(data),
        source="registry",
        integrity_source="registry" if check.expected else "none",
        integrity_verified=check.ok,
    )
    if check.status == "mismatch":
        stages.record("integrity", "failed", "bytes do not match the registry's record")
        # The bytes are not what the registry published: they are neither read nor installed.
        return Acquisition(
            identity,
            artifact,
            None,
            resolution,
            tuple(findings),
            tuple(stages.done),
            complete=False,
            advisories=advisory,
        )
    integrity_status = "ok" if check.status == "verified" else "warn"
    stages.record("integrity", integrity_status, f"{check.algorithm or 'no hash'}: {check.status}")

    contents = read_archive(data, limits, deadline)
    findings.extend(contents.findings)
    complete = contents.complete
    mismatch = _identity_mismatch(contents, resolution)
    if mismatch:
        findings.append(mismatch)
        complete = False
    stages.record("unpack", "ok" if complete else "warn", f"{len(contents.files)} entries")
    return Acquisition(
        identity,
        artifact,
        contents,
        resolution,
        tuple(findings),
        tuple(stages.done),
        complete and looked_up,
        advisories=advisory,
        history=package_history(resolution.packument, resolution.version),
    )


def acquire_local(path: Path, config: Config, deadline: Deadline = NO_DEADLINE) -> Acquisition:
    """Read a local ``.tgz``. Its hash is computed, so nothing vouches for the bytes."""
    stages = _Stages()
    limits = config.limits
    cap = limits.max_tarball_mb * MB
    try:
        size = path.stat().st_size
        if size > cap:
            raise LocalFileError(f"{path} is larger than the {limits.max_tarball_mb} MB limit")
        data = path.read_bytes()
    except OSError as exc:
        raise LocalFileError(f"cannot read {path}: {exc.strerror}") from exc
    stages.record("acquisition", "ok", f"local file, {len(data)} bytes")

    sri = compute_sri(data)
    check = verify(data, sri, None)
    stages.record("integrity", "warn", "computed sha512; not checked against a registry")

    contents = read_archive(data, limits, deadline)
    stages.record("unpack", "ok" if contents.complete else "warn", f"{len(contents.files)} entries")

    name, version = _manifest_identity(contents)
    identity = PackageIdentity("npm", name, version, "")
    artifact = PackageArtifact(
        identity=identity,
        resolved_url="",
        integrity=sri,
        sha256=check.sha256,
        size_bytes=len(data),
        source="local",
        integrity_source="computed",
    )
    return Acquisition(
        identity,
        artifact,
        contents,
        None,
        contents.findings,
        tuple(stages.done),
        contents.complete,
    )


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
