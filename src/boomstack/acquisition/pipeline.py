"""From a request to verified, inventoried archive contents, the same way for every ecosystem.

The stages run in a fixed order: resolution (registry only), advisory lookup (registry only),
download, integrity, reading. A stage that fails stops the chain and is recorded as a finding with
``complete = False``, so later stages never analyse bytes that were not verified. Errors the user
must fix (an unknown package or version, an unreadable local path) are raised instead, for the CLI
to report as usage errors. Anything else the registry sends that cannot be used, malformed or
contradictory, is a failed stage, never an exception: registry data is untrusted input.

The advisory lookup is the exception to stopping: when it fails, the package is still downloaded
and analysed, but the scan stays incomplete. When it names the version as malicious, the chain
stops before the download, so known-malicious code is never fetched.

An ecosystem supplies what differs: which file a request leads to (a ``Release``), how to check its
bytes and how to read them.
"""

from __future__ import annotations

import stat
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from ..advisories import AdvisoryLookup, AdvisoryResult, advisory_findings
from ..config import Config
from ..ecosystems.errors import PackageNotFound, RegistryError, VersionNotFound
from ..models import (
    ArchiveContents,
    Evidence,
    Manifests,
    PackageArtifact,
    PackageHistory,
    PackageIdentity,
    PackageManager,
    PluginFinding,
    Severity,
    StageResult,
    StageStatus,
)
from .archive import MB
from .fetch import Fetcher, FetchError
from .integrity import (
    ACQUISITION_PLUGIN_ID,
    ACQUISITION_VERSION,
    IntegrityResult,
    compute_sri,
    integrity_finding,
    verify,
)

UNKNOWN = "unknown"


class LocalFileError(Exception):
    """A local package file cannot be read."""


@dataclass(frozen=True, slots=True)
class Reading:
    """What was learned from the bytes of a package."""

    contents: ArchiveContents
    findings: tuple[PluginFinding, ...] = ()  # beside those of the contents
    complete: bool = True  # False if something other than the contents was left unchecked
    history: PackageHistory | None = None
    notes: tuple[str, ...] = ()  # what the scan does not cover, in plain sentences
    manifests: Manifests = Manifests()


@dataclass(frozen=True, slots=True)
class Release:
    """The one file that a request to a registry leads to."""

    identity: PackageIdentity
    url: str
    integrity: str  # the registry's hash; empty if it gave none
    described_as: str  # "package tarball"
    resolved: str  # how the request led to this file, for the report
    check: Callable[[bytes], IntegrityResult]
    read: Callable[[bytes], Reading]
    findings: tuple[PluginFinding, ...] = ()  # what the registry itself says against it


@dataclass(frozen=True, slots=True)
class Acquisition:
    # What the scan is about, known even when nothing was downloaded. The version is "unknown"
    # until the registry has resolved it.
    identity: PackageIdentity
    artifact: PackageArtifact | None
    contents: ArchiveContents | None
    release: Release | None  # None for local files, and when resolution failed
    findings: tuple[PluginFinding, ...]
    stages: tuple[StageResult, ...]
    complete: bool
    advisories: AdvisoryResult | None = None  # None when no lookup ran
    history: PackageHistory | None = None  # None for a local file, or when nothing was read
    notes: tuple[str, ...] = ()
    manifests: Manifests = Manifests()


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


def acquire_release(
    requested: PackageIdentity,
    resolve: Callable[[], Release],
    config: Config,
    fetcher: Fetcher,
    advisories: AdvisoryLookup | None,
) -> Acquisition:
    """Resolve a request, look the result up, download, verify and read it.

    ``requested`` is what is known before that. ``resolve`` raises ``FetchError`` or
    ``RegistryError`` when the registry gives no usable answer; ``PackageNotFound`` and
    ``VersionNotFound`` pass through to the caller. With ``advisories`` None no lookup runs.
    """
    stages = _Stages()
    try:
        release = resolve()
    except (PackageNotFound, VersionNotFound):
        raise
    except (FetchError, RegistryError) as exc:
        if isinstance(exc, RegistryError):
            signal = "acquisition.registry_invalid"
            explanation = (
                "The registry's answer was malformed or contradicted itself, so the package was "
                "not checked."
            )
        else:
            # A plain FetchError is a network failure or an error status; subclasses (size cap,
            # redirect, refused URL) keep their own signal so the report says what happened.
            plain = type(exc) is FetchError
            signal = "acquisition.registry_unreachable" if plain else exc.signal_id
            explanation = (
                "The registry did not return a usable answer, so the package was not checked."
            )
        stages.record("resolution", "failed", str(exc))
        finding = _failure(signal, requested.registry, explanation, str(exc))
        return Acquisition(
            requested, None, None, None, (finding,), tuple(stages.done), complete=False
        )
    stages.record("resolution", "ok", release.resolved)

    identity = release.identity
    findings: list[PluginFinding] = list(release.findings)
    advisory: AdvisoryResult | None = None

    def stopped(artifact: PackageArtifact | None = None) -> Acquisition:
        """The result when the package was not read."""
        return Acquisition(
            identity,
            artifact,
            None,
            release,
            tuple(findings),
            tuple(stages.done),
            complete=False,
            advisories=advisory,
        )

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
            # Nothing was analysed. The advisory alone decides the block.
            return stopped()
    looked_up = advisory is None or advisory.status == "ok"

    try:
        data = fetcher.get(
            release.url,
            accept="application/octet-stream",
            max_bytes=config.limits.max_tarball_mb * MB,
        )
    except FetchError as exc:
        stages.record("acquisition", "failed", str(exc))
        findings.append(
            _failure(
                exc.signal_id,
                release.url,
                f"The {release.described_as} could not be downloaded safely, so it was not "
                "checked.",
                str(exc),
            )
        )
        return stopped()
    stages.record("acquisition", "ok", f"{len(data)} bytes downloaded")

    check = release.check(data)
    finding = integrity_finding(check)
    if finding:
        findings.append(finding)
    artifact = PackageArtifact(
        identity=identity,
        resolved_url=release.url,
        integrity=release.integrity,
        sha256=check.sha256,
        size_bytes=len(data),
        source="registry",
        integrity_source="registry" if check.expected else "none",
        integrity_verified=check.ok,
    )
    if check.status == "mismatch":
        stages.record("integrity", "failed", "bytes do not match the registry's record")
        # The bytes are not what the registry published: they are neither read nor installed.
        return stopped(artifact)
    integrity_status = "ok" if check.status == "verified" else "warn"
    stages.record("integrity", integrity_status, f"{check.algorithm or 'no hash'}: {check.status}")

    reading = release.read(data)
    contents = reading.contents
    findings += [*contents.findings, *reading.findings]
    complete = contents.complete and reading.complete
    stages.record("unpack", "ok" if complete else "warn", f"{len(contents.files)} entries")
    return Acquisition(
        identity,
        artifact,
        contents,
        release,
        tuple(findings),
        tuple(stages.done),
        complete and looked_up,
        advisories=advisory,
        history=reading.history,
        notes=reading.notes,
        manifests=reading.manifests,
    )


def unfinished(identity: PackageIdentity, reason: str) -> Acquisition:
    """A package about which nothing is known, because its scan ended without a result."""
    stages = _Stages()
    stages.record("acquisition", "failed", reason)
    explanation = "The scan of this package ended without a result, so nothing is known about it."
    finding = _failure("acquisition.not_finished", identity.registry, explanation, reason)
    return Acquisition(identity, None, None, None, (finding,), tuple(stages.done), complete=False)


def already_installed(identity: PackageIdentity) -> Acquisition:
    """A package that an install would keep as it is, so there is no file to look at."""
    stages = _Stages()
    stages.record("resolution", "ok", "it was installed before, and an install would keep it")
    return Acquisition(identity, None, None, None, (), tuple(stages.done), complete=False)


def _read_local(path: Path, cap_mb: int) -> bytes:
    try:
        # Reading a pipe can wait forever and a device such as /dev/zero never ends.
        if not stat.S_ISREG(path.stat().st_mode):
            raise LocalFileError(f"{path} is not a file")
        data = bytearray()
        with path.open("rb") as file:
            # What counts is what is read, not the size on record: the file can still grow, and
            # some file systems record 0 for a file with contents.
            while part := file.read(MB):
                data += part
                if len(data) > cap_mb * MB:
                    raise LocalFileError(f"{path} is larger than the {cap_mb} MB limit")
    except OSError as exc:
        raise LocalFileError(f"cannot read {path}: {exc.strerror}") from exc
    return bytes(data)


def acquire_file(
    path: Path,
    package_manager: PackageManager,
    config: Config,
    read: Callable[[bytes], tuple[Reading, str, str]],
) -> Acquisition:
    """Read a local package file. Its hash is computed, so nothing vouches for the bytes.

    ``read`` also returns the name and version the file claims, each ``UNKNOWN`` if not valid.
    """
    stages = _Stages()
    data = _read_local(path, config.limits.max_tarball_mb)
    stages.record("acquisition", "ok", f"local file, {len(data)} bytes")

    sri = compute_sri(data)
    check = verify(data, sri, None)
    stages.record("integrity", "warn", "computed sha512; not checked against a registry")

    reading, name, version = read(data)
    contents = reading.contents
    complete = contents.complete and reading.complete
    stages.record("unpack", "ok" if complete else "warn", f"{len(contents.files)} entries")

    identity = PackageIdentity(package_manager, name, version, "")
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
        (*contents.findings, *reading.findings),
        tuple(stages.done),
        complete,
        notes=reading.notes,
        manifests=reading.manifests,
    )
