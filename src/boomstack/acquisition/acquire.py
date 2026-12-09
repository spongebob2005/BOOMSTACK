"""From a package spec or a local tarball to verified, inventoried archive contents.

The stages run in a fixed order: resolution (registry only), download, integrity, reading. A stage
that fails stops the chain and is recorded as a finding with ``complete = False``, so later stages
never analyse bytes that were not verified. Errors the user must fix (an unknown package or
version, an unreadable local path) are raised instead, for the CLI to report as usage errors.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from pathlib import Path

from ..config import Config
from ..ecosystems.npm.registry import Resolution, fetch_packument, resolve
from ..ecosystems.npm.spec import PackageSpec, is_exact_version, is_valid_name
from ..models import (
    ArchiveContents,
    Evidence,
    PackageArtifact,
    PackageIdentity,
    PluginFinding,
    Severity,
    StageResult,
    StageStatus,
)
from .fetch import Fetcher, FetchError
from .integrity import (
    ACQUISITION_PLUGIN_ID,
    ACQUISITION_VERSION,
    compute_sri,
    integrity_finding,
    verify,
)
from .unpack import MB, read_archive

UNKNOWN = "unknown"


class LocalFileError(Exception):
    """A local tarball path cannot be read."""


@dataclass(frozen=True, slots=True)
class Acquisition:
    artifact: PackageArtifact | None
    contents: ArchiveContents | None
    resolution: Resolution | None  # None for local files
    findings: tuple[PluginFinding, ...]
    stages: tuple[StageResult, ...]
    complete: bool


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


def acquire_registry(spec: PackageSpec, config: Config, fetcher: Fetcher) -> Acquisition:
    """Resolve ``spec`` on the configured registry, download, verify and read it.

    Raises ``PackageNotFound`` or ``VersionNotFound`` when the spec names nothing published.
    """
    stages = _Stages()
    limits = config.limits

    try:
        packument = fetch_packument(
            spec.name,
            registry=config.registry,
            fetcher=fetcher,
            max_bytes=limits.max_packument_mb * MB,
        )
    except FetchError as exc:
        stages.record("resolution", "failed", str(exc))
        finding = _failure(
            "acquisition.registry_unreachable",
            config.registry,
            "The registry could not be reached, so the package was not checked.",
            str(exc),
        )
        return Acquisition(None, None, None, (finding,), tuple(stages.done), complete=False)
    resolution = resolve(spec, packument)
    stages.record("resolution", "ok", f"{spec} -> {resolution.version}")

    identity = PackageIdentity("npm", resolution.name, resolution.version, config.registry)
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
        return Acquisition(None, None, resolution, (finding,), tuple(stages.done), complete=False)
    stages.record("acquisition", "ok", f"{len(data)} bytes downloaded")

    check = verify(data, resolution.integrity, resolution.shasum)
    finding = integrity_finding(check)
    findings = [finding] if finding else []
    artifact = PackageArtifact(
        identity=identity,
        resolved_url=resolution.tarball_url,
        integrity=resolution.integrity or resolution.shasum or "",
        sha256=check.sha256,
        size_bytes=len(data),
        source="registry",
        integrity_source="registry" if check.expected else "none",
    )
    if check.status == "mismatch":
        stages.record("integrity", "failed", "bytes do not match the registry's record")
        # The bytes are not what the registry published: they are neither read nor installed.
        return Acquisition(
            artifact, None, resolution, tuple(findings), tuple(stages.done), complete=False
        )
    status = "ok" if check.status == "verified" else "warn"
    stages.record("integrity", status, f"{check.algorithm or 'no hash'}: {check.status}")

    contents = read_archive(data, limits)
    stages.record("unpack", "ok" if contents.complete else "warn", f"{len(contents.files)} entries")
    findings.extend(contents.findings)
    return Acquisition(
        artifact, contents, resolution, tuple(findings), tuple(stages.done), contents.complete
    )


def acquire_local(path: Path, config: Config) -> Acquisition:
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

    contents = read_archive(data, limits)
    stages.record("unpack", "ok" if contents.complete else "warn", f"{len(contents.files)} entries")

    name, version = _manifest_identity(contents)
    artifact = PackageArtifact(
        identity=PackageIdentity("npm", name, version, ""),
        resolved_url="",
        integrity=sri,
        sha256=check.sha256,
        size_bytes=len(data),
        source="local",
        integrity_source="computed",
    )
    return Acquisition(
        artifact, contents, None, contents.findings, tuple(stages.done), contents.complete
    )


def _manifest_identity(contents: ArchiveContents) -> tuple[str, str]:
    """Name and version from the tarball's own package.json, or "unknown" if they are invalid."""
    entry = contents.get(f"{contents.root}/package.json")
    try:
        manifest = json.loads(entry.text or "") if entry else {}
    except ValueError:
        manifest = {}
    if not isinstance(manifest, dict):
        manifest = {}
    name = manifest.get("name")
    version = manifest.get("version")
    return (
        name if isinstance(name, str) and is_valid_name(name) else UNKNOWN,
        version if isinstance(version, str) and is_exact_version(version) else UNKNOWN,
    )
