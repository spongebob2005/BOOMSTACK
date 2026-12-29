"""Shared data contracts for one BoomStack scan.

Every stage (acquisition, feature extraction, plugins, risk, policy, install, report) exchanges
these records and nothing else, so the JSON report, the terminal output and the audit event are all
built from the same ``ScanResult``. All records are frozen: a later stage can add information only
by creating a new record, never by changing what an earlier stage reported.

Text fields that come from a package (excerpts, names, file paths) are untrusted. They are stored
as received (excerpts truncated) and must be sanitised by whatever renders them.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from types import MappingProxyType
from typing import Any, Literal

Ecosystem = Literal["npm", "pypi"]
PackageManager = Literal["npm", "bun", "pip"]
Band = Literal["low", "medium", "high", "critical", "unknown"]
Action = Literal["allow", "warn", "block"]
Mode = Literal["developer", "ci"]
FindingStatus = Literal["finding", "no_finding", "error", "timeout", "skipped"]
EvidenceKind = Literal["file", "manifest_field", "metadata", "url"]
ArchiveEntryKind = Literal["file", "dir", "symlink", "hardlink", "special"]
StageStatus = Literal["ok", "warn", "failed", "skipped", "disabled"]

# npm and Bun install the same packages from the same registry, so they share an ecosystem.
_ECOSYSTEMS: Mapping[PackageManager, Ecosystem] = MappingProxyType(
    {"npm": "npm", "bun": "npm", "pip": "pypi"}
)

# Lowercase "family.name", e.g. "hooks.remote_exec"; both parts must be non-empty.
_SIGNAL_ID_RE = re.compile(r"^[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*\Z")

# Long excerpts make reports unreadable and can carry whole payloads into logs and web pages.
MAX_EXCERPT_CHARS = 200


class Severity(StrEnum):
    """Ordinal severity of a finding. Weights for each level live in configuration."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_ORDER.index(self)

    def raised(self, steps: int = 1) -> Severity:
        """Return the level ``steps`` above this one, capped at critical."""
        if steps < 0:
            raise ValueError(f"steps must not be negative, got {steps}")
        return _SEVERITY_ORDER[min(self.rank + steps, len(_SEVERITY_ORDER) - 1)]


_SEVERITY_ORDER: tuple[Severity, ...] = tuple(Severity)


def _frozen_mapping(value: Mapping) -> Mapping:
    """Read-only view of a copy, so a frozen record cannot be changed through a shared dict."""
    return MappingProxyType(dict(value))


def _check_unit_interval(name: str, value: float | None) -> None:
    if value is not None and not 0.0 <= value <= 1.0:
        raise ValueError(f"{name} must be between 0 and 1, got {value!r}")


@dataclass(frozen=True, slots=True)
class PackageIdentity:
    package_manager: PackageManager  # the one that would install it
    name: str  # "@scope/name" allowed
    version: str  # always exact, never a range
    registry: str  # base URL actually used; empty for a local tarball

    def __post_init__(self) -> None:
        if self.package_manager not in _ECOSYSTEMS:
            raise ValueError(f"unknown package manager: {self.package_manager!r}")

    @property
    def ecosystem(self) -> Ecosystem:
        """Where the name is registered. Derived, so it cannot contradict the package manager."""
        return _ECOSYSTEMS[self.package_manager]

    @property
    def spec(self) -> str:
        return f"{self.name}@{self.version}"


@dataclass(frozen=True, slots=True)
class PackageArtifact:
    identity: PackageIdentity
    resolved_url: str  # empty for a local tarball
    integrity: str  # SSRI string such as "sha512-..."; empty if the registry gave none
    sha256: str  # hex digest computed by BoomStack over the exact bytes scanned
    size_bytes: int
    source: Literal["registry", "local"]
    # "computed" means BoomStack hashed a local file itself: nothing vouches for those bytes.
    integrity_source: Literal["registry", "computed", "none"]
    # True only when the bytes matched a hash the registry published (a sha1-only match counts,
    # and is reported as weak). A registry value that could not be parsed leaves it False.
    integrity_verified: bool = False
    # Kept for the lockfile-based install flow; a single-package scan is always the direct,
    # top-level dependency, and archives are read in memory, so nothing is unpacked to disk.
    lock_path: str = ""
    is_direct: bool = True


@dataclass(frozen=True, slots=True)
class Timestamp:
    at: datetime  # timezone-aware
    text: str  # as the registry wrote it

    @classmethod
    def read(cls, value: Any) -> Timestamp | None:
        """A time from a registry's answer, or None if it is not a usable one."""
        if not isinstance(value, str):
            return None
        try:
            moment = datetime.fromisoformat(value)
        except ValueError:
            return None
        # Without a timezone it cannot be compared with the scan's clock.
        return cls(moment, value) if moment.tzinfo is not None else None


@dataclass(frozen=True, slots=True)
class Dependency:
    """Something else that is installed with a package, or that it can ask for."""

    name: str  # in the form in which the ecosystem compares names
    wanted: str  # versions or an address, in one spelling for all that mean the same
    # "optional" may fail to install, "peer" is shared with whoever uses the package, and "extra"
    # is only installed if somebody asks for that extra.
    kind: Literal["required", "optional", "peer", "extra"] = "required"


@dataclass(frozen=True, slots=True)
class Release:
    version: str
    published: Timestamp | None = None
    publisher: str | None = None  # the account that published it
    # Whether the registry has a signed record of how it was built. That is not checked here.
    build_record: bool | None = None


@dataclass(frozen=True, slots=True)
class EarlierVersion:
    """The version that the scanned one can be compared with."""

    version: str
    dependencies: tuple[Dependency, ...] | None  # None if they are not known, see ``problem``
    source: str  # where they are listed, for evidence
    problem: str = ""  # why they are not known


@dataclass(frozen=True, slots=True)
class HistorySource:
    """Where in the registry's answer each fact is found, so that evidence can point at it."""

    created: str
    published: str
    releases: str
    publisher: str
    maintainers: str
    repository: str
    build_record: str = ""


@dataclass(frozen=True, slots=True)
class PackageHistory:
    """What a registry says about a package's past, in the same terms for every ecosystem.

    None means that the registry does not say, or that what it said could not be read. That is
    never evidence, of safety or of risk.
    """

    release: Release  # the version being scanned
    releases: tuple[Release, ...]  # every published version, the scanned one included
    created: Timestamp | None
    maintainers: int | None
    publisher_is_maintainer: bool | None
    has_repository: bool | None
    source: HistorySource
    earlier: EarlierVersion | None = None  # None if there is none


@dataclass(frozen=True, slots=True)
class Manifest:
    """What one document says about a version, in the same terms for every ecosystem.

    Tools rewrite some fields when they publish a package. These have one form here, so that two
    documents that mean the same are equal. None means that this kind of document does not say.
    """

    source: str  # where the document is, for evidence
    name: str | None = None
    version: str | None = None
    dependencies: tuple[Dependency, ...] | None = None
    install_scripts: Mapping[str, str] | None = None  # by the event at which each one runs
    commands: Mapping[str, str] | None = None  # the file that each one runs, by name
    settings: Mapping[str, str] | None = None  # that install scripts can ask for
    sha256: str | None = None  # of the document that installers read
    # Whether it says that the package has a lockfile for its own dependencies.
    brings_lockfile: bool | None = None
    # Whether a build, which a scan does not run, decides what the dependencies are in the end.
    is_before_build: bool = False

    def __post_init__(self) -> None:
        for name in ("install_scripts", "commands", "settings"):
            value = getattr(self, name)
            if value is not None:
                object.__setattr__(self, name, _frozen_mapping(value))


@dataclass(frozen=True, slots=True)
class Manifests:
    """The documents that describe the scanned version. Nothing makes them agree."""

    listed: Manifest | None = None  # in the index; None for a local file
    # In the file. If there are several, an installer keeps the last one, or uses parts of each.
    packaged: tuple[Manifest, ...] = ()


@dataclass(frozen=True, slots=True)
class Evidence:
    kind: EvidenceKind
    location: str  # "package/index.js:42" or "scripts.postinstall"
    excerpt: str = ""

    def __post_init__(self) -> None:
        if len(self.excerpt) > MAX_EXCERPT_CHARS:
            object.__setattr__(self, "excerpt", self.excerpt[: MAX_EXCERPT_CHARS - 3] + "...")


@dataclass(frozen=True, slots=True)
class PluginFinding:
    plugin_id: str
    plugin_version: str
    status: FindingStatus
    signal_id: str | None = None  # "family.name", e.g. "hooks.remote_exec"
    severity: Severity | None = None
    confidence: float | None = None  # the plugin's certainty that the signal is present
    evidence: tuple[Evidence, ...] = ()
    explanation: str = ""
    # Whether it is about code that runs when the package is installed. None if the plugin does not
    # say: it then counts if a file in the evidence has such code.
    in_script: bool | None = None
    at_start: bool = False  # about code that runs whenever Python starts

    def __post_init__(self) -> None:
        _check_unit_interval("confidence", self.confidence)
        if self.status == "finding" and (
            not self.signal_id or self.severity is None or self.confidence is None
        ):
            raise ValueError("a finding needs a signal_id, a severity and a confidence")
        # Families are how the risk engine de-duplicates correlated signals, so an id with an
        # empty or odd family would silently be scored as a family of its own.
        if self.signal_id is not None and not _SIGNAL_ID_RE.match(self.signal_id):
            raise ValueError(f"signal_id must be 'family.name', got {self.signal_id!r}")

    @property
    def family(self) -> str | None:
        """Signals in one family are correlated; the risk engine counts each family once."""
        return self.signal_id.split(".", 1)[0] if self.signal_id else None


@dataclass(frozen=True, slots=True)
class ArchiveFile:
    path: str  # normalised, including the package root ("package/lib/index.js")
    size: int
    kind: ArchiveEntryKind
    is_binary: bool = False  # binary extension or executable magic bytes
    # Decoded text, only for files the analysers read and only under the per-file cap. A file with
    # a text extension keeps its text even when its first bytes look like an executable.
    text: str | None = None
    # The bytes of any other file, within the same limits: Node runs a file as JavaScript whatever
    # its name says, and only the package's code tells which files those are. Also those of a text
    # that is not valid UTF-8, because Python source can be in another encoding.
    data: bytes | None = field(default=None, repr=False)
    may_be_code: bool = True  # False if its first bytes or its extension rule that out
    link_target: str = ""  # of a link, as the archive has it: untrusted, and it can lead anywhere


@dataclass(frozen=True, slots=True)
class FileList:
    """How the files of a package fit the list of them that comes with it."""

    source: str  # where the list is, for evidence
    altered: tuple[str, ...] = ()  # files with other contents than the list says
    unlisted: tuple[str, ...] = ()  # files for which the list has no hash that counts
    missing: tuple[str, ...] = ()  # names in the list that the package has no file for


@dataclass(frozen=True, slots=True)
class ArchiveContents:
    root: str  # the folder that all files lie in, usually "package"; "" if there is none
    files: tuple[ArchiveFile, ...]
    findings: tuple[PluginFinding, ...] = ()  # problems met while reading the archive
    complete: bool = True  # False if a cap stopped reading before the end
    file_list: FileList | None = None  # None if this format has none, or it could not be compared

    def get(self, path: str) -> ArchiveFile | None:
        """Return the entry for ``path``; if it repeats, the last one, which extraction keeps."""
        for entry in reversed(self.files):
            if entry.path == path:
                return entry
        return None


@dataclass(frozen=True, slots=True)
class FeatureValue:
    key: str
    value: bool | int
    evidence: tuple[Evidence, ...] = ()
    in_script: bool = False  # observed in code that an install hook runs


@dataclass(frozen=True, slots=True)
class FeatureSet:
    schema_id: str
    extractor_version: str
    values: Mapping[str, FeatureValue] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "values", _frozen_mapping(self.values))


@dataclass(frozen=True, slots=True)
class ModelPrediction:
    model_id: str
    model_version: str
    feature_schema: str
    score: float  # raw model output, not a probability
    calibrated_probability: float | None
    top_features: tuple[tuple[str, float], ...] = ()


@dataclass(frozen=True, slots=True)
class Thresholds:
    """Band cut-offs on the 0-1 risk index; t1 and t2 separate allow, warn and block."""

    medium: float
    t1: float
    t2: float

    def __post_init__(self) -> None:
        for name in ("medium", "t1", "t2"):
            _check_unit_interval(name, getattr(self, name))
        if not 0.0 < self.medium < self.t1 < self.t2:
            raise ValueError("cut-offs must satisfy 0 < medium < t1 < t2 <= 1")


@dataclass(frozen=True, slots=True)
class RiskComponents:
    """The terms of the risk index: s = Agg(s_rule, s_plugin, s_ml)."""

    s_rule: float
    s_plugin: float
    s_ml: float | None  # None when no trained model is loaded

    def __post_init__(self) -> None:
        for name in ("s_rule", "s_plugin", "s_ml"):
            _check_unit_interval(name, getattr(self, name))


@dataclass(frozen=True, slots=True)
class RiskAssessment:
    package: PackageIdentity
    risk_index: float  # 0-1 index for ranking, not a calibrated probability
    band: Band
    components: RiskComponents
    aggregation: str  # formula actually used, shown in reports
    thresholds: Thresholds
    family_scores: Mapping[str, float] = field(default_factory=dict)
    findings: tuple[PluginFinding, ...] = ()
    rules_fired: tuple[str, ...] = ()
    prediction: ModelPrediction | None = None
    complete: bool = True  # False if any mandatory step failed
    reasons: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _check_unit_interval("risk_index", self.risk_index)
        object.__setattr__(self, "family_scores", _frozen_mapping(self.family_scores))
        # An unfinished scan must never be presented as low or medium risk.
        if not self.complete and self.band in ("low", "medium"):
            raise ValueError("an incomplete scan cannot be banded low or medium")


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    action: Action
    rule_id: str  # rule or exception that matched
    policy_version: str
    mode: Mode
    exception_id: str | None = None
    policy_sha256: str = ""  # hash of the policy file text, so audits can tell policies apart
    # None: no Warn to confirm; True/False: the answer given (or implied when non-interactive).
    warn_confirmed: bool | None = None


@dataclass(frozen=True, slots=True)
class PostCheck:
    status: Literal["passed", "failed", "skipped"]
    lock_version: str | None = None
    lock_integrity: str | None = None
    detail: str = ""


@dataclass(frozen=True, slots=True)
class InstallExecution:
    attempted: bool
    argv: tuple[str, ...] = ()  # exactly as run
    exit_code: int | None = None
    # "none" if packages of this kind have no scripts that run when they are installed.
    scripts: Literal["ignored", "none"] = "ignored"
    post_check: PostCheck = PostCheck(status="skipped")
    unscanned_packages: int = 0  # that were added or changed besides those of the plan
    npm_version: str | None = None
    detail: str = ""  # what happened, in one plain sentence
    installer: str | None = None  # the program and its version: "pip 26.3"
    requirements: tuple[str, ...] = ()  # the files that it was held to, one line for each


@dataclass(frozen=True, slots=True)
class StageResult:
    name: str
    status: StageStatus
    duration_ms: int
    detail: str = ""


@dataclass(frozen=True, slots=True)
class ScanResult:
    """Everything one run produced; the single source for reports and the audit event."""

    target: str  # as the user typed it
    mode: Mode
    started_at: datetime
    finished_at: datetime
    tool_version: str
    stages: tuple[StageResult, ...]
    artifact: PackageArtifact | None = None
    contents: ArchiveContents | None = None
    features: FeatureSet | None = None
    findings: tuple[PluginFinding, ...] = ()
    assessment: RiskAssessment | None = None
    decision: PolicyDecision | None = None
    install: InstallExecution | None = None
    plugin_versions: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "plugin_versions", _frozen_mapping(self.plugin_versions))
