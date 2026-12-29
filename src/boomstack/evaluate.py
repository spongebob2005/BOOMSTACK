"""From an acquired package to a decision: features, plugins, exceptions, risk, policy.

When acquisition stopped early (download refused, integrity mismatch, unreadable registry
answer), nothing is analysed: the acquisition findings alone are scored, the scan is incomplete,
and the policy still decides, so a tampered package is blocked rather than left undecided.

Each ecosystem has its own extractor, for the language its packages are written in.

The deadline of the scan only ever cuts the analysis short. Plugins, risk and policy take little
time and always run, on whatever was found until then, and the scan is then incomplete. A plugin
that the user added has a time limit of its own (``limits.plugin_timeout_s``). A package with much
Python code gets more time (``limits.python_s_per_mb``).
"""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from functools import partial

from .acquisition.archive import MB
from .acquisition.pipeline import Acquisition
from .config import Config, Limits
from .deadline import NO_DEADLINE, Deadline, OutOfTime
from .features import npm_extract, python_extract
from .features.extraction import Extraction, run_extractor
from .models import (
    ArchiveContents,
    Ecosystem,
    Manifest,
    Manifests,
    Mode,
    PackageIdentity,
    PolicyDecision,
    RiskAssessment,
)
from .plugins.base import AnalysisContext, Plugin, PluginRun, run_plugins
from .plugins.registry import builtin_plugins
from .policy.engine import ExceptionResult, Policy, apply_exceptions, decide
from .risk.engine import assess

_IDENTITY_DOUBTS = frozenset(
    {"integrity.mismatch", "integrity.missing", "manifest.identity_mismatch"}
)

_EXTRACTORS: Mapping[Ecosystem, Callable[[ArchiveContents, Limits, Deadline], Extraction]] = {
    "npm": npm_extract.extract,
    "pypi": python_extract.extract,
}


@dataclass(frozen=True, slots=True)
class Evaluation:
    identity: PackageIdentity
    # None when acquisition stopped before reading, or when the extractor did not stop in time.
    extraction: Extraction | None
    plugin_run: PluginRun | None
    exceptions: ExceptionResult
    assessment: RiskAssessment
    decision: PolicyDecision
    # Milliseconds spent in each step that ran: features, plugins, risk (rules included), policy.
    durations_ms: Mapping[str, int] = field(default_factory=dict)
    extra_time_s: float = 0.0  # what the scan had beyond ``limits.scan_timeout_s``


def _extra_time_s(contents: ArchiveContents, ecosystem: Ecosystem, limits: Limits) -> float:
    if ecosystem != "pypi":
        return 0.0
    # Only what was read, which the limits on the size bound. The size that an archive states for
    # any other file could be made up.
    size = sum(
        file.size for file in contents.files if file.path.endswith(".py") and file.text is not None
    )
    return size / MB * limits.python_s_per_mb


def _only_in_index(manifests: Manifests) -> Manifest | None:
    """The index's entry with those of its install scripts and commands that the file does not have.

    The analysis of the file cannot see them. npm runs these scripts all the same, and every install
    script can use these commands and settings.
    """
    listed = manifests.listed
    if listed is None:
        return None
    hidden = {}
    for field_name in ("install_scripts", "commands", "settings"):
        in_file = {i for m in manifests.packaged for i in (getattr(m, field_name) or {}).items()}
        listed_here = (getattr(listed, field_name) or {}).items()
        hidden[field_name] = dict(item for item in listed_here if item not in in_file)
    return replace(listed, **hidden) if any(hidden.values()) else None


def _elapsed_ms(started: float) -> int:
    return int((time.perf_counter() - started) * 1000)


def evaluate(
    acquisition: Acquisition,
    config: Config,
    policy: Policy,
    mode: Mode,
    *,
    plugins: Sequence[Plugin] | None = None,
    added_plugins: Sequence[Plugin] = (),
    now: datetime | None = None,
    deadline: Deadline = NO_DEADLINE,
) -> Evaluation:
    """``added_plugins`` run after the built-in ones; ``plugins`` replaces those, for tests."""
    now = now or datetime.now(UTC)
    identity = acquisition.identity
    findings = list(acquisition.findings)
    complete = acquisition.complete
    extraction = None
    plugin_run = None
    durations: dict[str, int] = {}
    extra_time_s = 0.0

    if acquisition.contents is not None:
        extra_time_s = _extra_time_s(acquisition.contents, identity.ecosystem, config.limits)
        deadline.extend(extra_time_s)
        started = time.perf_counter()
        extract = _EXTRACTORS[identity.ecosystem]
        if identity.package_manager == "bun":
            extract = npm_extract.extract_for_bun
        if hidden := _only_in_index(acquisition.manifests):
            extract = partial(extract, only_in_index=hidden)
        try:
            extraction = run_extractor(extract, acquisition.contents, config.limits, deadline)
        except OutOfTime:
            complete = False
        else:
            complete = complete and extraction.is_complete
        durations["features"] = _elapsed_ms(started)

    if acquisition.contents is not None and extraction is not None:
        context = AnalysisContext(
            identity,
            acquisition.contents,
            extraction,
            acquisition.history,
            now,
            acquisition.manifests,
        )
        started = time.perf_counter()
        builtin = builtin_plugins() if plugins is None else plugins
        plugin_run = run_plugins([*builtin, *added_plugins], context)
        durations["plugins"] = _elapsed_ms(started)
        findings.extend(plugin_run.findings)
        complete = complete and plugin_run.complete

    # Only a registry download has an identity something checked: the registry named the package,
    # the bytes matched its integrity value and the manifest inside agreed. A local tarball's name
    # is its own claim.
    verified = bool(
        acquisition.artifact
        and acquisition.artifact.integrity_verified
        and not any(f.signal_id in _IDENTITY_DOUBTS for f in acquisition.findings)
    )
    exceptions = apply_exceptions(
        policy, identity, findings, now.date(), identity_verified=verified
    )
    started = time.perf_counter()
    assessment = assess(
        identity,
        [*exceptions.findings, *exceptions.notes],
        config.risk,
        complete=complete,
        install_time_files=extraction.script_files if extraction else frozenset(),
    )
    durations["risk"] = _elapsed_ms(started)
    started = time.perf_counter()
    decision = decide(policy, assessment, mode, exceptions.applied, identity_verified=verified)
    durations["policy"] = _elapsed_ms(started)
    return Evaluation(
        identity,
        extraction,
        plugin_run,
        exceptions,
        assessment,
        decision,
        durations,
        extra_time_s,
    )
