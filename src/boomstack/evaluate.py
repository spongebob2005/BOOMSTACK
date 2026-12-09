"""From an acquired package to a decision: features, plugins, exceptions, risk, policy.

When acquisition stopped early (download refused, integrity mismatch, unreadable registry
answer), nothing is analysed: the acquisition findings alone are scored, the scan is incomplete,
and the policy still decides, so a tampered package is blocked rather than left undecided.
"""

from __future__ import annotations

import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime

from .acquisition.acquire import UNKNOWN, Acquisition
from .config import Config
from .features.npm_extract import Extraction, extract
from .models import Mode, PackageIdentity, PolicyDecision, RiskAssessment
from .plugins.base import AnalysisContext, Plugin, PluginRun, run_plugins
from .plugins.registry import builtin_plugins
from .policy.engine import ExceptionResult, Policy, apply_exceptions, decide
from .risk.engine import assess

_IDENTITY_DOUBTS = frozenset(
    {"integrity.mismatch", "integrity.missing", "manifest.identity_mismatch"}
)


@dataclass(frozen=True, slots=True)
class Evaluation:
    identity: PackageIdentity
    extraction: Extraction | None  # None when acquisition stopped before reading
    plugin_run: PluginRun | None
    exceptions: ExceptionResult
    assessment: RiskAssessment
    decision: PolicyDecision
    # Milliseconds spent in each step that ran: features, plugins, risk (rules included), policy.
    durations_ms: Mapping[str, int] = field(default_factory=dict)


def _elapsed_ms(started: float) -> int:
    return int((time.perf_counter() - started) * 1000)


def evaluate(
    acquisition: Acquisition,
    config: Config,
    policy: Policy,
    mode: Mode,
    *,
    requested_name: str = UNKNOWN,
    plugins: Sequence[Plugin] | None = None,
    now: datetime | None = None,
) -> Evaluation:
    now = now or datetime.now(UTC)
    identity = (
        acquisition.artifact.identity
        if acquisition.artifact
        else PackageIdentity("npm", requested_name, UNKNOWN, config.registry)
    )
    findings = list(acquisition.findings)
    complete = acquisition.complete
    extraction = None
    plugin_run = None
    durations: dict[str, int] = {}

    if acquisition.contents is not None:
        started = time.perf_counter()
        extraction = extract(acquisition.contents, config.limits)
        durations["features"] = _elapsed_ms(started)
        packument = acquisition.resolution.packument if acquisition.resolution else None
        context = AnalysisContext(identity, acquisition.contents, extraction, packument, now)
        started = time.perf_counter()
        plugin_run = run_plugins(builtin_plugins() if plugins is None else plugins, context)
        durations["plugins"] = _elapsed_ms(started)
        findings.extend(plugin_run.findings)
        complete = complete and plugin_run.complete

    # Only a registry download has an identity something checked: the registry named the package,
    # the bytes matched its integrity value and the manifest inside agreed. A local tarball's name
    # is its own claim.
    verified = bool(
        acquisition.artifact
        and acquisition.artifact.source == "registry"
        and acquisition.artifact.integrity_source == "registry"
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
    return Evaluation(identity, extraction, plugin_run, exceptions, assessment, decision, durations)
