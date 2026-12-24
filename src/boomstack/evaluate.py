"""From an acquired package to a decision: features, plugins, exceptions, risk, policy.

When acquisition stopped early (download refused, integrity mismatch, unreadable registry
answer), nothing is analysed: the acquisition findings alone are scored, the scan is incomplete,
and the policy still decides, so a tampered package is blocked rather than left undecided.

An ecosystem without an extractor (``analyses_code``) gets only the checks that need no code, and
its scans are always incomplete.

The deadline of the scan only ever cuts the analysis short. Plugins, risk and policy take little
time and always run, on whatever was found until then, and the scan is then incomplete.
"""

from __future__ import annotations

import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime

from .acquisition.pipeline import Acquisition
from .config import Config
from .deadline import NO_DEADLINE, Deadline, OutOfTime
from .features.extraction import Extraction, run_extractor
from .features.npm_extract import extract
from .models import Ecosystem, FeatureSet, Mode, PackageIdentity, PolicyDecision, RiskAssessment
from .plugins.base import AnalysisContext, Plugin, PluginRun, run_plugins
from .plugins.registry import builtin_plugins
from .policy.engine import ExceptionResult, Policy, apply_exceptions, decide
from .risk.engine import assess

_IDENTITY_DOUBTS = frozenset(
    {"integrity.mismatch", "integrity.missing", "manifest.identity_mismatch"}
)

# What the plugins see of a package whose code nothing here can read.
_NOT_ANALYSED = Extraction("", FeatureSet("none", "none"), (), frozenset(), None)


def analyses_code(ecosystem: Ecosystem) -> bool:
    """Whether there is an extractor for the ecosystem's language."""
    return ecosystem == "npm"


@dataclass(frozen=True, slots=True)
class Evaluation:
    identity: PackageIdentity
    # None when acquisition stopped before reading, when the extractor did not stop in time, or
    # when the ecosystem has none.
    extraction: Extraction | None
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
    plugins: Sequence[Plugin] | None = None,
    now: datetime | None = None,
    deadline: Deadline = NO_DEADLINE,
) -> Evaluation:
    now = now or datetime.now(UTC)
    identity = acquisition.identity
    findings = list(acquisition.findings)
    complete = acquisition.complete
    extraction = None
    plugin_run = None
    durations: dict[str, int] = {}

    analysed = analyses_code(identity.ecosystem)
    if not analysed:
        complete = False
    elif acquisition.contents is not None:
        started = time.perf_counter()
        try:
            extraction = run_extractor(extract, acquisition.contents, config.limits, deadline)
        except OutOfTime:
            complete = False
        else:
            complete = complete and not (
                extraction.unfinished
                or extraction.files_without_text
                or extraction.unread_manifests
            )
        durations["features"] = _elapsed_ms(started)

    seen = extraction if analysed else _NOT_ANALYSED
    if acquisition.contents is not None and seen is not None:
        context = AnalysisContext(identity, acquisition.contents, seen, acquisition.history, now)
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
    return Evaluation(identity, extraction, plugin_run, exceptions, assessment, decision, durations)
