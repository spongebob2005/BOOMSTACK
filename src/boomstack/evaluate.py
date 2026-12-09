"""From an acquired package to a decision: features, plugins, exceptions, risk, policy.

When acquisition stopped early (download refused, integrity mismatch, unreadable registry
answer), nothing is analysed: the acquisition findings alone are scored, the scan is incomplete,
and the policy still decides, so a tampered package is blocked rather than left undecided.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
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

    if acquisition.contents is not None:
        extraction = extract(acquisition.contents, config.limits)
        packument = acquisition.resolution.packument if acquisition.resolution else None
        context = AnalysisContext(identity, acquisition.contents, extraction, packument, now)
        plugin_run = run_plugins(builtin_plugins() if plugins is None else plugins, context)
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
    assessment = assess(
        identity,
        [*exceptions.findings, *exceptions.notes],
        config.risk,
        complete=complete,
        install_time_files=extraction.script_files if extraction else frozenset(),
    )
    decision = decide(policy, assessment, mode, exceptions.applied, identity_verified=verified)
    return Evaluation(identity, extraction, plugin_run, exceptions, assessment, decision)
