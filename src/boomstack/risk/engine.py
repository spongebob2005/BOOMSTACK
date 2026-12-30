"""Risk index with the machine-learning term disabled: s = Agg(s_rule, s_plugin), Agg = max.

    s_g      = max over findings in group g of weight(severity) x confidence
    s_plugin = 1 - prod_g (1 - s_g)          (noisy-OR over groups)
    s_rule   = max score of the rules that fired, else 0
    s        = max(s_rule, s_plugin)

A group is a signal family (the part of the signal id before the dot), except that the
capability families exec, net, env, fs, os, secrets and persist form one group. Signals in one
family, such as ``net.outbound`` and ``net.ip_literal``, are correlated, so only the strongest
counts. The capability families are correlated too: a command-line tool loads the process, network,
file and OS modules together, and often reads the token of its own service, so counting them as
independent evidence would push every such tool towards a warning. Independent groups combine with
noisy-OR, and rules act as floors.

Bands use the configured cut-offs: critical at s >= t2, high at s >= t1, medium at s >= the
medium cut-off, else low. An incomplete scan is never banded low or medium: it is "unknown"
unless the evidence already reaches critical. The index is for ranking and policy; it is not a
calibrated probability, and the weights and cut-offs are placeholders until an evaluation exists.
"""

from __future__ import annotations

from collections.abc import Sequence

from ..config import RiskSettings
from ..models import (
    Band,
    PackageIdentity,
    PluginFinding,
    RiskAssessment,
    RiskComponents,
)
from .rules import fired_rules

AGGREGATION = "max(s_rule, s_plugin)"
CAPABILITY_GROUP = "capability"
_CAPABILITY_FAMILIES = frozenset({"exec", "net", "env", "fs", "os", "secrets", "persist"})
ML_DISABLED_REASON = "s_ml disabled: no trained model in this build"


def contribution(finding: PluginFinding, settings: RiskSettings) -> float:
    if finding.severity is None or finding.confidence is None:
        return 0.0
    return settings.weight(finding.severity) * finding.confidence


def risk_group(finding: PluginFinding) -> str:
    family = finding.family or ""
    return CAPABILITY_GROUP if family in _CAPABILITY_FAMILIES else family


def _sort_key(finding: PluginFinding, settings: RiskSettings) -> tuple:
    location = finding.evidence[0].location if finding.evidence else ""
    return (-contribution(finding, settings), finding.signal_id or "", location)


def assess(
    identity: PackageIdentity,
    findings: Sequence[PluginFinding],
    settings: RiskSettings,
    *,
    complete: bool,
    install_time_files: frozenset[str] = frozenset(),
) -> RiskAssessment:
    if settings.aggregation != "max":
        raise ValueError(f"unsupported aggregation: {settings.aggregation!r}")
    scored = sorted(
        (f for f in findings if f.status == "finding"), key=lambda f: _sort_key(f, settings)
    )

    family_scores: dict[str, float] = {}
    strongest: dict[str, PluginFinding] = {}
    for finding in scored:  # strongest first, so the first per group is its representative
        group = risk_group(finding)
        if group not in family_scores:
            family_scores[group] = contribution(finding, settings)
            strongest[group] = finding

    remaining = 1.0
    for score in family_scores.values():
        remaining *= 1.0 - score
    s_plugin = _unit(1.0 - remaining)

    hits = fired_rules(scored, settings.rule_scores, install_time_files)
    s_rule = max((h.score for h in hits), default=0.0)
    risk_index = _unit(max(s_rule, s_plugin))

    reasons = [f"rule {h.rule_id}: {h.reason}" for h in hits]
    for finding in strongest.values():
        if contribution(finding, settings) <= 0:
            continue
        severity = finding.severity.value if finding.severity else ""
        reason = f"{finding.signal_id} ({severity})"
        if finding.evidence:
            reason += f" at {finding.evidence[0].location}"
        reasons.append(reason)
    if not complete:
        reasons.append("the scan is incomplete: some checks did not finish")

    return RiskAssessment(
        package=identity,
        risk_index=risk_index,
        band=band_for(risk_index, settings, complete),
        components=RiskComponents(s_rule=s_rule, s_plugin=s_plugin, s_ml=None),
        aggregation=AGGREGATION,
        thresholds=settings.thresholds,
        family_scores={k: round(v, 6) for k, v in sorted(family_scores.items())},
        findings=tuple(scored),
        rules_fired=tuple(h.rule_id for h in hits),
        prediction=None,
        complete=complete,
        reasons=tuple(reasons),
    )


def band_for(risk_index: float, settings: RiskSettings, complete: bool) -> Band:
    cutoffs = settings.thresholds
    if risk_index >= cutoffs.t2:
        return "critical"
    if not complete:
        return "unknown"
    if risk_index >= cutoffs.t1:
        return "high"
    if risk_index >= cutoffs.medium:
        return "medium"
    return "low"


def _unit(value: float) -> float:
    # Products of floats can land a hair outside [0, 1].
    return min(1.0, max(0.0, value))
