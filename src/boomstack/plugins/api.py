"""What a plugin that is added with ``boomstack plugin add`` may import. See docs/plugins.md.

Names are only ever added here, so that a plugin keeps working when the code behind them moves.
"""

from __future__ import annotations

from collections.abc import Sequence

from ..features.schema import Capability, Observation
from ..models import Evidence, PluginFinding, Severity
from .base import AnalysisContext, Plugin, SkipPlugin, evidence_of, make_finding

__all__ = [
    "AnalysisContext",
    "Capability",
    "Evidence",
    "Observation",
    "PluginFinding",
    "Severity",
    "SkipPlugin",
    "evidence_of",
    "finding",
    "signal_family",
]


def signal_family(plugin_id: str) -> str:
    """The family of every signal of an added plugin.

    No built-in signal is in such a family. An added plugin can therefore not make a rule fire
    that is about something BoomStack saw, and its findings count once, by the strongest.
    """
    return "x_" + plugin_id.replace("-", "_")


def finding(
    plugin: Plugin,
    name: str,
    severity: Severity,
    confidence: float,
    evidence: Sequence[Evidence],
    explanation: str,
    *,
    in_script: bool | None = None,
    at_start: bool = False,
) -> PluginFinding:
    """A finding whose signal is ``name`` in the family of ``plugin``: "x_my_check.name"."""
    return make_finding(
        plugin,
        f"{signal_family(plugin.id)}.{name}",
        severity,
        confidence,
        evidence,
        explanation,
        in_script=in_script,
        at_start=at_start,
    )
