"""The plugin contract and the runner that isolates plugins from the scan.

A plugin is a pure function of a read-only ``AnalysisContext``: it gets no network access and no
place to write, and everything it reports must carry evidence. The runner turns any exception
inside a plugin into an ``error`` result instead of letting it end the scan; when a mandatory
plugin fails, the run is marked incomplete, so the scan can never be reported as clean.
"""

from __future__ import annotations

import time
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Literal, Protocol

from ..features.npm_extract import Extraction
from ..features.schema import Observation
from ..models import ArchiveContents, Evidence, PackageIdentity, PluginFinding, Severity

_MAX_ERROR_CHARS = 200


class SkipPlugin(Exception):  # noqa: N818 (a signal, not an error)
    """Raised by a plugin that has nothing to check for this package (the message says why)."""


@dataclass(frozen=True, slots=True)
class AnalysisContext:
    identity: PackageIdentity
    contents: ArchiveContents
    extraction: Extraction
    packument: Mapping[str, Any] | None  # registry metadata; None for a local tarball
    now: datetime  # timezone-aware; injected so results are reproducible


class Plugin(Protocol):
    id: str
    version: str
    mandatory: bool  # a failure leaves the scan incomplete
    summary: str

    def analyse(self, context: AnalysisContext) -> Iterable[PluginFinding]: ...


@dataclass(frozen=True, slots=True)
class PluginOutcome:
    """How one plugin's run ended, for the report's plugin list."""

    id: str
    version: str
    mandatory: bool
    status: Literal["ok", "skipped", "error"]
    duration_ms: int
    findings: int = 0
    detail: str = ""  # why it was skipped, or the error


@dataclass(frozen=True, slots=True)
class PluginRun:
    findings: tuple[PluginFinding, ...]
    outcomes: tuple[PluginOutcome, ...]
    complete: bool  # False if a mandatory plugin failed


def make_finding(
    plugin: Plugin,
    signal_id: str,
    severity: Severity,
    confidence: float,
    evidence: Sequence[Evidence],
    explanation: str,
) -> PluginFinding:
    return PluginFinding(
        plugin_id=plugin.id,
        plugin_version=plugin.version,
        status="finding",
        signal_id=signal_id,
        severity=severity,
        confidence=confidence,
        evidence=tuple(evidence),
        explanation=explanation,
    )


def evidence_of(observation: Observation) -> Evidence:
    kind = "manifest_field" if observation.path.endswith("/package.json") else "file"
    return Evidence(kind, observation.location, observation.excerpt)


def run_plugins(plugins: Sequence[Plugin], context: AnalysisContext) -> PluginRun:
    findings: list[PluginFinding] = []
    outcomes: list[PluginOutcome] = []
    complete = True
    for plugin in plugins:
        started = time.perf_counter()
        try:
            produced = list(plugin.analyse(context))
            for item in produced:
                if not isinstance(item, PluginFinding) or item.plugin_id != plugin.id:
                    raise TypeError(f"returned something other than its own findings: {item!r}")
        except SkipPlugin as exc:
            outcomes.append(_outcome(plugin, started, "skipped", str(exc)))
            continue
        except Exception as exc:
            # Deliberately broad: one faulty check must not stop the others or hide the scan.
            message = f"{type(exc).__name__}: {exc}"[:_MAX_ERROR_CHARS]
            outcomes.append(_outcome(plugin, started, "error", message))
            complete = complete and not plugin.mandatory
            continue
        findings.extend(produced)
        outcomes.append(_outcome(plugin, started, "ok", count=len(produced)))
    return PluginRun(tuple(findings), tuple(outcomes), complete)


def _outcome(
    plugin: Plugin,
    started: float,
    status: Literal["ok", "skipped", "error"],
    detail: str = "",
    count: int = 0,
) -> PluginOutcome:
    elapsed_ms = int((time.perf_counter() - started) * 1000)
    return PluginOutcome(
        plugin.id, plugin.version, plugin.mandatory, status, elapsed_ms, count, detail
    )
