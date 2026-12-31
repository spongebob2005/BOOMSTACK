"""The plugin contract and the runner that isolates plugins from the scan.

A plugin is a pure function of a read-only ``AnalysisContext``: it gets no network access and no
place to write, and everything it reports must carry evidence. The runner turns any exception
inside a plugin into an ``error`` result instead of letting it end the scan; when a mandatory
plugin fails, the run is marked incomplete, so the scan can never be reported as clean.

Nothing makes a plugin that the user added keep to this, so ``external.py`` runs it in a process of
its own and checks its answer.

Plugins judge what every ecosystem has in common (capabilities, history, names) and leave the
translation to the ecosystem's own code. Each one still names the ecosystems it covers, because a
check nobody has adapted to an ecosystem finds nothing there, and that must not read as "nothing
wrong". It is skipped for the others, and if it is mandatory the run is incomplete.
"""

from __future__ import annotations

import time
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Literal, Protocol

from ..features.extraction import Extraction
from ..features.schema import Observation
from ..models import (
    ArchiveContents,
    Ecosystem,
    Evidence,
    Manifests,
    PackageHistory,
    PackageIdentity,
    PluginFinding,
    Severity,
)

_MAX_ERROR_CHARS = 200


class SkipPlugin(Exception):  # noqa: N818 (a signal, not an error)
    """Raised by a plugin that cannot check this package (the message says why).

    A mandatory check that was not made leaves the scan incomplete, whatever the reason. A
    mandatory plugin that checked and found nothing returns no findings instead.
    """


class PartialFindings(Exception):  # noqa: N818 (a signal, not an error)
    """Raised with what a plugin found if that is not all of it (the message says why).

    Whoever made the package can bring this about, so the findings count in any case. If those
    that are missing could change the decision (``decisive``), the scan is incomplete, even if the
    plugin is optional.
    """

    def __init__(self, reason: str, findings: Sequence[PluginFinding], *, decisive: bool) -> None:
        super().__init__(reason)
        self.findings = tuple(findings)
        self.decisive = decisive


# For a package from a registry. Whatever kept its history from being read left the scan incomplete.
HISTORY_NOT_READ = "the history of the package in the registry was not read"


@dataclass(frozen=True, slots=True)
class AnalysisContext:
    identity: PackageIdentity
    contents: ArchiveContents
    extraction: Extraction
    history: PackageHistory | None  # None for a local file, or if it was not read
    now: datetime  # timezone-aware; injected so results are reproducible
    manifests: Manifests = Manifests()

    @property
    def is_local(self) -> bool:
        return not self.identity.registry


class Plugin(Protocol):
    id: str
    version: str
    mandatory: bool  # a failure leaves the scan incomplete
    ecosystems: frozenset[Ecosystem]  # the ones it has been written and tested for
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
    detail: str = ""  # why it was skipped, the error, or why its findings are not all
    # A mandatory check that was not made, or missing findings that could change the decision: the
    # scan is incomplete.
    unfinished: bool = False
    sha256: str | None = None  # of the file of a plugin that the user added


@dataclass(frozen=True, slots=True)
class PluginRun:
    findings: tuple[PluginFinding, ...]
    outcomes: tuple[PluginOutcome, ...]
    complete: bool  # False if one of the outcomes is unfinished


def make_finding(
    plugin: Plugin,
    signal_id: str,
    severity: Severity,
    confidence: float,
    evidence: Sequence[Evidence],
    explanation: str,
    *,
    in_script: bool | None = None,
    at_start: bool = False,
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
        in_script=in_script,
        at_start=at_start,
    )


def evidence_of(observation: Observation) -> Evidence:
    kind = "manifest_field" if observation.path.endswith("/package.json") else "file"
    if observation.from_index:
        kind = "metadata"
    return Evidence(kind, observation.location, observation.excerpt)


def run_plugins(plugins: Sequence[Plugin], context: AnalysisContext) -> PluginRun:
    findings: list[PluginFinding] = []
    outcomes: list[PluginOutcome] = []
    ecosystem = context.identity.ecosystem
    for plugin in plugins:
        started = time.perf_counter()
        try:
            if ecosystem not in plugin.ecosystems:
                detail = f"it does not check {ecosystem} packages"
                outcomes.append(
                    _outcome(plugin, started, "skipped", detail, unfinished=plugin.mandatory)
                )
                continue
            partial, decisive = "", False
            try:
                produced = list(plugin.analyse(context))
            except PartialFindings as exc:
                produced, partial, decisive = list(exc.findings), str(exc), exc.decisive
            for item in produced:
                if not isinstance(item, PluginFinding) or item.plugin_id != plugin.id:
                    raise TypeError(f"returned something other than its own findings: {item!r}")
        except SkipPlugin as exc:
            outcomes.append(
                _outcome(plugin, started, "skipped", str(exc), unfinished=plugin.mandatory)
            )
            continue
        except Exception as exc:
            # Deliberately broad: one faulty check must not stop the others or hide the scan.
            message = f"{type(exc).__name__}: {exc}"[:_MAX_ERROR_CHARS]
            outcomes.append(
                _outcome(plugin, started, "error", message, unfinished=plugin.mandatory)
            )
            continue
        findings.extend(produced)
        outcomes.append(
            _outcome(plugin, started, "ok", partial, len(produced), unfinished=decisive)
        )
    complete = not any(o.unfinished for o in outcomes)
    return PluginRun(tuple(findings), tuple(outcomes), complete)


def _outcome(
    plugin: Plugin,
    started: float,
    status: Literal["ok", "skipped", "error"],
    detail: str = "",
    count: int = 0,
    *,
    unfinished: bool = False,
) -> PluginOutcome:
    elapsed_ms = int((time.perf_counter() - started) * 1000)
    return PluginOutcome(
        plugin.id,
        plugin.version,
        plugin.mandatory,
        status,
        elapsed_ms,
        count,
        detail,
        unfinished,
        getattr(plugin, "sha256", None),
    )
