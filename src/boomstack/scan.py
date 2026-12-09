"""One scan, from what the user typed to a decision: the input of the report and the terminal view.

A target is a local tarball when it looks like a path, as npm decides: it starts with ``./``,
``../``, ``/`` or ``~``, is absolute, or ends in ``.tgz`` or ``.tar.gz``. Anything else is a
registry spec. A bare word is never taken as a file, so a file named ``express`` in the current
folder cannot stand in for the registry's ``express``.

Errors the user must fix (a malformed spec, a version range, an unknown package or version, an
unreadable file) are raised for the CLI to report as usage errors. Everything else that goes wrong
while acquiring the package is a failed stage inside the scan, which still ends in a decision.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from .acquisition.acquire import Acquisition, acquire_local, acquire_registry
from .acquisition.fetch import Fetcher, RequestsFetcher
from .config import Config
from .ecosystems.npm.spec import parse_spec
from .evaluate import Evaluation, evaluate
from .models import Mode
from .policy.engine import Policy

_PATH_PREFIXES = ("./", "../", "/", "~", ".\\", "..\\")
_TARBALL_SUFFIXES = (".tgz", ".tar.gz")


@dataclass(frozen=True, slots=True)
class Target:
    kind: Literal["registry", "local"]
    spec: str | None  # as typed, for a registry target
    path: str | None  # as typed, for a local tarball


@dataclass(frozen=True, slots=True)
class ScanRun:
    target: Target
    mode: Mode
    started_at: datetime
    finished_at: datetime
    duration_ms: int
    interception_ms: int  # reading and classifying the target
    acquisition: Acquisition
    evaluation: Evaluation


def classify_target(text: str) -> Target:
    stripped = text.strip()
    if (
        stripped.startswith(_PATH_PREFIXES)
        or stripped.lower().endswith(_TARBALL_SUFFIXES)
        or Path(stripped).is_absolute()  # also C:\ paths on Windows
    ):
        return Target("local", None, stripped)
    return Target("registry", stripped, None)


def run_scan(
    text: str,
    config: Config,
    policy: Policy,
    mode: Mode,
    *,
    fetcher: Fetcher | None = None,
    now: datetime | None = None,
) -> ScanRun:
    """Scan one target. ``now`` fixes the clock the plugins and the report see, for tests."""
    started_at = now or datetime.now(UTC)
    started = time.perf_counter()

    target = classify_target(text)
    spec = parse_spec(target.spec) if target.kind == "registry" else None
    interception_ms = int((time.perf_counter() - started) * 1000)

    if spec is None:
        acquisition = acquire_local(Path(target.path or "").expanduser(), config)
        requested_name = "unknown"
    else:
        fetcher = fetcher or RequestsFetcher(
            config.registry,
            connect_timeout_s=config.limits.connect_timeout_s,
            read_timeout_s=config.limits.read_timeout_s,
        )
        acquisition = acquire_registry(spec, config, fetcher)
        requested_name = spec.name

    evaluation = evaluate(
        acquisition, config, policy, mode, requested_name=requested_name, now=started_at
    )
    duration_ms = int((time.perf_counter() - started) * 1000)
    finished_at = now or datetime.now(UTC)
    return ScanRun(
        target,
        mode,
        started_at,
        finished_at,
        duration_ms,
        interception_ms,
        acquisition,
        evaluation,
    )
