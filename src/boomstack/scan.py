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
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal

from .acquisition.acquire import acquire_local, acquire_registry
from .acquisition.fetch import Fetcher, RequestsFetcher
from .acquisition.pipeline import Acquisition
from .advisories import AdvisoryCache, AdvisoryLookup, OsvClient, default_cache_path
from .config import Config
from .deadline import Deadline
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
    # Only spaces, so that parse_spec still sees a line break and refuses it.
    stripped = text.strip(" ")
    if (
        stripped.startswith(_PATH_PREFIXES)
        or stripped.lower().endswith(_TARBALL_SUFFIXES)
        or Path(stripped).is_absolute()  # also C:\ paths on Windows
    ):
        return Target("local", None, stripped)
    return Target("registry", stripped, None)


def default_advisories(config: Config, deadline: Deadline) -> AdvisoryLookup | None:
    """The known-malicious lookup a scan uses: OSV with the answer cache, or None if turned off."""
    if not config.advisories.enabled:
        return None
    return OsvClient(
        connect_timeout_s=config.limits.connect_timeout_s,
        read_timeout_s=config.limits.read_timeout_s,
        deadline=deadline,
        cache=AdvisoryCache(default_cache_path()),
        cache_max_age=timedelta(hours=config.advisories.cache_max_age_hours),
    )


def run_scan(
    text: str,
    config: Config,
    policy: Policy,
    mode: Mode,
    *,
    fetcher: Fetcher | None = None,
    advisories: AdvisoryLookup | None = None,
    now: datetime | None = None,
) -> ScanRun:
    """Scan one target. ``now`` fixes the clock the plugins and the report see, for tests.

    ``advisories`` replaces the configured known-malicious lookup; a local file is never looked
    up, because its name is only what its own package.json claims.
    """
    started_at = now or datetime.now(UTC)
    started = time.perf_counter()
    deadline = Deadline(config.limits.scan_timeout_s)

    target = classify_target(text)
    spec = parse_spec(target.spec) if target.kind == "registry" else None
    interception_ms = int((time.perf_counter() - started) * 1000)

    if spec is None:
        acquisition = acquire_local(Path(target.path or "").expanduser(), config, deadline)
    else:
        fetcher = fetcher or RequestsFetcher(
            config.registry,
            connect_timeout_s=config.limits.connect_timeout_s,
            read_timeout_s=config.limits.read_timeout_s,
            deadline=deadline,
        )
        lookup = advisories if advisories is not None else default_advisories(config, deadline)
        acquisition = acquire_registry(spec, config, fetcher, lookup, deadline)

    evaluation = evaluate(acquisition, config, policy, mode, now=started_at, deadline=deadline)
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
