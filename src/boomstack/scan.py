"""One scan, from what the user typed to a decision: the input of the report and the terminal view.

A target is a local file when it looks like a path, as npm and pip decide: it starts with ``./``,
``../``, ``/`` or ``~``, is absolute, or ends like an archive that the package manager installs.
Anything else, a URL included, is a registry spec. A bare word is never taken as a file, so a file
named ``express`` in the current folder cannot stand in for the registry's ``express``.

Errors the user must fix (a malformed spec, a version range, an unknown package or version, an
unreadable file) are raised for the CLI to report as usage errors. Everything else that goes wrong
while acquiring the package is a failed stage inside the scan, which still ends in a decision.
"""

from __future__ import annotations

import time
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal

import requests

from .acquisition.acquire import acquire_local, acquire_registry
from .acquisition.fetch import Fetcher, RequestsFetcher
from .acquisition.pipeline import (
    UNKNOWN,
    Acquisition,
    LocalFileError,
    already_installed,
    unfinished,
)
from .acquisition.pypi import acquire_local_pypi, acquire_pypi
from .advisories import AdvisoryCache, AdvisoryLookup, OsvClient, default_cache_path
from .asked import Asked
from .config import Config
from .deadline import Deadline
from .ecosystems.npm.spec import parse_spec as parse_npm_spec
from .ecosystems.pypi.filenames import archive_type
from .ecosystems.pypi.index import PYPI, PYPI_FILES
from .ecosystems.pypi.spec import parse_spec as parse_pypi_spec
from .ecosystems.pypi.target import PythonTarget
from .evaluate import Evaluation, evaluate
from .installers.plan import PlannedPackage
from .models import Mode, PackageIdentity, PackageManager
from .plugins.base import Plugin
from .policy.engine import Policy

_PATH_PREFIXES = ("./", "../", "/", "~", ".\\", "..\\")
_TARBALL_SUFFIXES = (".tgz", ".tar.gz")


@dataclass(frozen=True, slots=True)
class Target:
    kind: Literal["registry", "local"]
    spec: str | None  # as typed, for a registry target
    path: str | None  # as typed, for a local file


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


def _named_like_an_archive(text: str, package_manager: PackageManager) -> bool:
    if "://" in text:
        return False  # a URL: the parser of specs refuses it and says why
    # Whatever the case of the ending: neither npm nor pip then looks for a project of that name.
    if package_manager == "pip":
        return archive_type(text.lower()) is not None
    return text.lower().endswith(_TARBALL_SUFFIXES)


def classify_target(text: str, package_manager: PackageManager = "npm") -> Target:
    # Only spaces, so that parsing the spec still sees a line break and refuses it.
    stripped = text.strip(" ")
    if (
        stripped.startswith(_PATH_PREFIXES)
        or _named_like_an_archive(stripped, package_manager)
        or Path(stripped).is_absolute()  # also C:\ paths on Windows
    ):
        return Target("local", None, stripped)
    return Target("registry", stripped, None)


def default_advisories(
    config: Config, deadline: Deadline, session: requests.Session | None = None
) -> AdvisoryLookup | None:
    """The known-malicious lookup a scan uses: OSV with the answer cache, or None if turned off."""
    if not config.advisories.enabled:
        return None
    return OsvClient(
        connect_timeout_s=config.limits.connect_timeout_s,
        read_timeout_s=config.limits.read_timeout_s,
        deadline=deadline,
        cache=AdvisoryCache(default_cache_path()),
        cache_max_age=timedelta(hours=config.advisories.cache_max_age_hours),
        session=session,
    )


def default_fetcher(
    config: Config,
    package_manager: PackageManager,
    deadline: Deadline,
    session: requests.Session | None = None,
) -> Fetcher:
    """Downloads from the registry of ``package_manager``."""
    pip = package_manager == "pip"
    return RequestsFetcher(
        PYPI if pip else config.registry,
        file_host=PYPI_FILES if pip else None,
        connect_timeout_s=config.limits.connect_timeout_s,
        read_timeout_s=config.limits.read_timeout_s,
        deadline=deadline,
        session=session,
    )


def run_scan(
    text: str,
    config: Config,
    policy: Policy,
    mode: Mode,
    *,
    package_manager: PackageManager = "npm",
    python: PythonTarget | None = None,
    fetcher: Fetcher | None = None,
    advisories: AdvisoryLookup | None = None,
    now: datetime | None = None,
    added_plugins: Sequence[Plugin] = (),
) -> ScanRun:
    """Scan one target. ``now`` fixes the clock the plugins and the report see, for tests.

    ``python`` is the Python that a file from PyPI is chosen for, by default the running one.
    ``advisories`` replaces the configured known-malicious lookup; a local file is never looked
    up, because its name is only its own claim. ``added_plugins`` run besides the built-in ones.
    """
    started_at = now or datetime.now(UTC)
    started = time.perf_counter()
    limits = config.limits
    deadline = Deadline(limits.scan_timeout_s, at_most=limits.longest_scan_s)

    pip = package_manager == "pip"
    target = classify_target(text, package_manager)
    spec = None
    if target.kind == "registry":
        spec = parse_pypi_spec(target.spec) if pip else parse_npm_spec(target.spec)
    interception_ms = int((time.perf_counter() - started) * 1000)

    if spec is None:
        path = Path(target.path or "")
        try:
            path = path.expanduser()
        except RuntimeError as exc:  # "~name" of a user this system does not have
            raise LocalFileError(f"cannot read {path}: no such home directory") from exc
        if not pip and path.suffix.lower() == ".whl":
            raise LocalFileError(f"{path} is a Python package; scan it with --pm pip")
        if pip:
            acquisition = acquire_local_pypi(path, config, deadline)
        else:
            acquisition = acquire_local(path, config, deadline, package_manager)
    else:
        fetcher = fetcher or default_fetcher(config, package_manager, deadline)
        lookup = advisories if advisories is not None else default_advisories(config, deadline)
        if pip:
            python = python or PythonTarget.running()
            acquisition = acquire_pypi(spec, config, fetcher, python, lookup, deadline)
        else:
            acquisition = acquire_registry(spec, config, fetcher, lookup, deadline, package_manager)

    evaluation = evaluate(
        acquisition,
        config,
        policy,
        mode,
        now=started_at,
        deadline=deadline,
        added_plugins=added_plugins,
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


def scan_planned(
    package: PlannedPackage,
    installer: str,
    asked: Asked,
    config: Config,
    policy: Policy,
    mode: Mode,
    *,
    fetcher: Fetcher,
    advisories: AdvisoryLookup | None,
    deadline: Deadline,
    now: datetime | None = None,
    added_plugins: Sequence[Plugin] = (),
) -> ScanRun:
    """Scan one file of the plan that ``installer`` made for ``asked``."""
    started_at = now or datetime.now(UTC)
    started = time.perf_counter()
    acquisition = asked.acquire(package, installer, config, fetcher, advisories, deadline)
    evaluation = evaluate(
        acquisition,
        config,
        policy,
        mode,
        now=started_at,
        deadline=deadline,
        added_plugins=added_plugins,
    )
    return ScanRun(
        _planned_target(package, asked),
        mode,
        started_at,
        now or datetime.now(UTC),
        int((time.perf_counter() - started) * 1000),
        0,
        acquisition,
        evaluation,
    )


def scan_without_result(
    package: PlannedPackage,
    reason: str,
    asked: Asked,
    config: Config,
    policy: Policy,
    mode: Mode,
    *,
    now: datetime | None = None,
) -> ScanRun:
    """What a scan that ended early amounts to: nothing is known, and the policy decides on that."""
    now = now or datetime.now(UTC)
    identity = PackageIdentity(asked.package_manager, package.name, package.version, asked.registry)
    acquisition = unfinished(identity, reason)
    evaluation = evaluate(acquisition, config, policy, mode, now=now)
    target = _planned_target(package, asked)
    return ScanRun(target, mode, now, now, 0, 0, acquisition, evaluation)


def scan_of_installed(
    asked: Asked,
    config: Config,
    policy: Policy,
    mode: Mode,
    *,
    now: datetime | None = None,
) -> ScanRun:
    """For a package that is there already, so that nothing is downloaded: nobody looked at it."""
    now = now or datetime.now(UTC)
    identity = PackageIdentity(asked.package_manager, asked.name, UNKNOWN, asked.registry)
    acquisition = already_installed(identity)
    evaluation = evaluate(acquisition, config, policy, mode, now=now)
    target = Target("registry", str(asked), None)
    return ScanRun(target, mode, now, now, 0, 0, acquisition, evaluation)


def _planned_target(package: PlannedPackage, asked: Asked) -> Target:
    return Target("registry", str(asked) if package.requested else asked.spec_of(package), None)
