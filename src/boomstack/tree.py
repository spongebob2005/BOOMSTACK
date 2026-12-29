"""Scan every package that an install would add, not only the one that was asked for.

A dependency is installed and run like the package that needs it, so it is held to the same checks:
each file of the plan gets a scan and a report of its own. A package whose scan gives no result is
reported as one about which nothing is known. No package of the plan is ever left out.

Several scans run at the same time (``limits.parallel_scans``), each in a process that is stopped
if it does not end by itself (``workers.py``). All of them together have ``limits.tree_timeout_s``.
"""

from __future__ import annotations

import functools
import os
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from .acquisition.fetch import Fetcher
from .advisories import AdvisoryLookup
from .asked import Asked
from .config import Config
from .deadline import Deadline
from .installers.conflicts import Files
from .installers.plan import InstallPlan, PlannedPackage
from .models import Mode
from .plugins.base import Plugin
from .policy.engine import Policy
from .report import build_report
from .scan import default_advisories, default_fetcher, scan_planned, scan_without_result
from .workers import Failed, run_in_workers

# A scan ends by itself at its time limit. Code that cannot be interrupted, the parser above all,
# gets a minute more from the scan, and what follows it takes a few seconds. The time limits of
# plugins that the user added come on top of that.
_GRACE_S = 90.0


@dataclass(frozen=True, slots=True)
class PackageScan:
    package: PlannedPackage
    report: dict[str, Any]  # as from ``build_report``
    # As from ``Asked.files_of``; empty if the scan has no result.
    files: Files = field(default_factory=dict)


def unverified(scans: Iterable[PackageScan]) -> list[PlannedPackage]:
    """The packages of which the scan did not read the very file that would be installed."""
    found = []
    for scan in scans:
        planned, read = scan.package, scan.report["package"] or {}
        if (
            read.get("integrity_verified") is not True
            or read.get("integrity") != planned.integrity
            or (read.get("name"), read.get("version")) != (planned.name, planned.version)
        ):
            found.append(planned)
    return found


@dataclass(frozen=True, slots=True)
class _Settings:
    """What is the same for every package of a plan."""

    asked: Asked
    installer: str
    config: Config
    policy: Policy
    mode: Mode
    fetcher: Fetcher | None
    advisories: AdvisoryLookup | None
    now: datetime | None
    added_plugins: tuple[Plugin, ...] = ()


def scan_plan(
    asked: Asked,
    plan: InstallPlan,
    config: Config,
    policy: Policy,
    mode: Mode,
    *,
    done: Callable[[PlannedPackage], object] = lambda package: None,
    fetcher: Fetcher | None = None,
    advisories: AdvisoryLookup | None = None,
    now: datetime | None = None,
    added_plugins: Sequence[Plugin] = (),
) -> tuple[PackageScan, ...]:
    """Scan the packages of ``plan``, which was made for ``asked``, in its order.

    ``done`` is called after each scan, for whoever waits. ``fetcher``, ``advisories`` and ``now``
    are for tests, and ``added_plugins`` run for every package, as in ``run_scan``.
    """
    settings = _Settings(
        asked,
        plan.installer,
        config,
        policy,
        mode,
        fetcher,
        advisories,
        now,
        tuple(added_plugins),
    )
    scans: dict[int, PackageScan] = {}
    for index, answer in run_in_workers(
        _scan_one,
        settings,
        plan.packages,
        workers=min(config.limits.parallel_scans, os.cpu_count() or 1),
        limit_s=config.limits.longest_scan_s,
        grace_s=_GRACE_S + len(added_plugins) * config.limits.plugin_timeout_s,
        deadline=Deadline(config.limits.tree_timeout_s),
    ):
        package = plan.packages[index]
        if isinstance(answer, Failed):
            run = scan_without_result(package, answer.reason, asked, config, policy, mode, now=now)
            scans[index] = PackageScan(package, build_report(run, config, policy))
        else:
            scans[index] = PackageScan(package, *answer)
        done(package)
    return tuple(scans[index] for index in range(len(plan.packages)))


@functools.cache
def _session(service: str) -> requests.Session:
    """The connections of this process to ``service``, kept for the packages that follow.

    To open one takes longer than most downloads. A server can close a connection that was not used
    for a while, just as the next request is sent, and with hundreds of requests for one tree some
    are bound to fail for a moment. Each of them would leave the tree incomplete, so it is repeated.
    """
    session = requests.Session()
    retries = Retry(
        total=2,
        connect=1,  # a server that is down is asked again for every package
        backoff_factor=0.5,
        status_forcelist=(429, 500, 502, 503, 504),
        allowed_methods=None,  # any: the only POST asks a question
        respect_retry_after_header=False,  # a server does not decide how long a scan waits
        raise_on_status=False,
    )
    session.mount("https://", HTTPAdapter(max_retries=retries))
    return session


def _scan_one(
    settings: _Settings, package: PlannedPackage, seconds: float
) -> tuple[dict[str, Any], dict[str, str]]:
    """The report and the files of ``PackageScan``."""
    config = settings.config
    deadline = Deadline(config.limits.scan_timeout_s, at_most=seconds)
    fetcher = settings.fetcher or default_fetcher(
        config, settings.asked.package_manager, deadline, _session("registry")
    )
    advisories = settings.advisories or default_advisories(config, deadline, _session("advisories"))
    run = scan_planned(
        package,
        settings.installer,
        settings.asked,
        config,
        settings.policy,
        settings.mode,
        fetcher=fetcher,
        advisories=advisories,
        deadline=deadline,
        now=settings.now,
        added_plugins=settings.added_plugins,
    )
    contents = run.acquisition.contents
    files = {} if contents is None else settings.asked.files_of(contents)
    return build_report(run, config, settings.policy, seconds=seconds), files
