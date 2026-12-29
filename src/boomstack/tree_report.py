"""The report of an install: one decision for a package and all that would be installed with it.

Everything in a plan is installed or nothing is, so one package that is not allowed stops them all:
the strictest decision of any package is the decision. The report names the package it comes from,
because the one that was asked for can be harmless itself.

The report keeps the form of a scan report. ``package``, ``findings``, ``risk`` and ``stages`` are
about the package that was asked for, ``decision`` is about all of them, and ``dependencies`` has
what was found in the others. ``replaced`` and ``conflicts`` say what the install would do to
packages that are there, and to each other.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime
from types import MappingProxyType
from typing import Any

from .asked import Asked
from .config import Config
from .installers.conflicts import Conflict
from .installers.plan import InstallPlan, PlannedPackage, named
from .models import Action, Mode
from .policy.engine import ACTIONS, Policy, strictness
from .report import (
    GENERAL_NOTES,
    ONE_PACKAGE_NOTE,
    SCAN_ONLY_NOTE,
    build_report,
    scan_outcome,
)
from .scan import scan_of_installed
from .tree import PackageScan

# In place of the rule of the policy when there is no package that it could be asked about.
NOTHING_TO_INSTALL = "nothing-to-install"
# The same for a Warn that no package has by itself: it takes two.
FILES_OF_ANOTHER_PACKAGE = "files-of-another-package"
_NOTHING_REPLACED: Mapping[PlannedPackage, Sequence[str]] = MappingProxyType({})

_RISK_OF_A_DEPENDENCY = (
    "score",
    "band",
    "complete",
    "incomplete_reasons",
    "rules_fired",
    "reasons",
)


def build_tree_report(
    asked: Asked,
    plan: InstallPlan,
    scans: Sequence[PackageScan],
    config: Config,
    policy: Policy,
    mode: Mode,
    *,
    duration_ms: int,
    replaced: Mapping[PlannedPackage, Sequence[str]] = _NOTHING_REPLACED,
    conflicts: Sequence[Conflict] | None = (),
    now: datetime | None = None,
) -> dict[str, Any]:
    """``scans`` are those of ``scan_plan`` for ``plan``. Raises ``ValueError`` if they are not.

    ``replaced`` has the versions that a package would take the place of. ``conflicts`` is None if
    nobody looked for any.
    """
    _require_all(plan, scans)
    main = next((scan.report for scan in scans if scan.package.requested), None)
    if main is None:
        main = _not_scanned(asked, config, policy, mode, now)
    own_notes = [
        note
        for note in main["limitations"]
        if note not in (*GENERAL_NOTES, ONE_PACKAGE_NOTE, SCAN_ONLY_NOTE)
    ]
    on_conflict = policy.ci_warn if mode == "ci" else "warn"
    decision, exit_code = _decide(main, scans, conflicts or (), on_conflict)
    others = [scan for scan in scans if not scan.package.requested]
    return {
        **main,
        "generated_at": max([main["generated_at"], *(s.report["generated_at"] for s in scans)]),
        "stages": _stages(main, decision, scans),
        "decision": decision,
        "limitations": [
            *GENERAL_NOTES,
            *_notes(asked, plan, scans, compared=conflicts is not None),
            SCAN_ONLY_NOTE,
            *own_notes,
        ],
        "exit_code": exit_code,
        "duration_ms": duration_ms,
        "dependencies": [
            _dependency(scan) for scan in sorted(others, key=_strictest_first, reverse=True)
        ],
        "already_installed": list(plan.kept),
        "replaced": [
            {"name": package.name, "from": ", ".join(versions), "to": package.version}
            for package in plan.packages
            if (versions := replaced.get(package))
        ],
        "conflicts": None if conflicts is None else [_conflict(found) for found in conflicts],
        "for_other_systems": list(plan.elsewhere),
    }


def _require_all(plan: InstallPlan, scans: Sequence[PackageScan]) -> None:
    """A package without a scan, or with that of another one, must never end up as allowed."""
    if [scan.package for scan in scans] != list(plan.packages):
        raise ValueError("the scans are not those of the plan")
    for scan in scans:
        found, planned = scan.report["package"], scan.package
        if found and (found["name"], found["version"]) != (planned.name, planned.version):
            raise ValueError(f"the report of {_label(scan)} is about another package")


def _label(scan: PackageScan) -> str:
    return f"{scan.package.name}@{scan.package.version}"


def _action(scan: PackageScan) -> Action:
    """An action that this version does not know is a Block, as it is for the install gate."""
    action = scan.report["decision"]["action"]
    return action if action in ACTIONS else "block"


def _not_scanned(
    asked: Asked, config: Config, policy: Policy, mode: Mode, now: datetime | None
) -> dict[str, Any]:
    """The package itself was installed before and would stay, whatever is in it."""
    report = build_report(scan_of_installed(asked, config, policy, mode, now=now), config, policy)
    report["risk"]["incomplete_reasons"] = [_was_installed(asked)]
    report["limitations"] = []
    return report


def _was_installed(asked: Asked) -> str:
    return f"{asked.name} was installed before and was not scanned"


def _strictest_first(scan: PackageScan) -> tuple[int, bool, float]:
    """The larger, the more it has to do with the decision."""
    return strictness(_action(scan)), scan.package.requested, scan.report["risk"]["score"]


def _decide(
    main: dict[str, Any],
    scans: Sequence[PackageScan],
    conflicts: Sequence[Conflict],
    on_conflict: Action,
) -> tuple[dict[str, Any], int]:
    action, decided_by = "allow", None
    if scans:
        strictest = max(scans, key=_strictest_first)
        decision, action = strictest.report["decision"], _action(strictest)
        if action != "allow":
            decided_by = {"name": strictest.package.name, "version": strictest.package.version}
    else:
        decision = {**main["decision"], "rule_id": NOTHING_TO_INSTALL}
    if action == "allow" and conflicts and on_conflict != "allow":
        package = conflicts[0].package
        action, decided_by = on_conflict, {"name": package.name, "version": package.version}
        decision = {**decision, "rule_id": FILES_OF_ANOTHER_PACKAGE, "exception_id": None}
    effective, confirmed, exit_code = scan_outcome(action)
    return {
        **decision,
        "action": action,
        "confirmed_by_user": confirmed,
        "effective_action": effective,
        "decided_by": decided_by,
    }, exit_code


def _stages(
    main: dict[str, Any], decision: dict[str, Any], scans: Sequence[PackageScan]
) -> list[dict[str, Any]]:
    by = decision["decided_by"]
    if not scans:
        detail = "allow: there is nothing to install"
    elif by is None:
        detail = f"allow for each of {len(scans)} packages"
    else:
        detail = (
            f"{decision['action']} by rule {decision['rule_id']} for {by['name']}@{by['version']}"
        )
        if stopped := sum(1 for scan in scans if _action(scan) != "allow"):
            detail += f"; {stopped} of {len(scans)} packages not allowed"
    return [
        {**stage, "detail": detail} if stage["id"] == "policy" else stage
        for stage in main["stages"]
    ]


def _conflict(found: Conflict) -> dict[str, Any]:
    return {
        "name": found.package.name,
        "version": found.package.version,
        "other": found.other,
        "what": found.what,
        "count": found.count,
    }


def _notes(
    asked: Asked, plan: InstallPlan, scans: Sequence[PackageScan], *, compared: bool
) -> list[str]:
    notes = []
    if len(scans) > 1:
        own = f"Each of the {len(scans)} packages of this install was scanned on its own"
        notes.append(
            f"{own}. They were compared for files that one would change of another, not for what "
            "they do together."
            if compared
            else f"{own}, not for what they do together."
        )
    if plan.requested is None:
        notes.append(f"{_was_installed(asked)}.")
    kept = [name for name in plan.kept if name != asked.name]
    if kept:
        notes.append(
            "Packages that are used, but were installed before, were not scanned: "
            f"{', '.join(kept)}."
        )
    if plan.own:
        notes.append(
            "Folders of this project that are used in place of packages from the registry were "
            f"not scanned: {', '.join(plan.own)}."
        )
    if plan.elsewhere:
        count = len(plan.elsewhere)
        what = (
            "1 package for another system is in the lockfile, but was not scanned and is"
            if count == 1
            else f"{count} packages for other systems are in the lockfile, but were not scanned "
            "and are"
        )
        notes.append(f"{what} not installed on this one: {named(plan.elsewhere)}.")
    unfinished = [_label(scan) for scan in scans if not scan.report["risk"]["complete"]]
    if unfinished:
        notes.append(f"Not everything was checked in: {', '.join(unfinished)}.")
    return notes


def _dependency(scan: PackageScan) -> dict[str, Any]:
    """What the report says about a package that was not asked for. A scan of that package alone
    gives the rest."""
    report = scan.report
    package, risk, decision = report["package"] or {}, report["risk"], report["decision"]
    general = (*GENERAL_NOTES, ONE_PACKAGE_NOTE, SCAN_ONLY_NOTE)
    return {
        "name": scan.package.name,
        "version": scan.package.version,
        "tarball_url": scan.package.url,
        "integrity": scan.package.integrity,
        "integrity_verified": package.get("integrity_verified", False),
        "sha256": package.get("sha256"),
        "decision": {
            "action": _action(scan),
            "rule_id": decision["rule_id"],
            "exception_id": decision["exception_id"],
        },
        "risk": {key: risk[key] for key in _RISK_OF_A_DEPENDENCY},
        "findings": [finding for finding in report["findings"] if finding["counted"]],
        "findings_total": len(report["findings"]),
        "limitations": [note for note in report["limitations"] if note not in general],
        "duration_ms": report["duration_ms"],
    }
