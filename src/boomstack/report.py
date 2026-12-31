"""The ``boomstack.report/v1`` JSON report, and the terminal view drawn from it.

The contract is in ``docs/report-v1.md``. Within v1 the report only grows: fields keep their
name, type and meaning, and a rename, removal or type change needs ``boomstack.report/v2``.

The terminal view is rendered from the report dict, never from the scan directly, so what a
person reads and what a machine reads cannot disagree.

Package data is attacker-controlled: excerpts, explanations built from it, names, file paths.
The JSON is written with every non-ASCII character escaped, so a C1 control or a bidirectional
override inside an excerpt cannot act on a terminal that displays the raw JSON. The terminal view
escapes control and bidirectional characters too, so a package cannot paint a fake verdict.
Web pages must insert these strings as text, never as HTML.
"""

from __future__ import annotations

import base64
import json
import math
import re
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

import click

from . import __version__
from .acquisition.integrity import parse_sri
from .config import Config
from .models import Action, Ecosystem, InstallExecution, PluginFinding, StageResult, StageStatus
from .plugins.base import PluginOutcome
from .policy.engine import Policy
from .risk.engine import contribution, risk_group
from .risk.rules import evidence_files, fired_rules
from .scan import ScanRun

SCHEMA = "boomstack.report/v1"
TOOL_NAME = "boomstack"

STAGES: tuple[tuple[str, str], ...] = (
    ("interception", "Interception"),
    ("resolution", "Resolution"),
    ("advisories", "Advisory lookup"),
    ("acquisition", "Acquisition"),
    ("integrity", "Integrity"),
    ("features", "Features"),
    ("plugins", "Plugins"),
    ("rules", "Rule engine"),
    ("ml", "ML model"),
    ("risk", "Risk scoring"),
    ("policy", "Policy"),
    ("install", "Install gate"),
    ("audit", "Audit log"),
)
STAGE_IDS: tuple[str, ...] = tuple(stage_id for stage_id, _ in STAGES)

EXIT_ALLOWED = 0
EXIT_INTERNAL_ERROR = 1
EXIT_USAGE_ERROR = 2
EXIT_WARN_NOT_CONFIRMED = 3
EXIT_BLOCKED = 4
EXIT_INSTALL_FAILED = 5

EXIT_MEANINGS = {
    EXIT_ALLOWED: "allowed",
    EXIT_INTERNAL_ERROR: "internal error",
    EXIT_USAGE_ERROR: "usage error",
    EXIT_WARN_NOT_CONFIRMED: "warn not confirmed",
    EXIT_BLOCKED: "blocked by policy",
    EXIT_INSTALL_FAILED: "install failed",
}

_NOT_RUN = "not run: an earlier stage stopped the scan"
LOCAL_ADVISORY_NOTE = "local file: not looked up, because its name is only its own claim"
ML_REASON = "no trained model in this build"
_STATUS_ORDER: tuple[StageStatus, ...] = ("disabled", "skipped", "ok", "warn", "failed")
_SHA1_HEX_RE = re.compile(r"^[0-9a-f]{40}\Z", re.IGNORECASE)
_HOOKS_FAMILY = "hooks"
# What says how a package is installed, for one file and for more. An extractor lists those that it
# could not read.
_SETTINGS_FILES: dict[Ecosystem, tuple[str, str]] = {
    "npm": ("package.json", "package.json files"),
    "pypi": ("file with build settings", "files with build settings"),
}
GENERAL_NOTES = (
    "The risk weights and the t1 and t2 thresholds are placeholders that have not been "
    "calibrated on labelled data.",
    "No machine-learning model is used in this version: the score comes from rules and "
    "plugins only.",
)
ONE_PACKAGE_NOTE = "Only this package was checked; its dependencies were not scanned."
SCAN_ONLY_NOTE = "Nothing was installed: scan only downloads and reads the package."


def scan_outcome(action: Action) -> tuple[Action, bool | None, int]:
    """Effective action, user confirmation and exit code for ``scan``.

    A scan installs nothing, so there is no Warn to confirm: a Warn is reported as not confirmed
    (exit 3) and its effective action is ``block``, which is what an install would do without a
    yes. In CI mode the policy has already turned a Warn into Allow or Block.
    """
    if action == "allow":
        return "allow", None, EXIT_ALLOWED
    if action == "warn":
        return "block", None, EXIT_WARN_NOT_CONFIRMED
    return "block", None, EXIT_BLOCKED


def build_report(
    run: ScanRun, config: Config, policy: Policy, *, seconds: float = math.inf
) -> dict[str, Any]:
    """The report of one package. ``tree_report`` makes one for a package and what it needs.

    ``seconds`` is what was left for the scan of the time that all packages have together.
    """
    evaluation = run.evaluation
    effective, confirmed, exit_code = scan_outcome(evaluation.decision.action)
    return {
        "schema": SCHEMA,
        "generated_at": _rfc3339(run.finished_at),
        "tool": {"name": TOOL_NAME, "version": __version__},
        "command": "scan",
        "mode": run.mode,
        "package_manager": run.evaluation.identity.package_manager,
        "target": {"kind": run.target.kind, "spec": run.target.spec, "path": run.target.path},
        "package": _package(run),
        "stages": _stages(run, config),
        "features": _features(run),
        "plugins": _plugins(run),
        "findings": _findings(run, config),
        "risk": _risk(run, config),
        "decision": _decision(run, policy, effective, confirmed),
        "install": None,
        "limitations": _limitations(run, config, seconds),
        "exit_code": exit_code,
        "duration_ms": run.duration_ms,
        "dependencies": None,  # not looked at, which an empty list would not say
        "already_installed": None,
        "replaced": None,
        "conflicts": None,
        "for_other_systems": None,
    }


def as_install_report(report: dict[str, Any], outcome: Any) -> None:
    """Turn a scan report into the report of an install, using the install gate's outcome.

    ``outcome`` is an ``installers.gate.Outcome``; it is not imported here because the gate
    depends on this module for the exit codes.
    """
    report["command"] = "install"
    decision = report["decision"]
    decision["confirmed_by_user"] = outcome.confirmed_by_user
    decision["effective_action"] = outcome.effective_action
    report["install"] = _install(outcome.execution)
    for stage in report["stages"]:
        if stage["id"] == "install":
            stage["status"] = outcome.stage_status
            stage["detail"] = outcome.stage_detail
    notes = report["limitations"]
    if SCAN_ONLY_NOTE in notes:
        at = notes.index(SCAN_ONLY_NOTE)
        notes[at : at + 1] = list(outcome.notes)
    else:
        notes.extend(outcome.notes)
    report["exit_code"] = outcome.exit_code


def _install(execution: InstallExecution | None) -> dict[str, Any] | None:
    if execution is None:
        return None
    check = execution.post_check
    return {
        "attempted": execution.attempted,
        "argv": list(execution.argv),
        "npm_version": execution.npm_version,
        "installer": execution.installer,
        "exit_code": execution.exit_code,
        "scripts": execution.scripts,
        "requirements": list(execution.requirements),
        "post_check": {
            "status": check.status,
            "lock_version": check.lock_version,
            "lock_integrity": check.lock_integrity,
            "detail": check.detail,
        },
        "unscanned_packages": execution.unscanned_packages,
        "detail": execution.detail,
    }


def dump_report(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, ensure_ascii=True) + "\n"


# Sections


def _rfc3339(moment: datetime) -> str:
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _num(value: float) -> float:
    # Products of weights and confidences pick up float noise such as 0.49500000000000005.
    return round(value, 6)


def _as_sri(value: str | None) -> str | None:
    """npm's legacy sha1 ``shasum`` is hex; the report always carries an SRI string."""
    if not value:
        return None
    if _SHA1_HEX_RE.match(value):
        return "sha1-" + base64.b64encode(bytes.fromhex(value)).decode("ascii")
    return value


def _package(run: ScanRun) -> dict[str, Any] | None:
    acquisition = run.acquisition
    artifact = acquisition.artifact
    release = acquisition.release
    if artifact is None and release is None:
        return None  # resolution itself failed
    contents = acquisition.contents
    file_count = sum(1 for f in contents.files if f.kind == "file") if contents else None

    if artifact is None:  # resolved, but the download failed: no bytes to describe
        return {
            "ecosystem": acquisition.identity.ecosystem,
            "name": acquisition.identity.name,
            "version": acquisition.identity.version,
            "registry": acquisition.identity.registry or None,
            "tarball_url": release.url,
            "integrity": _as_sri(release.integrity),
            "integrity_source": "registry" if release.integrity else "none",
            "integrity_verified": False,
            "sha256": None,
            "size_bytes": None,
            "file_count": None,
        }

    identity = artifact.identity
    return {
        "ecosystem": identity.ecosystem,
        "name": identity.name,
        "version": identity.version,
        "registry": identity.registry or None,
        "tarball_url": artifact.resolved_url or None,
        "integrity": _as_sri(artifact.integrity),
        # "none" (the registry gave no hash) is a third value beside the two the contract
        # lists; consumers render unknown enum values generically (contract 6.9).
        "integrity_source": artifact.integrity_source,
        # The result of the hash comparison itself, not inferred from which findings were raised.
        "integrity_verified": artifact.integrity_verified,
        "sha256": artifact.sha256,
        "size_bytes": artifact.size_bytes,
        "file_count": file_count,
    }


def _stage(stage_id: str, status: StageStatus, duration_ms: int, detail: str) -> dict[str, Any]:
    label = dict(STAGES)[stage_id]
    return {
        "id": stage_id,
        "label": label,
        "status": status,
        "duration_ms": duration_ms,
        "detail": detail,
    }


def _worst(statuses) -> StageStatus:
    return max(statuses, key=_STATUS_ORDER.index)


def _from_acquisition(stage_id: str, results: list[StageResult]) -> dict[str, Any]:
    if not results:
        return _stage(stage_id, "skipped", 0, _NOT_RUN)
    return _stage(
        stage_id,
        _worst(r.status for r in results),
        sum(r.duration_ms for r in results),
        "; ".join(r.detail for r in results if r.detail),
    )


def _advisory_stage(
    run: ScanRun, config: Config, recorded: dict[str, list[StageResult]]
) -> dict[str, Any]:
    if run.target.kind == "local":
        return _stage("advisories", "skipped", 0, LOCAL_ADVISORY_NOTE)
    if "advisories" in recorded:
        return _from_acquisition("advisories", recorded["advisories"])
    if run.acquisition.release is None:
        return _stage("advisories", "skipped", 0, _NOT_RUN)
    if not config.advisories.enabled:
        return _stage("advisories", "disabled", 0, "turned off in configuration")
    return _stage("advisories", "skipped", 0, "no lookup was run")


def _stages(run: ScanRun, config: Config) -> list[dict[str, Any]]:
    evaluation = run.evaluation
    assessment = evaluation.assessment
    decision = evaluation.decision
    durations = evaluation.durations_ms
    recorded: dict[str, list[StageResult]] = {}
    for result in run.acquisition.stages:
        recorded.setdefault(result.name, []).append(result)

    target = run.target.spec if run.target.kind == "registry" else run.target.path
    stages = [_stage("interception", "ok", run.interception_ms, f"scan {target}")]
    if run.target.kind == "local":
        stages.append(_stage("resolution", "skipped", 0, "local file: nothing to resolve"))
    else:
        stages.append(_from_acquisition("resolution", recorded.get("resolution", [])))
    stages.append(_advisory_stage(run, config, recorded))
    # Reading the archive belongs to acquisition: it is how the package becomes readable.
    acquisition = _from_acquisition(
        "acquisition", recorded.get("acquisition", []) + recorded.get("unpack", [])
    )
    contents = run.acquisition.contents
    if contents is not None:
        downloaded = "; ".join(r.detail for r in recorded.get("acquisition", []) if r.detail)
        files = _plural(sum(1 for f in contents.files if f.kind == "file"), "file", "files")
        read = f"{files} read in memory, nothing written to disk"
        acquisition["detail"] = f"{downloaded}; {read}" if downloaded else read
    stages.append(acquisition)
    stages.append(_from_acquisition("integrity", recorded.get("integrity", [])))

    extraction = evaluation.extraction
    if extraction is None:
        if contents is None:
            stages.append(_stage("features", "skipped", 0, _NOT_RUN))
        else:
            detail = "the analysis was abandoned at the time limit"
            stages.append(_stage("features", "failed", durations.get("features", 0), detail))
    else:
        unread = len(extraction.regex_only) + len(extraction.files_without_text)
        detail = (
            _plural(
                extraction.files_analysed,
                f"{extraction.language} file",
                f"{extraction.language} files",
            )
            + " analysed"
        )
        if extraction.features.values:
            detail += f", {len(extraction.features.values)} features"
        if unread:
            detail += f"; {unread} files only partly checked"
        if extraction.unread_manifests:
            names = _SETTINGS_FILES[evaluation.identity.ecosystem]
            detail += f"; {_plural(len(extraction.unread_manifests), *names)} not read"
        if extraction.unread_encodings:
            count = _plural(len(extraction.unread_encodings), "file", "files")
            detail += f"; {count} in an encoding that is not read"
        cut_off = len(extraction.unfinished)
        if cut_off:
            detail += f"; {_plural(cut_off, 'file', 'files')} not finished in time"
        partial = unread or not extraction.is_complete
        status: StageStatus = "warn" if partial else "ok"
        stages.append(_stage("features", status, durations.get("features", 0), detail))

    plugin_run = evaluation.plugin_run
    if plugin_run is None:
        stages.append(_stage("plugins", "skipped", 0, _NOT_RUN))
    else:
        outcomes = plugin_run.outcomes
        errors = [o for o in outcomes if o.status == "error"]
        status = "ok"
        if any(o.mandatory for o in errors):
            status = "failed"
        elif errors or not plugin_run.complete:
            status = "warn"
        ran = sum(1 for o in outcomes if o.status == "ok")
        skipped = sum(1 for o in outcomes if o.status == "skipped")
        detail = (
            f"{ran} ran, {skipped} skipped, {len(errors)} failed; "
            f"{len(plugin_run.findings)} findings"
        )
        stages.append(_stage("plugins", status, durations.get("plugins", 0), detail))

    fired = assessment.rules_fired
    stages.append(
        _stage(
            "rules",
            "ok",
            0,  # timed with the risk score, which evaluates the rules
            f"{len(fired)} fired: {', '.join(fired)}" if fired else "none fired",
        )
    )
    stages.append(_stage("ml", "disabled", 0, ML_REASON))
    stages.append(
        _stage(
            "risk",
            "ok" if assessment.complete else "warn",
            durations.get("risk", 0),
            f"score {assessment.risk_index:.2f}, band {assessment.band}"
            + ("" if assessment.complete else ", scan incomplete"),
        )
    )
    stages.append(
        _stage(
            "policy",
            "ok",
            durations.get("policy", 0),
            f"{decision.action} by rule {decision.rule_id}",
        )
    )
    stages.append(_stage("install", "skipped", 0, "scan does not install"))
    # The CLI writes the audit event after the report is built and then marks this stage.
    stages.append(_stage("audit", "skipped", 0, "no audit event written"))
    return stages


def _features(run: ScanRun) -> dict[str, Any] | None:
    extraction = run.evaluation.extraction
    if extraction is None or not extraction.features.values:
        return None  # features are only defined for JavaScript
    features = extraction.features
    return {
        "schema": features.schema_id,
        "extractor_version": features.extractor_version,
        "values": {key: value.value for key, value in features.values.items()},
    }


def _plugin_status(outcome: PluginOutcome) -> str:
    """``finding``, ``no_finding``, ``skipped`` or ``error``, the plugin statuses of the models."""
    if outcome.status == "ok":
        return "finding" if outcome.findings else "no_finding"
    return outcome.status


def _plugins(run: ScanRun) -> list[dict[str, Any]]:
    plugin_run = run.evaluation.plugin_run
    if plugin_run is None:
        return []
    return [
        {
            "id": o.id,
            "version": o.version,
            "mandatory": o.mandatory,
            "status": _plugin_status(o),
            "duration_ms": o.duration_ms,
            "error": o.detail if o.status == "error" else None,
            "sha256": o.sha256,
        }
        for o in plugin_run.outcomes
    ]


def _location(finding: PluginFinding) -> str:
    return finding.evidence[0].location if finding.evidence else ""


def _in_script(finding: PluginFinding, script_files: frozenset[str]) -> bool:
    """Install hooks run at install time by definition; other code when a hook reaches it."""
    if finding.family == _HOOKS_FAMILY:
        return True
    if finding.in_script is not None:
        return finding.in_script
    return bool(evidence_files(finding) & script_files)


def _findings(run: ScanRun, config: Config) -> list[dict[str, Any]]:
    evaluation = run.evaluation
    settings = config.risk
    script_files = evaluation.extraction.script_files if evaluation.extraction else frozenset()

    # The risk engine scores the first finding of each group in this same order.
    entries: list[tuple[PluginFinding, bool, str | None]] = []
    groups: set[str] = set()
    for finding in evaluation.assessment.findings:
        group = risk_group(finding)
        entries.append((finding, group not in groups, None))
        groups.add(group)
    entries.extend((f, False, exception_id) for f, exception_id in evaluation.exceptions.waived)
    entries.sort(
        key=lambda e: (-contribution(e[0], settings), e[0].signal_id or "", _location(e[0]))
    )

    report = []
    for number, (finding, counted, suppressed_by) in enumerate(entries, start=1):
        severity = finding.severity
        weight = settings.weight(severity) if severity is not None else 0.0
        report.append(
            {
                "id": f"f{number}",
                "plugin_id": finding.plugin_id,
                "plugin_version": finding.plugin_version,
                "signal_id": finding.signal_id,
                "family": finding.family,
                # Additive to the contract: the group the risk engine counts once. It differs
                # from the family for exec, net, secrets and others that form one group.
                "group": risk_group(finding),
                "severity": severity.value if severity is not None else None,
                "confidence": finding.confidence,
                "weight": weight,
                "contribution": _num(contribution(finding, settings)),
                "in_script": _in_script(finding, script_files),
                "at_start": finding.at_start,
                "counted": counted,
                "suppressed_by": suppressed_by,
                "explanation": finding.explanation,
                "evidence": [
                    {"kind": e.kind, "location": e.location, "excerpt": e.excerpt}
                    for e in finding.evidence
                ],
            }
        )
    return report


def _failed_stage_reason(result: StageResult) -> str:
    if not result.detail:
        return f"{result.name} failed"
    # The advisory stage's detail already says what failed ("OSV lookup failed: ...").
    if result.name == "advisories":
        return result.detail
    return f"{result.name} failed: {result.detail}"


# What a finding about the package file says of how much of it was checked.
_UNREAD_CONTENTS = {
    "archive.limit_exceeded": "reading the archive stopped at a safety limit",
    "analysis.out_of_time": "the time limit was reached while reading the archive",
    "analysis.truncated": "the package has more files or text than the analysis limits allow",
    "archive.invalid": "the archive is damaged or not well formed",
    "archive.unsupported": "the package has a format that is not read",
    "manifest.missing": "the archive has no package.json at its root",
    "manifest.invalid": "package.json could not be read",
    "manifest.identity_mismatch": (
        "the tarball's package.json names a different package or version"
    ),
    "manifest.python_unsupported": "the file asks for another Python than it was chosen for",
}
# Where a Python package differs from the above, which speaks of npm.
_UNREAD_PYTHON_CONTENTS = {
    "manifest.missing": "the file lacks metadata that a Python package should have",
    "manifest.identity_mismatch": "the metadata in the file names a different project or version",
}


def _unread_contents(ecosystem: Ecosystem) -> dict[str, str]:
    return _UNREAD_CONTENTS | (_UNREAD_PYTHON_CONTENTS if ecosystem == "pypi" else {})


def _analysis_ran_out_of_time(run: ScanRun) -> bool:
    if run.acquisition.contents is None:
        return False  # there was nothing to analyse
    extraction = run.evaluation.extraction
    return extraction is None or bool(extraction.unfinished)


def _incomplete_reasons(run: ScanRun) -> list[str]:
    evaluation = run.evaluation
    if evaluation.assessment.complete:
        return []
    acquisition = run.acquisition
    reasons = [_failed_stage_reason(r) for r in acquisition.stages if r.status == "failed"]
    if acquisition.advisories is not None and acquisition.advisories.malicious:
        reasons.append("the package was not downloaded: OSV lists it as malicious")
    if acquisition.contents is not None:
        signals = {f.signal_id for f in acquisition.findings}
        texts = _unread_contents(evaluation.identity.ecosystem)
        reasons.extend(text for signal, text in texts.items() if signal in signals)
    if _analysis_ran_out_of_time(run):
        reasons.append("the time limit was reached before all code was analysed")
    elif not reasons and evaluation.extraction and evaluation.extraction.files_without_text:
        reasons.append("a file that the package runs as code was too large to read")
    if evaluation.extraction and evaluation.extraction.unread_manifests:
        name, _ = _SETTINGS_FILES[evaluation.identity.ecosystem]
        reasons.append(f"a {name} inside the package could not be read")
    if evaluation.extraction and evaluation.extraction.unread_encodings:
        reasons.append("a file names an encoding that is not read")
    if evaluation.plugin_run is not None:
        reasons.extend(
            f"plugin {o.id}: {o.detail}"
            if o.status == "ok"
            else f"mandatory plugin {o.id} {'failed' if o.status == 'error' else 'did not run'}: "
            f"{o.detail}"
            for o in evaluation.plugin_run.outcomes
            if o.unfinished
        )
    # Last, because it is about the past of the package and not about the code in it.
    if any(f.signal_id == "acquisition.history_unavailable" for f in acquisition.findings):
        reasons.append(
            "the registry's entry for the package is too large, so its history was not read"
        )
    return reasons or ["some checks did not finish"]


def _risk(run: ScanRun, config: Config) -> dict[str, Any]:
    evaluation = run.evaluation
    assessment = evaluation.assessment
    components = assessment.components
    thresholds = assessment.thresholds
    script_files = evaluation.extraction.script_files if evaluation.extraction else frozenset()
    # Same inputs as the risk engine's own call, so the same rules, now with their descriptions.
    hits = fired_rules(assessment.findings, config.risk.rule_scores, script_files)
    return {
        "score": _num(assessment.risk_index),
        "band": assessment.band,
        "complete": assessment.complete,
        "incomplete_reasons": _incomplete_reasons(run),
        "components": {
            "s_rule": _num(components.s_rule),
            "s_plugin": _num(components.s_plugin),
            "s_ml": None if components.s_ml is None else _num(components.s_ml),
        },
        "aggregation": assessment.aggregation,
        "ml": {"enabled": False, "reason": ML_REASON},
        "family_scores": dict(assessment.family_scores),
        "rules_fired": [{"id": h.rule_id, "score": h.score, "description": h.reason} for h in hits],
        "thresholds": {
            "medium": thresholds.medium,
            "t1": thresholds.t1,
            "t2": thresholds.t2,
            "calibrated": False,
        },
        "reasons": list(assessment.reasons),
    }


def _decision(
    run: ScanRun, policy: Policy, effective: Action, confirmed: bool | None
) -> dict[str, Any]:
    decision = run.evaluation.decision
    builtin = policy.source.startswith("<package>/")
    return {
        "action": decision.action,
        "rule_id": decision.rule_id,
        "policy_version": decision.policy_version,
        "policy_source": "builtin" if builtin else policy.source,
        "policy_sha256": decision.policy_sha256,
        "exception_id": decision.exception_id,
        "confirmed_by_user": confirmed,
        "effective_action": effective,
        "decided_by": None,
    }


def _plural(count: int, one: str, many: str) -> str:
    return f"{count} {one if count == 1 else many}"


def _time_limit(run: ScanRun, config: Config, seconds: float) -> str:
    limits, extra_s = config.limits, run.evaluation.extra_time_s
    if seconds < limits.scan_timeout_s + extra_s:
        return (
            f"the time limit of {limits.tree_timeout_s} seconds for all packages together "
            "(limits.tree_timeout_s)"
        )
    names = "limits.scan_timeout_s"
    if extra_s >= 1:
        names += " and limits.python_s_per_mb"
    return f"its time limit of {limits.scan_timeout_s + extra_s:.0f} seconds ({names})"


def _limitations(run: ScanRun, config: Config, seconds: float) -> list[str]:
    evaluation = run.evaluation
    notes = [*GENERAL_NOTES, ONE_PACKAGE_NOTE, SCAN_ONLY_NOTE]
    notes.extend(run.acquisition.notes)
    if run.target.kind == "local":
        manifest = "metadata" if evaluation.identity.ecosystem == "pypi" else "package.json"
        notes.append(
            "The package was read from a local file, so its name and version are what its own "
            f"{manifest} claims; nothing checked them against a registry."
        )
        notes.append(
            "Known-malicious advisories were not looked up for the local file: an answer for a "
            "name the file gives itself would prove nothing."
        )
    advisory = run.acquisition.advisories
    if advisory is not None and advisory.recorded_at is not None:
        notes.append(f"The advisory lookup used a cached OSV answer: {advisory.detail}.")
    elif advisory is None and run.target.kind == "registry" and not config.advisories.enabled:
        notes.append("The known-malicious lookup in OSV is turned off in configuration.")
    extraction = evaluation.extraction
    if _analysis_ran_out_of_time(run):
        notes.append(
            f"The scan stopped at {_time_limit(run, config, seconds)}, so what is reported is only "
            "what was found until then. Code that runs at install time is analysed first."
        )
    if extraction is None:
        if run.acquisition.contents is None:
            notes.append(
                "The package contents were not analysed because acquisition did not finish."
            )
    else:
        language = extraction.language
        if extraction.regex_only:
            count = _plural(
                len(extraction.regex_only), f"{language} file was", f"{language} files were"
            )
            notes.append(f"{count} too large or unparseable and got only a pattern check.")
        if extraction.files_without_text:
            count = _plural(
                len(extraction.files_without_text), f"{language} file was", f"{language} files were"
            )
            notes.append(f"{count} not read because of size limits.")
        if extraction.unread_manifests:
            names = _SETTINGS_FILES[evaluation.identity.ecosystem]
            count = _plural(len(extraction.unread_manifests), *names)
            notes.append(
                f"{count} inside the package could not be read, so install scripts and files "
                "that only they name were not checked."
            )
        if extraction.unread_encodings:
            count = _plural(
                len(extraction.unread_encodings), f"{language} file names", f"{language} files name"
            )
            notes.append(
                f"{count} an encoding that is not read, so the code that runs may not be the code "
                "that was analysed."
            )
    if evaluation.plugin_run is not None:
        notes.extend(
            f"The {o.id} plugin was skipped: {o.detail}."
            for o in evaluation.plugin_run.outcomes
            if o.status == "skipped"
        )
        notes.extend(
            f"What the {o.id} plugin reports is not complete: {o.detail}."
            for o in evaluation.plugin_run.outcomes
            if o.status == "ok" and o.detail and not o.unfinished
        )
        # A mandatory one is among the reasons why the scan is incomplete.
        notes.extend(
            f"The {o.id} plugin failed, so its check was not made: {o.detail}."
            for o in evaluation.plugin_run.outcomes
            if o.status == "error" and not o.mandatory
        )
    return notes


# Terminal view

# C0 and C1 controls (newline and tab included: an excerpt is one line), the line separators and
# bidirectional formatting characters that can reorder what a terminal shows, and surrogates, which
# a JSON escape can put into a string but no encoding can write.
_UNSAFE_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069\ud800-\udfff]"
)
_MAX_TERMINAL_FINDINGS = 10
_MAX_DEPENDENCY_REASONS = 3
_LINE_WIDTH = 100
_STRONGEST_ALGORITHMS = ("sha512", "sha384", "sha256", "sha1")
_INDENT = " " * 11
_NEXT_LINE = f"\n{_INDENT}"

# Colours are ANSI names, so they follow the user's terminal theme. They only ever wrap
# BoomStack's own words; package text is escaped and never styled.
_VERDICT_STYLE = {
    "allow": {"fg": "green", "bold": True},
    "warn": {"fg": "yellow", "bold": True},
    "block": {"fg": "red", "bold": True},
}
_SEVERITY_STYLE = {
    "critical": {"fg": "red", "bold": True},
    "high": {"fg": "red"},
    "medium": {"fg": "yellow"},
    "low": {"fg": "blue"},
    "info": {"dim": True},
}
_STAGE_STYLE = {
    "ok": {"fg": "green"},
    "warn": {"fg": "yellow"},
    "failed": {"fg": "red", "bold": True},
    "skipped": {"dim": True},
    "disabled": {"dim": True},
}


def terminal_safe(text: str) -> str:
    """Show control, bidirectional and surrogate characters as escapes, not as themselves."""

    def escape(match: re.Match[str]) -> str:
        code = ord(match.group())
        return f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}"

    return _UNSAFE_RE.sub(escape, text)


def _integrity_line(package: dict[str, Any] | None) -> tuple[str, dict[str, Any]]:
    """How far the package bytes were checked, and the style that says it."""
    if package is None:
        return "not resolved", {"fg": "red"}
    # The name shown is one of the algorithms the SRI string parsed to, never text taken from
    # the string itself, which comes from outside.
    parsed = parse_sri(package["integrity"] or "")
    algorithm = next((a for a in _STRONGEST_ALGORITHMS if a in parsed), "unknown")
    if package["registry"] is None:
        return (
            f"computed ({algorithm}) from the local file, not checked against a registry",
            {"fg": "yellow"},
        )
    host = urlsplit(package["registry"]).hostname or package["registry"]
    if not package["integrity_verified"]:
        return f"NOT verified against {host}", {"fg": "red", "bold": True}
    if algorithm == "sha1":
        return f"sha1 only (weak), verified against {host}", {"fg": "yellow"}
    return f"{algorithm} verified against {host}", {"fg": "green"}


def _wrap(pieces: list[tuple[str, str]], first: str) -> list[str]:
    """Join (plain, styled) pieces with " > ", wrapping on plain width; never truncates."""
    lines, plain, styled = [], first, first
    for index, (piece, painted) in enumerate(pieces):
        joiner = " > " if index else ""
        # Room is kept for the " >" that ends a line when the next piece moves down.
        if index and len(plain) + len(joiner) + len(piece) + len(" >") > _LINE_WIDTH:
            lines.append(styled + " >")
            plain, styled, joiner = _INDENT, _INDENT, ""
        plain += joiner + piece
        styled += joiner + painted
    lines.append(styled)
    return lines


def _dependency_lines(
    report: dict[str, Any], paint: Callable[[str, dict[str, Any] | None], str]
) -> list[str]:
    """What is installed with the package. Those that are allowed are only counted."""
    s = terminal_safe
    dependencies = report["dependencies"]
    stopped = [d for d in dependencies if d["decision"]["action"] != "allow"]
    allowed = len(dependencies) - len(stopped)
    count = _plural(len(dependencies), "other package", "other packages")
    lines = [f"Dependencies: {count} in this install, {allowed} of them allowed"]
    for found in stopped[:_MAX_TERMINAL_FINDINGS]:
        action, risk = found["decision"]["action"], found["risk"]
        label = paint(f"{s(action.upper()):<8}", _VERDICT_STYLE.get(action))
        lines.append(
            f"  {label} {s(found['name'])}@{s(found['version'])}  risk {risk['score']:.2f}, "
            f"band {risk['band']}, rule {s(found['decision']['rule_id'])}"
        )
        lines.extend(f"{_INDENT}incomplete: {s(reason)}" for reason in risk["incomplete_reasons"])
        # Not the findings: a rule can weigh more than all of them.
        reasons = risk["reasons"][:_MAX_DEPENDENCY_REASONS]
        lines.extend(f"{_INDENT}- {s(reason)}" for reason in reasons)
    if len(stopped) > _MAX_TERMINAL_FINDINGS:
        lines.append(f"  ... and {len(stopped) - _MAX_TERMINAL_FINDINGS} more (use --json)")
    if replaced := report["replaced"]:
        changes = [f"{s(r['name'])} {s(r['from'])} by {s(r['to'])}" for r in replaced]
        lines.append(f"Replaces:  {_first(changes)}")
    if conflicts := report["conflicts"]:
        lines.append(f"Conflicts: {_first(conflict_lines(conflicts), _NEXT_LINE)}")
    return lines


def conflict_lines(conflicts: Sequence[Mapping[str, Any]]) -> list[str]:
    """Which packages would change what others brought, as text for a terminal."""
    s = terminal_safe
    lines = []
    for found in conflicts:
        more = found["count"] - 1
        others = f" and {_plural(more, 'other thing', 'other things')}" if more else ""
        lines.append(
            f"{s(found['name'])}@{s(found['version'])} and {s(found['other'])} both have the "
            f"{s(found['what'])}{others}, with different content"
        )
    return lines


def _first(lines: Sequence[str], between: str = ", ") -> str:
    rest = len(lines) - _MAX_TERMINAL_FINDINGS
    more = [f"{rest} more (use --json)"] if rest > 0 else []
    return between.join([*lines[:_MAX_TERMINAL_FINDINGS], *more])


def _command_line(manager: str, install: dict[str, Any]) -> str:
    if not install["requirements"]:
        return " ".join([manager, *install["argv"][1:]])
    # One line for each package, which are listed above, would say little.
    count = _plural(len(install["requirements"]), "package", "packages")
    return f"{manager} install for {count}, each held to the hash of the scan"


def render_text(report: dict[str, Any], *, color: bool = False) -> str:
    """A short human summary of a report dict.

    With ``color`` the output carries ANSI styles; the caller decides whether the terminal
    should get them. Without it the text is plain.
    """
    s = terminal_safe

    def paint(text: str, style: dict[str, Any] | None) -> str:
        return click.style(text, **style) if color and style else text

    lines: list[str] = []
    package = report["package"]
    target = report["target"]
    if package is not None:
        subject = f"{package['name']}@{package['version']}"
    else:
        subject = target["spec"] or target["path"] or "unknown"
    where = "local file" if target["kind"] == "local" else "registry"
    command = report["command"]
    identity = paint(s(subject), {"fg": "cyan", "bold": True})
    manager = report["package_manager"]
    lines.append(f"BOOM STACK {command}: {identity} ({manager}, {where}, {report['mode']} mode)")
    integrity_text, integrity_style = _integrity_line(package)
    resolution = next((st for st in report["stages"] if st["id"] == "resolution"), None)
    if package is None and resolution is not None and resolution["status"] == "ok":
        integrity_text = "not checked: it was installed before"
    lines.append(f"Integrity: {paint(integrity_text, integrity_style)}")
    advisory = next((st for st in report["stages"] if st["id"] == "advisories"), None)
    if advisory is not None:
        malicious = any(f["signal_id"] == "advisory.known_malicious" for f in report["findings"])
        style = _VERDICT_STYLE["block"] if malicious else _STAGE_STYLE.get(advisory["status"])
        lines.append(f"Advisory:  {paint(s(advisory['detail']), style)}")

    decision = report["decision"]
    verdict = decision["action"].upper()
    if decision["confirmed_by_user"]:
        verdict += " (confirmed by the user)"
    elif decision["action"] != decision["effective_action"]:
        why = "not confirmed: scan does not install" if command == "scan" else "not installed"
        verdict += f" -> {decision['effective_action'].upper()} ({why})"
    verdict = paint(verdict, _VERDICT_STYLE.get(decision["effective_action"]))
    lines.append(
        f"Verdict:   {verdict}   rule {s(decision['rule_id'])}, "
        f"policy {s(decision['policy_version'])} ({s(decision['policy_source'])})"
    )
    decided_by = decision["decided_by"]
    if decided_by is not None:
        lines.append(f"{_INDENT}because of {s(decided_by['name'])}@{s(decided_by['version'])}")
    if decision["exception_id"]:
        lines.append(f"           exception applied: {s(decision['exception_id'])}")

    risk = report["risk"]
    thresholds = risk["thresholds"]
    lines.append(
        f"Risk:      {risk['score']:.2f} of 1, band {risk['band']}"
        f"   (warn at {thresholds['t1']:.2f}, block at {thresholds['t2']:.2f}; "
        "placeholder thresholds)"
    )
    components = risk["components"]
    s_ml = "disabled" if components["s_ml"] is None else f"{components['s_ml']:.2f}"
    lines.append(
        f"{_INDENT}s_rule {components['s_rule']:.2f}   s_plugin {components['s_plugin']:.2f}"
        f"   s_ml {s_ml}   (s = {s(str(risk['aggregation']))})"
    )
    for reason in risk["incomplete_reasons"]:
        lines.append(f"           incomplete: {s(reason)}")

    pieces = [
        (
            f"{st['id']} {st['status']}",
            f"{st['id']} {paint(st['status'], _STAGE_STYLE.get(st['status']))}",
        )
        for st in report["stages"]
    ]
    lines.extend(_wrap(pieces, "Pipeline:  "))

    findings = report["findings"]
    counted = sum(1 for f in findings if f["counted"])
    lines.append("")
    lines.append(f"Findings: {len(findings)} ({counted} counted in the score)")
    for finding in findings[:_MAX_TERMINAL_FINDINGS]:
        location = finding["evidence"][0]["location"] if finding["evidence"] else ""
        tags = []
        if finding["in_script"]:
            tags.append("runs at install")
        if finding["at_start"]:
            tags.append("runs whenever Python starts")
        if finding["suppressed_by"]:
            tags.append(f"waived by {finding['suppressed_by']}")
        elif not finding["counted"]:
            tags.append("not counted")
        suffix = f"  [{'; '.join(tags)}]" if tags else ""
        severity = finding["severity"] or "info"
        label = paint(f"{severity.upper():<8}", _SEVERITY_STYLE.get(severity))
        lines.append(f"  {label} {s(finding['signal_id'] or '')}  {s(location)}{suffix}")
        lines.append(f"           {s(finding['explanation'])}")
        excerpt = finding["evidence"][0]["excerpt"] if finding["evidence"] else ""
        if excerpt:
            lines.append(f"           > {s(excerpt)}")
    if len(findings) > _MAX_TERMINAL_FINDINGS:
        hidden = len(findings) - _MAX_TERMINAL_FINDINGS
        lines.append(f"  ... and {hidden} more (use --json for all of them)")

    if risk["reasons"]:
        lines.append("")
        lines.append("Top reasons:")
        lines.extend(f"  - {s(reason)}" for reason in risk["reasons"][:5])

    if report["dependencies"] is not None:
        lines.append("")
        lines.extend(_dependency_lines(report, paint))

    install = report["install"]
    if install is not None:
        stage = next(st for st in report["stages"] if st["id"] == "install")
        lines.append("")
        command_line = _command_line(report["package_manager"], install)
        if install["attempted"]:
            lines.append(f"Install:   ran {s(command_line)}")
            lines.append(f"           {s(stage['detail'])}")
        elif report["decision"]["action"] == "warn":
            lines.append(
                f"Install:   dry run; --execute and a confirmed Warn would run {s(command_line)}"
            )
        else:
            lines.append(f"Install:   dry run; --execute would run {s(command_line)}")

    lines.append("")
    lines.append("Limitations:")
    lines.extend(f"  - {s(note)}" for note in report["limitations"])

    exit_code = report["exit_code"]
    lines.append("")
    audit = next(stage for stage in report["stages"] if stage["id"] == "audit")
    if audit["status"] != "skipped":
        lines.append(f"Audit:     {s(audit['detail'])}")
    lines.append(f"Exit code {exit_code}: {EXIT_MEANINGS.get(exit_code, 'unknown')}")
    return "\n".join(lines) + "\n"
