"""The audit log: one JSON line per run, appended to ``~/.boomstack/events.log``.

Each event is built from the finished report, so the log and the report cannot disagree. It keeps
what an auditor needs to reconstruct a decision (package identity and hashes, plugin statuses,
which signals fired and where, risk, policy and exit code) and leaves out everything that could
carry package contents or secrets: evidence excerpts, explanations, plugin error messages,
limitation text and the install's diagnostic sentences are never written, and nothing reads
environment variables.

Package names, versions and file locations still come from the package, so they are length-capped,
and the line is ASCII JSON: a newline or terminal escape in a package name is written as an
escape, so it cannot start a second event or act on a terminal that shows the log.

Older runs of the tool wrote events without a ``schema`` field to the same file; readers tell the
two apart by ``schema``.
"""

from __future__ import annotations

import json
import os
import stat
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import __version__
from .models import PackageManager

SCHEMA = "boomstack.audit/v2"
LOG_DISPLAY = "~/.boomstack/events.log"

# Long enough for any real npm name (214), version or archive path a reviewer needs to read; a
# package cannot make one event arbitrarily large.
_MAX_TEXT = 300
# Windows ignores POSIX modes; there the log inherits the user profile's permissions.
_POSIX_MODES = os.name != "nt"


def default_log_path() -> Path:
    return Path.home() / ".boomstack" / "events.log"


def new_event_id() -> str:
    return uuid.uuid4().hex


def _text(value: Any) -> Any:
    if isinstance(value, str) and len(value) > _MAX_TEXT:
        return value[:_MAX_TEXT] + "..."
    return value


def _package(package: dict[str, Any] | None) -> dict[str, Any] | None:
    if package is None:
        return None
    keys = (
        "ecosystem",
        "name",
        "version",
        "registry",
        "integrity",
        "integrity_source",
        "integrity_verified",
        "sha256",
        "size_bytes",
        "file_count",
    )
    return {key: _text(package.get(key)) for key in keys}


def _target(target: dict[str, Any]) -> dict[str, Any]:
    return {key: _text(target.get(key)) for key in ("kind", "spec", "path")}


def _install(install: dict[str, Any] | None) -> dict[str, Any] | None:
    """What the install did and how it was checked, without the report's ``detail`` sentences,
    which can quote operating-system errors and lockfile contents."""
    if install is None:
        return None
    check = install["post_check"]
    return {
        "attempted": install["attempted"],
        "argv": [_text(argument) for argument in install["argv"]],
        "npm_version": _text(install["npm_version"]),
        "installer": _text(install["installer"]),
        "exit_code": install["exit_code"],
        "scripts": install["scripts"],
        "post_check": {
            "status": check["status"],
            "lock_version": _text(check["lock_version"]),
            "lock_integrity": _text(check["lock_integrity"]),
        },
        "unscanned_packages": install["unscanned_packages"],
    }


def _dependencies(dependencies: list[dict[str, Any]] | None) -> list[dict[str, Any]] | None:
    """Which files were allowed or not, and why. Where in them it was found is in the report."""
    if dependencies is None:
        return None
    return [
        {
            "name": _text(found["name"]),
            "version": _text(found["version"]),
            "sha256": found["sha256"],
            **found["decision"],
            "score": found["risk"]["score"],
            "band": found["risk"]["band"],
            "complete": found["risk"]["complete"],
            "rules_fired": [rule["id"] for rule in found["risk"]["rules_fired"]],
            "signals": [finding["signal_id"] for finding in found["findings"]],
        }
        for found in dependencies
    ]


def report_event(report: dict[str, Any], event_id: str) -> dict[str, Any]:
    """The audit event for a finished report (scan or install)."""
    risk = report["risk"]
    decision = report["decision"]
    features = report["features"]
    return {
        "schema": SCHEMA,
        "event_id": event_id,
        "timestamp": report["generated_at"],
        "tool": report["tool"],
        "command": report["command"],
        "mode": report["mode"],
        "package_manager": report["package_manager"],
        "target": _target(report["target"]),
        "package": _package(report["package"]),
        "feature_schema": features["schema"] if features else None,
        "stages": {s["id"]: s["status"] for s in report["stages"] if s["id"] != "audit"},
        "plugins": [
            {
                "id": p["id"],
                "version": p["version"],
                "status": p["status"],
                "sha256": p["sha256"],
            }
            for p in report["plugins"]
        ],
        "findings": [
            {
                "signal_id": f["signal_id"],
                "severity": f["severity"],
                "location": _text(f["evidence"][0]["location"]) if f["evidence"] else None,
                "in_script": f["in_script"],
                "at_start": f["at_start"],
                "counted": f["counted"],
                "suppressed_by": f["suppressed_by"],
            }
            for f in report["findings"]
        ],
        "risk": {
            "score": risk["score"],
            "band": risk["band"],
            "complete": risk["complete"],
            "components": risk["components"],
            "thresholds": risk["thresholds"],
            "rules_fired": [rule["id"] for rule in risk["rules_fired"]],
        },
        "decision": {
            key: decision[key]
            for key in (
                "action",
                "effective_action",
                "rule_id",
                "policy_version",
                "policy_sha256",
                "exception_id",
                "confirmed_by_user",
                "decided_by",
            )
        },
        "dependencies": _dependencies(report["dependencies"]),
        "already_installed": report["already_installed"],
        "install": _install(report["install"]),
        "exit_code": report["exit_code"],
        "duration_ms": report["duration_ms"],
    }


def error_event(
    command: str,
    package_manager: PackageManager,
    target: str,
    mode: str | None,
    exit_code: int,
    error: BaseException,
) -> dict[str, Any]:
    """The audit event for a run that stopped before it produced a report.

    Only the error's type is kept: its message can quote the input or a file.
    """
    return {
        "schema": SCHEMA,
        "event_id": new_event_id(),
        "timestamp": datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "tool": {"name": "boomstack", "version": __version__},
        "command": command,
        "mode": mode,
        "package_manager": package_manager,
        "target": {"text": _text(target)},
        "error": type(error).__name__,
        "exit_code": exit_code,
    }


def append(event: dict[str, Any], path: Path) -> None:
    """Append one event as a single line. Raises ``OSError`` when it cannot be written."""
    line = json.dumps(event, ensure_ascii=True, separators=(",", ":")) + "\n"
    # The log names every package the user scanned and where they keep their projects, so on
    # systems with POSIX permissions only the user can read it.
    folder = path.parent
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    # mkdir and open apply a mode only when they create something; a folder or log from an
    # older version keeps its mode, so both are narrowed on every write.
    if _POSIX_MODES and stat.S_IMODE(os.stat(folder).st_mode) & 0o077:
        os.chmod(folder, 0o700)
    descriptor = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    with os.fdopen(descriptor, "wb", buffering=0) as stream:
        if _POSIX_MODES and stat.S_IMODE(os.fstat(descriptor).st_mode) & 0o077:
            # Fails, and so nothing is written, if the file belongs to another user.
            os.fchmod(descriptor, 0o600)
        # One write call per event, so concurrent runs append whole lines on POSIX.
        stream.write(line.encode("ascii"))


def record(report: dict[str, Any], path: Path) -> str | None:
    """Write the run's audit event and mark the report's audit stage with the result.

    Returns a description of the problem when the event could not be written, else None. The
    caller decides what a failed write means for the exit code.
    """
    event_id = new_event_id()
    try:
        append(report_event(report, event_id), path)
    except (OSError, RuntimeError) as exc:  # RuntimeError: no home directory to write to
        problem = f"could not write the audit event to {path}: {_reason(exc)}"
        _set_audit_stage(report, "failed", "the audit event could not be written")
        report["limitations"].append(
            "No audit event was written for this run: the audit log could not be written."
        )
        return problem
    _set_audit_stage(report, "ok", f"event {event_id} appended to {LOG_DISPLAY}")
    return None


def _reason(exc: BaseException) -> str:
    return exc.strerror if isinstance(exc, OSError) and exc.strerror else type(exc).__name__


def _set_audit_stage(report: dict[str, Any], status: str, detail: str) -> None:
    for stage in report["stages"]:
        if stage["id"] == "audit":
            stage["status"] = status
            stage["detail"] = detail
