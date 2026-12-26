"""The install gate: nothing is installed unless the policy decision allows it.

The gate knows no package manager. What it installs, and how, is up to an ``Installer``, so that
every package manager is held to the same rules.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, Protocol

from ..models import Action, InstallExecution, StageStatus
from ..report import (
    EXIT_ALLOWED,
    EXIT_BLOCKED,
    EXIT_INSTALL_FAILED,
    EXIT_WARN_NOT_CONFIRMED,
)


class InstallError(Exception):
    """The install cannot be started. ``kind`` picks the exit code: the person running the command
    has to change something (usage), or the package manager is missing or unusable (tool)."""

    def __init__(self, message: str, kind: Literal["usage", "tool"]) -> None:
        super().__init__(message)
        self.kind = kind


class Installer(Protocol):
    """What was scanned, and the package manager that would install it."""

    @property
    def needed(self) -> bool:
        """False if everything is installed already."""
        ...

    @property
    def obstacle(self) -> str | None:
        """Why it cannot be installed whatever was decided, or None: the scan did not verify it, or
        the install could not be checked against the scan."""
        ...

    @property
    def safeguard(self) -> str:
        """How it installs, to complete "install ...", such as "with scripts disabled"."""
        ...

    def planned(self) -> InstallExecution:
        """What an install would run. Raises ``InstallError`` if it would not be safe."""
        ...

    def install(self) -> InstallExecution:
        """Install the package and check the result. Only the gate calls this."""
        ...

    def left_behind(self) -> str:
        """What an install that failed its check left in place, and how to remove it."""
        ...

    def installed_notes(self, execution: InstallExecution) -> tuple[str, ...]:
        """What the report says about an install that passed its check."""
        ...


@dataclass(frozen=True, slots=True)
class Outcome:
    """What the install gate did, in the terms of the report."""

    effective_action: Action
    confirmed_by_user: bool | None
    exit_code: int
    execution: InstallExecution | None  # None when no install was planned
    stage_status: StageStatus
    stage_detail: str
    notes: tuple[str, ...]  # limitations that describe what was or was not installed


def gate(action: Action, confirmed: bool | None, installer: Installer, *, execute: bool) -> Outcome:
    """Install the scanned package if, and only if, the policy decision allows it.

    ``confirmed`` is the answer to a Warn: True or False when one was given (or implied by a
    non-interactive session), None when nobody was asked.
    """
    # Only the two actions that can lead to an install are handled below; anything else,
    # including a value this version does not know, is treated as a Block.
    if action not in ("allow", "warn"):
        return _not_installed(EXIT_BLOCKED, confirmed, "the policy blocked the package")
    if action == "allow" and not installer.needed:
        reason = "everything was installed before"
        return Outcome(
            "allow",
            confirmed,
            EXIT_ALLOWED,
            None,
            "skipped",
            f"nothing to install: {reason}",
            (f"Nothing was installed: {reason}.",),
        )
    # Checked before the Warn, so nobody confirms a package that could not be installed anyway.
    if obstacle := installer.obstacle:
        return _not_installed(EXIT_INSTALL_FAILED, confirmed, obstacle, status="failed")
    if not execute:
        return _dry_run(action, confirmed, installer)
    if action == "warn" and not confirmed:
        return _not_installed(EXIT_WARN_NOT_CONFIRMED, confirmed, "the Warn was not confirmed")

    execution = installer.install()
    if execution.exit_code != 0:
        return Outcome(
            "allow",
            confirmed,
            EXIT_INSTALL_FAILED,
            execution,
            "failed",
            execution.detail,
            (f"The install did not complete: {execution.detail}.",),
        )
    check = execution.post_check
    if check.status != "passed":
        # A check that could not be made proves nothing about what was installed, so it fails
        # the install as a mismatch does.
        summary = "Integrity alarm" if check.status == "failed" else "Install not verified"
        return Outcome(
            "allow",
            confirmed,
            EXIT_INSTALL_FAILED,
            execution,
            "failed",
            f"{summary.lower()}: {check.detail}",
            (f"{summary}: {check.detail}. {installer.left_behind()}",),
        )
    return Outcome(
        "allow",
        confirmed,
        EXIT_ALLOWED,
        execution,
        "ok",
        f"installed {installer.safeguard}; {check.detail}",
        installer.installed_notes(execution),
    )


def _dry_run(action: Action, confirmed: bool | None, installer: Installer) -> Outcome:
    execution = installer.planned()
    if action == "warn":
        reason = "this was a dry run, and an install would need the Warn confirmed"
        return Outcome(
            "block",
            confirmed,
            EXIT_WARN_NOT_CONFIRMED,
            execution,
            "skipped",
            f"not installed: {reason}",
            (f"Nothing was installed: {reason}.",),
        )
    return Outcome(
        "allow",
        confirmed,
        EXIT_ALLOWED,
        execution,
        "skipped",
        f"dry run: re-run with --execute to install {installer.safeguard}",
        (
            "Nothing was installed: this was a dry run. Re-run with --execute to install "
            f"{installer.safeguard}.",
        ),
    )


def _not_installed(
    exit_code: int,
    confirmed: bool | None,
    reason: str,
    *,
    status: StageStatus = "skipped",
) -> Outcome:
    return Outcome(
        "block",
        confirmed,
        exit_code,
        None,
        status,
        f"not installed: {reason}",
        (f"Nothing was installed: {reason}.",),
    )
