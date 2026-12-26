"""The install gate on its own, with a package manager that only records what it is asked."""

import pytest

from boomstack.installers.gate import gate
from boomstack.models import InstallExecution, PostCheck
from boomstack.report import (
    EXIT_ALLOWED,
    EXIT_BLOCKED,
    EXIT_INSTALL_FAILED,
    EXIT_WARN_NOT_CONFIRMED,
)


class FakeInstaller:
    safeguard = "with care"

    def __init__(self, obstacle=None, exit_code=0, check="passed", needed=True):
        self.obstacle = obstacle
        self.needed = needed
        self.exit_code = exit_code
        self.check = check
        self.installs = 0

    def planned(self):
        return InstallExecution(attempted=False, argv=("tool", "install", "x"))

    def install(self):
        self.installs += 1
        return InstallExecution(
            attempted=True,
            exit_code=self.exit_code,
            post_check=PostCheck(self.check, detail="the check"),
            detail="the install",
        )

    def left_behind(self):
        return "Remove x."

    def installed_notes(self, execution):
        return ("Installed x.",)


@pytest.mark.parametrize("execute", [True, False])
@pytest.mark.parametrize("confirmed", [True, False, None])
@pytest.mark.parametrize("action", ["block", "", None, "ALLOW", "allowed"])
def test_only_allow_and_warn_can_lead_to_an_install(action, confirmed, execute):
    installer = FakeInstaller()
    outcome = gate(action, confirmed, installer, execute=execute)
    assert (outcome.exit_code, outcome.effective_action) == (EXIT_BLOCKED, "block")
    assert outcome.execution is None
    assert installer.installs == 0


@pytest.mark.parametrize(
    ("action", "confirmed", "execute", "exit_code", "installs"),
    [
        ("allow", None, True, EXIT_ALLOWED, 1),
        ("allow", None, False, EXIT_ALLOWED, 0),
        ("warn", True, True, EXIT_ALLOWED, 1),
        ("warn", False, True, EXIT_WARN_NOT_CONFIRMED, 0),
        ("warn", None, True, EXIT_WARN_NOT_CONFIRMED, 0),
        ("warn", True, False, EXIT_WARN_NOT_CONFIRMED, 0),
    ],
)
def test_what_is_installed(action, confirmed, execute, exit_code, installs):
    installer = FakeInstaller()
    outcome = gate(action, confirmed, installer, execute=execute)
    assert (outcome.exit_code, installer.installs) == (exit_code, installs)


@pytest.mark.parametrize("execute", [True, False])
@pytest.mark.parametrize("action", ["allow", "warn"])
def test_what_stands_in_the_way_of_an_install_stops_it(action, execute):
    installer = FakeInstaller(obstacle="x was not verified")
    outcome = gate(action, True, installer, execute=execute)
    assert (outcome.exit_code, outcome.effective_action) == (EXIT_INSTALL_FAILED, "block")
    assert (outcome.stage_status, outcome.execution) == ("failed", None)
    assert outcome.notes == ("Nothing was installed: x was not verified.",)
    assert installer.installs == 0


@pytest.mark.parametrize("execute", [True, False])
def test_nothing_is_run_if_everything_is_installed(execute):
    installer = FakeInstaller(needed=False)
    outcome = gate("allow", None, installer, execute=execute)
    assert (outcome.exit_code, outcome.effective_action) == (EXIT_ALLOWED, "allow")
    assert (outcome.stage_status, outcome.execution) == ("skipped", None)
    assert outcome.notes == ("Nothing was installed: everything was installed before.",)
    assert installer.installs == 0


@pytest.mark.parametrize("action", ["block", "warn", "", None])
def test_only_an_allow_can_say_that_nothing_was_needed(action):
    outcome = gate(action, None, FakeInstaller(needed=False), execute=True)
    assert (outcome.exit_code == EXIT_ALLOWED, outcome.effective_action) == (False, "block")


@pytest.mark.parametrize("exit_code", [1, -9, None])
def test_an_install_that_did_not_finish_is_a_failure(exit_code):
    outcome = gate("allow", None, FakeInstaller(exit_code=exit_code), execute=True)
    assert (outcome.exit_code, outcome.stage_status) == (EXIT_INSTALL_FAILED, "failed")
    assert outcome.notes == ("The install did not complete: the install.",)


@pytest.mark.parametrize(
    ("check", "note"),
    [
        ("failed", "Integrity alarm: the check. Remove x."),
        ("skipped", "Install not verified: the check. Remove x."),
    ],
)
def test_an_install_that_was_not_confirmed_is_a_failure(check, note):
    outcome = gate("allow", None, FakeInstaller(check=check), execute=True)
    assert (outcome.exit_code, outcome.stage_status) == (EXIT_INSTALL_FAILED, "failed")
    assert outcome.notes == (note,)
