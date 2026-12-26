"""Install a scanned plan with pip: exactly the files that were scanned, each held to its digest.

pip downloads the files again, as BoomStack keeps none. Each one is pinned to the version and the
sha256 of the scan (``--require-hashes``), so another file is refused, whatever the index says by
then. pip adds nothing on its own either (``--no-deps``): the plan already has all that is needed,
and what is not in it was not scanned.

A wheel has no install scripts, and pip can neither build a source distribution nor start any other
program (``installers/pip.py``). So none of the new code runs during the install.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace

from ..acquisition.integrity import parse_sri
from ..ecosystems.pypi.environment import PythonEnvironment
from ..ecosystems.pypi.spec import is_exact_version, is_valid_name
from ..models import InstallExecution, PostCheck
from ..tree import PackageScan
from .gate import InstallError
from .pip import INSTALL_OPTIONS, failure, install_with_report
from .pip_check import Installed, PackageFolders, changed, confirm, named
from .plan import InstallPlan, PlannedPackage

_REQUIREMENTS = "requirements.txt"
_ARGUMENTS = ("--no-deps", "--require-hashes", f"--requirement={_REQUIREMENTS}")
# What pip says if a file has another digest than the requirement.
_WRONG_DIGEST = "DO NOT MATCH THE HASHES"


def requirement(package: PlannedPackage) -> str:
    """The line that lets pip install this one file, or ``InstallError`` if it is not safe."""
    digests = parse_sri(package.integrity).get("sha256", [])
    if (
        not is_valid_name(package.name)
        or not is_exact_version(package.version)
        or len(digests) != 1
    ):
        raise InstallError(f"refusing to install an unexpected package: {package!r}", "usage")
    return f"{package.name}=={package.version} --hash=sha256:{digests[0].hex()}"


def unverified(scans: Sequence[PackageScan]) -> list[str]:
    """The packages of which the scan did not read the very file that would be installed."""
    names = []
    for scan in scans:
        planned, read = scan.package, scan.report["package"] or {}
        if (
            read.get("integrity_verified") is not True
            or read.get("integrity") != planned.integrity
            or (read.get("name"), read.get("version")) != (planned.name, planned.version)
        ):
            names.append(f"{planned.name}=={planned.version}")
    return names


@dataclass(frozen=True, slots=True)
class PipInstaller:
    """A scanned plan, and the Python to install it into."""

    plan: InstallPlan
    scans: Sequence[PackageScan]  # of every package in the plan
    python: PythonEnvironment
    folders: PackageFolders
    before: Installed  # what was there when pip made the plan
    timeout_s: int
    environ: Mapping[str, str]
    say: Callable[[str], None]  # tells the person what goes on

    safeguard = "only the files that were scanned"

    @property
    def needed(self) -> bool:
        return bool(self.plan.packages)

    @property
    def obstacle(self) -> str | None:
        if names := unverified(self.scans):
            return f"the file that pip would install was not checked for {named(names)}"
        return None

    def planned(self) -> InstallExecution:
        return self._execution("pip", attempted=False, detail="dry run")

    def _execution(self, program: str, *, attempted: bool, detail: str) -> InstallExecution:
        return InstallExecution(
            attempted=attempted,
            argv=(program, *INSTALL_OPTIONS, *_ARGUMENTS),
            requirements=tuple(requirement(package) for package in self.plan.packages),
            scripts="none",
            installer=self.plan.installer,
            detail=detail,
        )

    def install(self) -> InstallExecution:
        if not self.plan.packages:
            raise InstallError("there is nothing that pip could install", "tool")
        before = read_installed_packages(self.folders, self.python)
        if meanwhile := changed(self.before, before):
            # Scans take minutes. The plan leaves out what was there, in a version that fitted.
            raise InstallError(
                f"nothing was installed, because {named(meanwhile)} changed after pip had made its "
                "plan: run the command again",
                "tool",
            )
        execution = self._execution(str(self.python.python), attempted=True, detail="")
        count = len(self.plan.packages)
        self.say(f"Installing {count} {'package' if count == 1 else 'packages'} ...")
        exit_code, detail, report = self._run(execution.requirements)
        after = _read(self.folders)

        if exit_code != 0:
            check = PostCheck("skipped", detail="post-check skipped: pip did not succeed")
            detail = f"{detail}; {_left(before, after)}"
        elif after is None:
            check = PostCheck("skipped", detail="what pip installed cannot be read")
        else:
            check = confirm(self.plan, report, before, after)
        planned = {package.name for package in self.plan.packages}
        besides = set(changed(before, after)) - planned if after is not None else ()
        return replace(
            execution,
            exit_code=exit_code,
            post_check=check,
            unscanned_packages=len(besides),
            detail=detail,
        )

    def _run(self, requirements: Sequence[str]) -> tuple[int | None, str, bytes | None]:
        """How pip ended (None if it was stopped or did not start), in words, and its report."""
        try:
            completed, report = install_with_report(
                self.python,
                _ARGUMENTS,
                environ=self.environ,
                timeout_s=self.timeout_s,
                files={_REQUIREMENTS: "".join(f"{line}\n" for line in requirements)},
            )
        except InstallError as exc:
            return None, str(exc), None
        if completed.returncode == 0:
            return 0, "pip install finished", report
        reason = failure(completed)
        if _WRONG_DIGEST in reason:
            reason = "PyPI now has another file than the one that was scanned"
        return completed.returncode, f"pip install failed: {reason}", report

    def left_behind(self) -> str:
        root = self.python.root
        if root is None:
            return f"Remove these packages from {self.python.python} before you use it."
        return f"Do not use {root}: delete this environment and make a new one."

    def installed_notes(self, execution: InstallExecution) -> tuple[str, ...]:
        count = len(self.plan.packages)
        what = "1 package" if count == 1 else f"{count} packages"
        return (
            f"Installed {what} into {self.python.root or self.python.python}, only from the files "
            "that were scanned. Wheels have no install scripts, and pip could not build anything.",
        )


def read_installed_packages(folders: PackageFolders, python: PythonEnvironment) -> Installed:
    """What is installed. Raises ``InstallError`` if that cannot be read."""
    installed = _read(folders)
    if installed is None:
        raise InstallError(f"the packages of {python.python} cannot be read", "tool")
    return installed


def _read(folders: PackageFolders) -> Installed | None:
    try:
        return folders.read()
    except OSError:
        return None


def _left(before: Installed, after: Installed | None) -> str:
    """What an install that did not succeed has changed. pip stops at the first problem."""
    if after is None:
        return "what is installed now cannot be read"
    names = changed(before, after)
    return f"already changed: {named(names)}" if names else "nothing was changed"
