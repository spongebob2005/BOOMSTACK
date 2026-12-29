"""Install a scanned plan with npm or Bun, which both take their orders from a lockfile.

They download the files again, as BoomStack keeps none. They run in the project and get no package
to install, but the lockfile that they planned before. So they take every version, address and hash
from there and refuse a file with another hash, whatever the registry says by then.

The project gets that lockfile and the manifest for good only if the install succeeds and passes
its check. In every other case both files are put back as they were.
"""

from __future__ import annotations

import contextlib
import secrets
import shutil
import subprocess
import tempfile
from abc import ABC, abstractmethod
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import ClassVar, Generic, Protocol, TypeVar

from ..acquisition.integrity import parse_sri
from ..ecosystems.npm.spec import PackageSpec, is_exact_version, is_valid_name
from ..models import InstallExecution, PostCheck
from ..tree import PackageScan, unverified
from .folders import MODULES
from .gate import InstallError
from .plan import InstallPlan, PlannedPackage, named


class NodePlan(Protocol):
    @property
    def install(self) -> InstallPlan: ...


PlanT = TypeVar("PlanT", bound=NodePlan)
ModulesT = TypeVar("ModulesT")  # what is in ``node_modules`` at one moment


def requirement(package: PlannedPackage) -> str:
    """The file that the install is held to, or ``InstallError`` if it is not safe to name it."""
    if (
        not is_valid_name(package.name)
        or not is_exact_version(package.version)
        or not parse_sri(package.integrity)
    ):
        raise InstallError(f"refusing to install an unexpected package: {package!r}", "usage")
    return f"{package.name}@{package.version} {package.integrity}"


@dataclass(frozen=True, slots=True)
class Confirmation:
    check: PostCheck
    unscanned: int  # packages that were added or changed, but are not in the plan


@dataclass(frozen=True, slots=True)
class ProjectFile:
    """A file of the project that the install changes."""

    name: str
    before: bytes | None  # None if there was none
    during: bytes  # what the package manager reads
    after: bytes  # what stays if all goes well


@dataclass(frozen=True, slots=True)
class NodeInstaller(ABC, Generic[PlanT, ModulesT]):
    """A scanned plan, and the project to install it into.

    What npm and Bun do in their own way is in the methods without a body.
    """

    plan: PlanT
    scans: Sequence[PackageScan]  # of every package in the plan
    spec: PackageSpec  # that the plan was made for
    project: Path
    registry: str
    timeout_s: int
    environ: Mapping[str, str]
    say: Callable[[str], None]  # tells the person what goes on

    program: ClassVar[str]
    safeguard: ClassVar[str] = "only the files that were scanned, with scripts disabled"

    @property
    @abstractmethod
    def _files(self) -> tuple[ProjectFile, ...]: ...

    @abstractmethod
    def _execution(self, home: Path | None) -> InstallExecution:
        """What an install runs, not attempted yet. ``home`` is None if it will not be."""

    @abstractmethod
    def _run(self, argv: Sequence[str], home: Path) -> subprocess.CompletedProcess[bytes]:
        """Run the package manager. ``home`` is a folder that nothing else uses."""

    @abstractmethod
    def _reason(self, completed: subprocess.CompletedProcess[bytes]) -> str:
        """Why it failed."""

    @abstractmethod
    def _look(self) -> ModulesT: ...

    @abstractmethod
    def _hindrance(self, found: ModulesT) -> str | None:
        """What in ``node_modules`` keeps this plan from being installed and checked."""

    @abstractmethod
    def _is_still_the_plan(self) -> bool:
        """Whether the project would get the same plan again."""

    @abstractmethod
    def _confirm(self, before: ModulesT, after: ModulesT) -> Confirmation:
        """Whether what is there now is what was planned, and nothing else changed."""

    @abstractmethod
    def _changed_places(self, before: ModulesT, after: ModulesT) -> list[str]: ...

    @abstractmethod
    def _left_out(self, found: ModulesT) -> list[str]:
        """The packages that the package manager did not install, and need not have."""

    @abstractmethod
    def left_behind(self) -> str: ...

    @property
    def needed(self) -> bool:
        return bool(self.plan.install.packages or self._new_names())

    def _new_names(self) -> list[str]:
        return [file.name for file in self._files if file.before != file.after]

    @property
    def obstacle(self) -> str | None:
        if found := unverified(self.scans):
            names = named([f"{package.name}@{package.version}" for package in found])
            return f"the file that {self.program} would install was not checked for {names}"
        return self._hindrance(self._look())

    def planned(self) -> InstallExecution:
        return replace(self._execution(None), detail="dry run")

    def install(self) -> InstallExecution:
        with _own_folder() as home:
            return self._install_from(home)

    def _install_from(self, home: Path) -> InstallExecution:
        execution = replace(self._execution(home), attempted=True)
        before = self._look_again()
        if count := len(self.plan.install.packages):
            self.say(f"Installing {count} {'package' if count == 1 else 'packages'} ...")
        try:
            exit_code, detail = self._write_and_run(execution.argv, home)
            after = self._look()
            if exit_code == 0:
                check, unscanned = self._check(before, after)
            else:
                check = PostCheck(
                    "skipped", detail=f"post-check skipped: {self.program} did not succeed"
                )
                unscanned = 0
                detail = f"{detail}; {self._left(before, after)}"
            if check.status == "passed":
                check = self._settle(check)
        except BaseException:
            for problem in self._put_back():
                self.say(problem)
            raise
        problems = [] if check.status == "passed" else self._put_back()
        if problems and exit_code == 0:
            check = replace(check, detail="; ".join([check.detail, *problems]))
        elif problems:
            detail = "; ".join([detail, *problems])
        return replace(
            execution,
            exit_code=exit_code,
            post_check=check,
            unscanned_packages=unscanned,
            detail=detail,
        )

    def _look_again(self) -> ModulesT:
        """What is in the project now. Scans take minutes, and the plan is for what was there."""
        try:
            same = self._is_still_the_plan()
        except (InstallError, OSError, ValueError):
            same = False
        found = self._look()
        if not same or self._hindrance(found):
            raise InstallError(
                f"nothing was installed, because the project changed after {self.program} had "
                "made its plan: run the command again",
                "tool",
            )
        return found

    def _write_and_run(self, argv: Sequence[str], home: Path) -> tuple[int | None, str]:
        """How the install ended (None if it was stopped or did not start), in words."""
        try:
            for file in self._files:
                if file.during != file.before:
                    _write(self.project / file.name, file.during)
        except OSError as exc:
            reason = exc.strerror or type(exc).__name__
            return None, f"the files of the project could not be written: {reason}"
        try:
            completed = self._run(argv, home)
        except subprocess.TimeoutExpired:
            stopped = f"did not finish within {self.timeout_s} seconds and was stopped"
            return None, f"{self.program} {stopped}"
        except OSError as exc:
            reason = exc.strerror or type(exc).__name__
            return None, f"{self.program} could not be started: {reason}"
        command = f"{self.program} install"
        if completed.returncode == 0:
            return 0, f"{command} finished"
        return completed.returncode, f"{command} failed: {self._reason(completed)}"

    def _check(self, before: ModulesT, after: ModulesT) -> tuple[PostCheck, int]:
        found = self._confirm(before, after)
        changed = [file.name for file in self._files if self._read(file.name) != file.during]
        if not changed:
            return found.check, found.unscanned
        problem = f"{' and '.join(changed)} changed during the install"
        detail = f"{found.check.detail}; {problem}" if found.check.status == "failed" else problem
        return replace(found.check, status="failed", detail=detail), found.unscanned

    def _settle(self, check: PostCheck) -> PostCheck:
        """Give the files the content that stays."""
        for file in self._files:
            if file.after != file.during:
                try:
                    _write(self.project / file.name, file.after)
                except OSError as exc:
                    reason = exc.strerror or type(exc).__name__
                    problem = f"{file.name} could not be written: {reason}"
                    return replace(check, status="failed", detail=problem)
        return check

    def _left(self, before: ModulesT, after: ModulesT) -> str:
        """What an install that did not succeed has changed."""
        places = self._changed_places(before, after)
        if not places:
            return "no package has changed"
        return f"{named(places)} changed: delete {MODULES} and install your packages again"

    def _read(self, name: str) -> bytes | None:
        try:
            return (self.project / name).read_bytes()
        except OSError:
            return None

    def _put_back(self) -> list[str]:
        """Give the project its own files again. Returns what did not work, in words."""
        problems = []
        for file in self._files:
            now = self._read(file.name)
            if now == file.before:
                continue
            if now not in (file.during, file.after):
                problems.append(f"{file.name} was changed by something else and stays as it is")
                continue
            try:
                if file.before is None:
                    (self.project / file.name).unlink()
                else:
                    _write(self.project / file.name, file.before)
            except OSError as exc:
                reason = exc.strerror or type(exc).__name__
                problems.append(f"{file.name} could not be put back: {reason}")
        return problems

    def installed_notes(self, execution: InstallExecution) -> tuple[str, ...]:
        count = len(self.plan.install.packages)
        if not count:
            return (f"No package had to be installed: {' and '.join(self._new_names())} changed.",)
        what = "1 package" if count == 1 else f"{count} packages"
        notes = [
            f"Installed {what}, only from the files that were scanned and with install scripts "
            "disabled."
        ]
        if missing := self._left_out(self._look()):
            notes.append(
                f"{self.program} left out {named(missing)}, which the other packages can do "
                "without."
            )
        return tuple(notes)


def summary(program: str, count: int, missing: Sequence[str]) -> str:
    """What the check says about ``count`` planned packages if there is nothing wrong, although
    those in ``missing`` are not there."""
    if not count:
        return "no package has changed"
    what = "1 package is" if count == 1 else f"all {count} packages are"
    if missing:
        what = (
            f"{program} left out {named(missing)}, which the others can do without; "
            "all other packages are"
        )
    return f"{what} in place, and no other package has changed"


@contextlib.contextmanager
def _own_folder() -> Iterator[Path]:
    """A folder that nothing else uses, for as long as the install takes."""
    try:
        folder = tempfile.TemporaryDirectory(prefix="boomstack-", ignore_cleanup_errors=True)
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        message = f"nothing was installed, because no temporary folder could be made: {reason}"
        raise InstallError(message, "tool") from exc
    with folder as name:
        yield Path(name)


def _write(path: Path, content: bytes) -> None:
    """Replace the whole file at once, so that it is never there by half."""
    new = path.with_name(f".{path.name}-{secrets.token_hex(8)}")
    try:
        with new.open("xb") as stream:
            stream.write(content)
        if path.exists():
            shutil.copymode(path, new)
        new.replace(path)
    except BaseException:
        with contextlib.suppress(OSError):
            new.unlink()
        raise
