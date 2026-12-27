"""Install a scanned plan with npm: exactly the files that were scanned, with scripts disabled.

npm downloads the files again, as BoomStack keeps none. It runs in the project and gets no package
to install, but the lockfile that it planned before. So it takes every version, address and hash
from there and refuses a file with another hash, whatever the registry says by then. (``npm ci``
does that too, but deletes all of ``node_modules`` first, and with it what need not change.)

The project gets that lockfile and the manifest for good only if the install succeeds and passes
its check. In every other case both files are put back as they were.
"""

from __future__ import annotations

import contextlib
import secrets
import shutil
import subprocess
import tempfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path

from ..acquisition.integrity import parse_sri
from ..config import ConfigError, validate_registry_url
from ..ecosystems.npm.spec import PackageSpec, is_exact_version, is_valid_name
from ..models import InstallExecution, PostCheck
from ..tree import PackageScan, unverified
from .gate import InstallError
from .npm import (
    MANIFEST,
    MAX_ANSWER_BYTES,
    NO_SHELL,
    environment_in,
    failure,
    safe_argv,
)
from .npm_check import Modules, confirm, left_out, look_at, would_be_kept
from .npm_plan import MODULES, NpmPlan, read_plan
from .npm_resolve import read_project
from .plan import PlannedPackage, named
from .programs import run_captured

# What npm says if a file has another hash than the lockfile. Older versions only use the words.
_WRONG_HASH = (b"EINTEGRITY", b"integrity checksum failed")


def requirement(package: PlannedPackage) -> str:
    """The file that npm is held to, or ``InstallError`` if it is not safe to name it."""
    if (
        not is_valid_name(package.name)
        or not is_exact_version(package.version)
        or not parse_sri(package.integrity)
    ):
        raise InstallError(f"refusing to install an unexpected package: {package!r}", "usage")
    return f"{package.name}@{package.version} {package.integrity}"


@dataclass(frozen=True, slots=True)
class NpmInstaller:
    """A scanned plan, and the project to install it into."""

    plan: NpmPlan
    scans: Sequence[PackageScan]  # of every package in the plan
    spec: PackageSpec  # that the plan was made for
    project: Path
    registry: str
    timeout_s: int
    environ: Mapping[str, str]
    say: Callable[[str], None]  # tells the person what goes on

    safeguard = "only the files that were scanned, with scripts disabled"

    @property
    def needed(self) -> bool:
        return bool(self.plan.install.packages or self._new_files)

    @property
    def _new_files(self) -> dict[str, bytes]:
        """The files of the project that the install changes."""
        tree = self.plan.tree
        files = {tree.lockfile_name: tree.lockfile, MANIFEST: tree.manifest}
        return {name: new for name, new in files.items() if tree.before.get(name) != new}

    @property
    def obstacle(self) -> str | None:
        if found := unverified(self.scans):
            names = named([f"{package.name}@{package.version}" for package in found])
            return f"the file that npm would install was not checked for {names}"
        if kept := would_be_kept(self.plan, look_at(self.project, self.plan)):
            return (
                f"{MODULES} has folders for {named(kept)} that npm would keep without checking "
                f"them. Delete {MODULES} and run the command again"
            )
        return None

    def planned(self) -> InstallExecution:
        return self._execution("npm", attempted=False, detail="dry run")

    def _execution(self, program: str, *, attempted: bool, detail: str) -> InstallExecution:
        try:
            registry = validate_registry_url(self.registry)
        except ConfigError as exc:
            raise InstallError(str(exc), "usage") from exc
        arguments = [
            "install",
            "--no-save",  # both files are written already; npm 10 and older would change them
            "--ignore-scripts",
            "--no-audit",
            "--no-fund",
            "--json",
            f"--registry={registry}/",
        ]
        return InstallExecution(
            attempted=attempted,
            argv=tuple(safe_argv(program, arguments)),
            requirements=tuple(requirement(package) for package in self.plan.install.packages),
            installer=self.plan.install.installer,
            npm_version=self.plan.tree.npm.version,
            detail=detail,
        )

    def install(self) -> InstallExecution:
        npm = self.plan.tree.npm
        execution = self._execution(str(npm.path), attempted=True, detail="")
        before = self._look_again()
        if count := len(self.plan.install.packages):
            self.say(f"Installing {count} {'package' if count == 1 else 'packages'} ...")
        try:
            exit_code, detail = self._write_and_run(execution.argv)
            after = look_at(self.project, self.plan)
            if exit_code == 0:
                check, unscanned = self._confirm(before, after)
            else:
                check = PostCheck("skipped", detail="post-check skipped: npm did not succeed")
                unscanned = 0
                detail = f"{detail}; {_left(self.plan, before, after)}"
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

    def _look_again(self) -> Modules:
        """What is in the project now. Scans take minutes, and the plan is for what was there."""
        plan = self.plan
        try:
            same = (
                read_project(self.project) == plan.tree.before
                and read_plan(plan.tree, self.spec, self.project, registry=self.registry) == plan
            )
        except (InstallError, OSError, ValueError):
            same = False
        found = look_at(self.project, plan)
        if not same or would_be_kept(plan, found):
            raise InstallError(
                "nothing was installed, because the project changed after npm had made its plan: "
                "run the command again",
                "tool",
            )
        return found

    def _write_and_run(self, argv: Sequence[str]) -> tuple[int | None, str]:
        """How npm ended (None if it was stopped or did not start), in words."""
        try:
            for name, content in self._new_files.items():
                _write(self.project / name, content)
        except OSError as exc:
            reason = exc.strerror or type(exc).__name__
            return None, f"the files of the project could not be written: {reason}"
        npm = self.plan.tree.npm
        try:
            with tempfile.TemporaryDirectory(
                prefix="boomstack-", ignore_cleanup_errors=True
            ) as home:
                completed = run_captured(
                    list(argv),
                    cwd=self.project,
                    env=environment_in(self.project, npm, self.environ, Path(home)),
                    timeout_s=self.timeout_s,
                    max_bytes=MAX_ANSWER_BYTES,
                )
        except subprocess.TimeoutExpired:
            return None, f"npm did not finish within {self.timeout_s} seconds and was stopped"
        except OSError as exc:
            return None, f"npm could not be started: {exc.strerror or type(exc).__name__}"
        if completed.returncode == 0:
            return 0, "npm install finished"
        return completed.returncode, f"npm install failed: {self._reason(completed)}"

    def _reason(self, completed: subprocess.CompletedProcess[bytes]) -> str:
        said = completed.stdout + completed.stderr
        if NO_SHELL.encode() in said:
            return (
                f"{self.plan.install.installer} tried to run the prepare script of a package that "
                "it only links to, although scripts are disabled, and was kept from it. npm 11 "
                "and newer do not try"
            )
        if any(words in said for words in _WRONG_HASH):
            return "the registry now has another file than the one that was scanned"
        return failure(completed)

    def _confirm(self, before: Modules, after: Modules) -> tuple[PostCheck, int]:
        found = confirm(self.plan, before, after)
        changed = [name for name, content in self._new_files.items() if self._read(name) != content]
        if not changed:
            return found.check, found.unscanned
        problem = f"{' and '.join(changed)} changed during the install"
        detail = f"{found.check.detail}; {problem}" if found.check.status == "failed" else problem
        return replace(found.check, status="failed", detail=detail), found.unscanned

    def _read(self, name: str) -> bytes | None:
        try:
            return (self.project / name).read_bytes()
        except OSError:
            return None

    def _put_back(self) -> list[str]:
        """Give the project its own files again. Returns what did not work, in words."""
        problems = []
        for name, written in self._new_files.items():
            old, now = self.plan.tree.before.get(name), self._read(name)
            if now == old:
                continue
            if now != written:
                problems.append(f"{name} was changed by something else and stays as it is")
                continue
            try:
                if old is None:
                    (self.project / name).unlink()
                else:
                    _write(self.project / name, old)
            except OSError as exc:
                reason = exc.strerror or type(exc).__name__
                problems.append(f"{name} could not be put back: {reason}")
        return problems

    def left_behind(self) -> str:
        again = "npm ci" if self.plan.tree.lockfile_name in self.plan.tree.before else "npm install"
        return (
            f"Do not use what is in {MODULES} now: delete it, and install your packages again "
            f"with `{again} --ignore-scripts`."
        )

    def installed_notes(self, execution: InstallExecution) -> tuple[str, ...]:
        count = len(self.plan.install.packages)
        if not count:
            return (f"No package had to be installed: {' and '.join(self._new_files)} changed.",)
        what = "1 package" if count == 1 else f"{count} packages"
        notes = [
            f"Installed {what}, only from the files that were scanned and with install scripts "
            "disabled."
        ]
        if missing := left_out(self.plan, look_at(self.project, self.plan)):
            notes.append(
                f"npm left out the optional {named(missing)}, for example because this system "
                "is not one that they support."
            )
        return tuple(notes)


def _left(plan: NpmPlan, before: Modules, after: Modules) -> str:
    """What an install that did not succeed has changed. npm takes it back if it ends by itself."""
    places = [place for place in after.folders if after.folders[place] != before.folders[place]]
    if not places:
        return "no package has changed"
    return f"{named(places)} changed: delete {MODULES} and install your packages again"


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
