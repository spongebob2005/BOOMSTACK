"""Install a scanned plan with npm: exactly the files that were scanned, with scripts disabled.

``npm install`` takes them from the planned lockfile. ``npm ci`` does that too, but deletes all of
``node_modules`` first, and with it what need not change.
"""

from __future__ import annotations

import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import ClassVar

from ..models import InstallExecution
from .folders import MODULES
from .node_install import Confirmation, NodeInstaller, ProjectFile, requirement
from .node_project import MANIFEST
from .npm import (
    MAX_ANSWER_BYTES,
    NO_SHELL,
    environment_in,
    failure,
    install_arguments,
    safe_argv,
)
from .npm_check import Modules, confirm, left_out, look_at, would_be_kept
from .npm_plan import NpmPlan, read_plan
from .npm_resolve import read_project
from .plan import named
from .programs import run_captured

# What npm says if a file has another hash than the lockfile. Older versions only use the words.
_WRONG_HASH = (b"EINTEGRITY", b"integrity checksum failed")


@dataclass(frozen=True, slots=True)
class NpmInstaller(NodeInstaller[NpmPlan, Modules]):
    program: ClassVar[str] = "npm"

    @property
    def _files(self) -> tuple[ProjectFile, ...]:
        tree = self.plan.tree
        new = {tree.lockfile_name: tree.lockfile, MANIFEST: tree.manifest}
        return tuple(
            ProjectFile(name, tree.before.get(name), content, content)
            for name, content in new.items()
        )

    def _execution(self, home: Path | None) -> InstallExecution:
        npm = self.plan.tree.npm
        # Both files of the project are written already, and npm 10 and older would change them.
        arguments = install_arguments(self.registry, "--no-save")
        return InstallExecution(
            attempted=False,
            argv=tuple(safe_argv("npm" if home is None else str(npm.path), arguments)),
            requirements=tuple(requirement(package) for package in self.plan.install.packages),
            installer=self.plan.install.installer,
            npm_version=npm.version,
        )

    def _run(self, argv: Sequence[str], home: Path) -> subprocess.CompletedProcess[bytes]:
        return run_captured(
            list(argv),
            cwd=self.project,
            env=environment_in(self.project, self.plan.tree.npm, self.environ, home),
            timeout_s=self.timeout_s,
            max_bytes=MAX_ANSWER_BYTES,
        )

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

    def _look(self) -> Modules:
        return look_at(self.project, self.plan)

    def _hindrance(self, found: Modules) -> str | None:
        kept = would_be_kept(self.plan, found)
        if not kept:
            return None
        return (
            f"{MODULES} has folders for {named(kept)} that npm would keep without checking "
            f"them. Delete {MODULES} and run the command again"
        )

    def _is_still_the_plan(self) -> bool:
        tree = self.plan.tree
        return (
            read_project(self.project) == tree.before
            and read_plan(tree, self.spec, self.project, registry=self.registry) == self.plan
        )

    def _confirm(self, before: Modules, after: Modules) -> Confirmation:
        return confirm(self.project, self.plan, self.scans, before, after)

    def _changed_places(self, before: Modules, after: Modules) -> list[str]:
        # npm takes back what it did if it ends by itself.
        return [place for place in after.folders if after.folders[place] != before.folders[place]]

    def _left_out(self, found: Modules) -> list[str]:
        return left_out(self.plan, found)

    def left_behind(self) -> str:
        again = "npm ci" if self.plan.tree.lockfile_name in self.plan.tree.before else "npm install"
        return (
            f"Do not use what is in {MODULES} now: delete it, and install your packages again "
            f"with `{again} --ignore-scripts`."
        )
