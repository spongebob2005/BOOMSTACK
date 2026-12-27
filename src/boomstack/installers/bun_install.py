"""Install a scanned plan with Bun: exactly the files that were scanned, with scripts disabled.

Bun reads the settings of the project that it runs in, and unlike npm it cannot be told to use other
values for all of them. What they could change, and why they do not:

* ``bunfig.toml`` could have code of the project run, or name another registry. It is not read, as
  ``--config`` names an empty file in its place.
* ``.npmrc`` can name another registry for packages of one scope. Bun only asks it for packages of
  which the lockfile has no address, which it leaves out for the usual one. So Bun gets a lockfile
  with all addresses, and the project gets the planned one, without them, when all is done.
* ``.env`` can turn off the check of the hashes, or name a proxy. It is not read, as
  ``--no-env-file`` says. Versions that ignore this option do not know the first setting either, and
  the second only counts if the environment does not have it.

What else is in there can make the install fail, but it cannot change what is installed. The
result is checked in any case.
"""

from __future__ import annotations

import functools
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import ClassVar

from ..models import InstallExecution
from ..tree import PackageScan
from ..untrusted import parse_json
from .bun import LOCKFILE, MAX_ANSWER_BYTES, failure, own_environment, shared_arguments
from .bun_check import Modules, confirm, in_the_way, is_in_every_place, left_out, look_at
from .bun_lock import with_addresses
from .bun_plan import BunPlan, read_plan, usual_address
from .bun_resolve import read_project
from .folders import MODULES
from .node_install import Confirmation, NodeInstaller, ProjectFile, requirement
from .node_project import MANIFEST, table
from .plan import named
from .programs import run_captured

_WRONG_HASH = b"Integrity check failed"


def trusted_with_scripts(plan: BunPlan, scans: Sequence[PackageScan]) -> list[str]:
    """The scanned packages with install scripts that a usual ``bun install`` can run.

    Bun has a list of names that it trusts, and a project can have its own one in the place of it.
    What counts is the name of a package in some versions, and in others that of its alias.
    """
    listed = table(parse_json(plan.tree.manifest)).get("trustedDependencies")
    # Older versions use their own list as well if that of the project is empty.
    trusted = frozenset(map(str, listed)) if listed and isinstance(listed, list) else None
    trusted = trusted or plan.tree.bun.trusted
    aliases: dict[tuple[str, str], set[str]] = {}
    for key, package in plan.tree.lock.packages.items():
        aliases.setdefault((package.name, package.source), {package.name}).add(key[-1])
    found = []
    for scan in scans:
        package = scan.package
        values = table((scan.report.get("features") or {}).get("values"))
        names = aliases.get((package.name, package.version), {package.name})
        if (values.get("hasInstallScript") or values.get("hasImplicitInstallScript")) and (
            trusted is None or trusted & names
        ):
            found.append(f"{package.name}@{package.version}")
    return found


@dataclass(frozen=True, slots=True)
class BunInstaller(NodeInstaller[BunPlan, Modules]):
    program: ClassVar[str] = "Bun"

    @property
    def _files(self) -> tuple[ProjectFile, ...]:
        tree = self.plan.tree
        address = functools.partial(usual_address, registry=self.registry)
        complete = with_addresses(tree.lockfile, address)
        return (
            ProjectFile(LOCKFILE, tree.before.get(LOCKFILE), complete, tree.lockfile),
            ProjectFile(MANIFEST, tree.before.get(MANIFEST), tree.manifest, tree.manifest),
        )

    def _execution(self, home: Path | None) -> InstallExecution:
        arguments = [
            "install",
            "--frozen-lockfile",
            *shared_arguments(self.registry, home),
            "--no-env-file",
            f"--linker={'isolated' if self.plan.isolated else 'hoisted'}",
        ]
        bun = "bun" if home is None else str(self.plan.tree.bun.path)
        return InstallExecution(
            attempted=False,
            argv=(bun, *arguments),
            requirements=tuple(requirement(package) for package in self.plan.install.packages),
            installer=self.plan.install.installer,
        )

    def _run(self, argv: Sequence[str], home: Path) -> subprocess.CompletedProcess[bytes]:
        completed = self._run_once(argv, home)
        if completed.returncode == 0 and not is_in_every_place(
            self.project, self.plan, self._look()
        ):
            # Bun can forget packages that lie in the folder of one that it replaces. It ends as
            # if all was well, and installs them when it runs again. There are other reasons for a
            # folder to be missing, and then this changes nothing.
            completed = self._run_once(argv, home)
        return completed

    def _run_once(self, argv: Sequence[str], home: Path) -> subprocess.CompletedProcess[bytes]:
        return run_captured(
            list(argv),
            cwd=self.project,
            env=own_environment(self.environ, home),
            timeout_s=self.timeout_s,
            max_bytes=MAX_ANSWER_BYTES,
        )

    def _reason(self, completed: subprocess.CompletedProcess[bytes]) -> str:
        if _WRONG_HASH in completed.stderr:
            return "the registry now has another file than the one that was scanned"
        return failure(completed)

    def _look(self) -> Modules:
        return look_at(self.project, self.plan)

    def _hindrance(self, found: Modules) -> str | None:
        return in_the_way(self.project, self.plan, self.scans, found)

    def _is_still_the_plan(self) -> bool:
        tree = self.plan.tree
        return (
            read_project(self.project) == tree.before
            and read_plan(tree, self.spec, self.project, registry=self.registry) == self.plan
        )

    def _confirm(self, before: Modules, after: Modules) -> Confirmation:
        return confirm(self.project, self.plan, self.scans, before, after)

    def _changed_places(self, before: Modules, after: Modules) -> list[str]:
        then, now = before.folders | before.links, after.folders | after.links
        return sorted(place for place in {*then, *now} if then.get(place) != now.get(place))

    def _left_out(self, found: Modules) -> list[str]:
        return left_out(self.project, self.plan, found)

    def installed_notes(self, execution: InstallExecution) -> tuple[str, ...]:
        notes = NodeInstaller.installed_notes(self, execution)
        if names := trusted_with_scripts(self.plan, self.scans):
            notes += (
                f"Bun can run the install scripts of {named(names)} when it installs them again, "
                "for example in another copy of the project. With --ignore-scripts it does not.",
            )
        return notes

    def left_behind(self) -> str:
        return (
            f"Do not use what is in {MODULES} now: delete it, and install your packages again "
            "with `bun install --ignore-scripts`."
        )
