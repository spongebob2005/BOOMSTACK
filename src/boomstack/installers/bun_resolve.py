"""Let Bun work out what it would install, without installing it or changing the project.

With ``--lockfile-only`` Bun writes its answer into ``bun.lock`` and installs nothing. It does so
in a temporary folder that has the manifests and the lockfile of the project, and nothing else of
it. So the settings of the project, its ``bunfig.toml``, ``.npmrc`` and ``.env``, take no part.

A project without a ``bun.lock`` can have the lockfile of another package manager. Bun takes the
versions from there, as it would in the project itself.

A package can name a repository, an archive or a folder for a dependency instead of a version. Bun
finds no git to fetch the first with. Archives from an address are only downloaded, and whoever
reads the lockfile has to refuse them.
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..ecosystems.errors import SpecError
from ..ecosystems.npm.spec import PackageSpec, parse_spec
from ..untrusted import parse_json
from .bun import (
    LOCKFILE,
    MAX_ANSWER_BYTES,
    OLD_LOCKFILE,
    QUESTION_TIMEOUT_S,
    Bun,
    examine,
    failure,
    own_environment,
    shared_arguments,
)
from .bun_lock import BunLock, parse_bun_lock
from .gate import InstallError
from .node_project import (
    MANIFEST,
    MAX_MANIFEST_BYTES,
    has_own_folders,
    other_manifests,
    patches_refused,
    read_file,
    read_own,
    require_project,
    workspace_root,
)
from .programs import run_captured

_MAX_LOCKFILE_BYTES = 64 * 1024 * 1024
# Bun takes over the first of them that a project has.
_LOCKFILES_OF_OTHERS = ("package-lock.json", "yarn.lock", "pnpm-lock.yaml")
_PNPM_WORKSPACES = "pnpm-workspace.yaml"
_NEW_LOCKFILE = "bun install --save-text-lockfile --lockfile-only --ignore-scripts"
# Bun goes on without a lockfile that it cannot read, and so without the versions in it.
_IGNORED = b"Ignoring lockfile"


@dataclass(frozen=True, slots=True)
class ResolvedTree:
    """The files Bun would write into the project. Where packages come from was not checked."""

    before: Mapping[str, bytes]  # the files of the project that Bun made its plan from
    manifest: bytes
    lockfile: bytes
    lock: BunLock  # the same, read
    bun: Bun  # that gave the answer


def resolve(
    spec: PackageSpec,
    project: Path,
    bun: Path,
    *,
    registry: str,
    environ: Mapping[str, str],
    timeout_s: int,
) -> ResolvedTree:
    """What ``bun add`` would make of ``project`` for ``spec``. The project stays as it is.

    Raises ``InstallError`` if Bun finds no answer, or cannot be asked.
    """
    require_project(project)
    try:
        with tempfile.TemporaryDirectory(prefix="boomstack-", ignore_cleanup_errors=True) as name:
            home = Path(name)
            files = read_project(project)
            found = examine(bun, environ, home)
            env = own_environment(environ, home)
            _require_own_project(project, found, env, home)
            folder = home / "project"
            for place, content in files.items():
                (folder / place).parent.mkdir(parents=True, exist_ok=True)
                (folder / place).write_bytes(content)
            # Bun looks for a project with workspaces in all folders above, and ends with the first.
            _write_root(home, ["none"])
            _run_bun(found, spec, registry, folder, env, home, timeout_s)
            manifest = read_file(folder / MANIFEST, MAX_MANIFEST_BYTES)
            lockfile = read_file(folder / LOCKFILE, _MAX_LOCKFILE_BYTES)
            changed = [
                place
                for place, content in files.items()
                if place not in (MANIFEST, LOCKFILE) and (folder / place).read_bytes() != content
            ]
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        raise InstallError(f"the project could not be prepared for Bun: {reason}", "tool") from exc
    if changed:
        raise InstallError(f"Bun would also change {changed[0]}, which is not supported", "tool")
    try:
        lock = parse_bun_lock(lockfile)
    except ValueError as exc:
        raise InstallError(
            f"Bun {found.version} did not say what it would install: {LOCKFILE}: {exc}", "tool"
        ) from exc
    try:
        parse_json(manifest)
    except ValueError as exc:
        # Older versions write some characters in a way that JSON does not have.
        raise InstallError(
            f"Bun {found.version} would make a {MANIFEST} that is not valid JSON of the one in "
            "this project",
            "tool",
        ) from exc
    if lock.patched:
        raise patches_refused()
    return ResolvedTree(files, manifest, lockfile, lock, found)


def read_project(project: Path) -> dict[str, bytes]:
    """What Bun reads to plan an install, by path: the manifest, a lockfile and, if there can be
    workspaces, their manifests."""
    files = {MANIFEST: read_own(project / MANIFEST, MAX_MANIFEST_BYTES)}
    try:
        manifest = parse_json(files[MANIFEST])
    except ValueError as exc:
        raise InstallError(f"{MANIFEST} is not valid JSON", "usage") from exc
    if not isinstance(manifest, dict):
        raise InstallError(f"{MANIFEST} is not a JSON object", "usage")
    if manifest.get("patchedDependencies"):
        raise patches_refused()
    files |= _read_lockfile(project)
    if has_own_folders(manifest):
        for path in other_manifests(project):
            files[path.relative_to(project).as_posix()] = read_file(path, MAX_MANIFEST_BYTES)
    return files


def _read_lockfile(project: Path) -> dict[str, bytes]:
    if _is_there(project / LOCKFILE):
        return {LOCKFILE: read_own(project / LOCKFILE, _MAX_LOCKFILE_BYTES)}
    if _is_there(project / OLD_LOCKFILE):
        raise InstallError(
            f"{OLD_LOCKFILE} is not supported. `{_NEW_LOCKFILE}` makes a {LOCKFILE} of it", "usage"
        )
    for name in _LOCKFILES_OF_OTHERS:
        if _is_there(project / name):
            if name.startswith("pnpm") and _is_there(project / _PNPM_WORKSPACES):
                # Bun would rewrite the manifest with what is in there.
                raise InstallError(
                    f"{_PNPM_WORKSPACES} is not supported. `{_NEW_LOCKFILE}` turns the project "
                    "into one for Bun",
                    "usage",
                )
            return {name: read_own(project / name, _MAX_LOCKFILE_BYTES)}
    return {}


def _is_there(path: Path) -> bool:
    return path.is_symlink() or path.is_file()


def _write_root(folder: Path, workspaces: Any) -> None:
    content = json.dumps({"name": "around", "workspaces": workspaces})
    (folder / MANIFEST).write_text(content, encoding="utf-8")


def _require_own_project(project: Path, bun: Bun, env: Mapping[str, str], home: Path) -> None:
    """Bun treats a workspace as a part of the project around it, and changes that one."""
    project = project.resolve()
    around = workspace_root(project)
    if around is None:
        return
    # Which folders are workspaces is a matter of patterns that only Bun reads as Bun does. It is
    # asked in empty folders of the same names, as it would read the settings in the real ones.
    copy = home / "around"
    inner = copy / project.relative_to(around)
    try:
        inner.mkdir(parents=True)
        (inner / MANIFEST).write_text('{"name": "inner"}', encoding="utf-8")
        manifest = parse_json(read_file(around / MANIFEST, MAX_MANIFEST_BYTES))
        _write_root(copy, manifest["workspaces"])
        answer = run_captured(
            [str(bun.path), "pm", "bin"],
            cwd=inner,
            env=env,
            timeout_s=QUESTION_TIMEOUT_S,
            max_bytes=MAX_ANSWER_BYTES,
        )
        # It names the folder for programs, which is two levels down.
        found = Path(answer.stdout.decode("utf-8", "replace").strip()).parents[1]
        if os.path.samefile(found, inner):
            return
    except (OSError, ValueError, IndexError, subprocess.TimeoutExpired):
        pass
    raise InstallError(
        f"{project} is a workspace of {around}. Installing into a single workspace is not "
        "supported yet",
        "usage",
    )


def _run_bun(
    bun: Bun,
    spec: PackageSpec,
    registry: str,
    folder: Path,
    env: Mapping[str, str],
    home: Path,
    timeout_s: int,
) -> None:
    try:
        checked = str(parse_spec(str(spec)))
    except SpecError as exc:
        raise InstallError(f"refusing to install an unexpected package: {exc}", "usage") from exc
    if checked.startswith("-"):  # Bun would read it as an option
        raise InstallError(f"refusing to install an unexpected package name: {checked!r}", "usage")
    options = shared_arguments(registry, home)
    try:
        completed = run_captured(
            [str(bun.path), "add", checked, "--exact", "--lockfile-only", *options],
            cwd=folder,
            env=env,
            timeout_s=timeout_s,
            max_bytes=MAX_ANSWER_BYTES,
        )
    except subprocess.TimeoutExpired as exc:
        raise InstallError(
            f"Bun did not work out what {spec} needs within {timeout_s} seconds", "tool"
        ) from exc
    if completed.returncode != 0:
        raise InstallError(f"Bun found no way to install {spec}: {failure(completed)}", "tool")
    if _IGNORED in completed.stderr:
        raise InstallError(f"Bun cannot read the {LOCKFILE} of the project", "usage")
