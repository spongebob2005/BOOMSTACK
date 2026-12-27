"""Let npm work out what it would install, without installing it or changing the project.

Which versions fit together is for npm to decide: any other answer could differ from what npm does
later. With ``--package-lock-only`` it writes its answer into the lockfile and installs nothing. It
does so in a temporary folder that has the manifests and the lockfile of the project, and nothing
else of it.

* **Settings.** An ``.npmrc`` in the project or the home folder can send a scope to another server,
  whatever ``--registry`` says. npm sees neither of them, nor npm settings in the environment.
* **Other sources.** A package can name a repository, an archive or a folder for a dependency
  instead of a version. npm refuses to fetch those here, and git is set to a program that does not
  exist, for versions of npm without that setting. An address on the web cannot be refused in the
  same way, because npm takes packages that bundle others for one. It is only downloaded, and
  whoever reads the lockfile has to refuse it.
* **Package code.** Nothing is installed and install scripts are off, so none of it runs. Nor does
  code of the project, which could name a program for npm to start in its ``.npmrc``.

npm keeps what it downloads in its usual cache and checks it against the hashes in the lockfile.
"""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..ecosystems.errors import SpecError
from ..ecosystems.npm.spec import PackageSpec, parse_spec
from ..untrusted import parse_json
from .gate import InstallError
from .npm import (
    LOCKFILE,
    MANIFEST,
    MAX_ANSWER_BYTES,
    MAX_LOCKFILE_BYTES,
    QUESTION_TIMEOUT_S,
    SHRINKWRAP,
    Npm,
    environment_in,
    examine,
    failure,
    install_arguments,
    lockfile_name,
    own_environment,
    parse_lockfile,
    require_project,
    safe_argv,
)
from .programs import run_captured

_MAX_MANIFEST_BYTES = 16 * 1024 * 1024
# Of a project with workspaces. The largest public ones have about a thousand packages.
_MAX_MANIFESTS = 5_000
_MAX_FOLDERS = 100_000
_NOT_SEARCHED = frozenset({"node_modules", ".git"})

_DEPENDENCIES = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
_FOLDER_RE = re.compile(r"file:|[.~]{0,2}[/\\]|[A-Za-z]:[/\\]", re.IGNORECASE)
_REPOSITORY_SPEC_RE = re.compile(r"git[+:@]|ssh:|(?:github|gitlab|bitbucket|gist):", re.IGNORECASE)
_REMOTE_SPEC_RE = re.compile(r"https?://", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class ResolvedTree:
    """The files npm would write into the project. Nothing in them was checked."""

    before: Mapping[str, bytes]  # the files of the project that npm made its plan from
    manifest: bytes
    lockfile_name: str
    lockfile: bytes
    packages: Mapping[str, Any]  # by folder, from the lockfile
    npm: Npm  # that gave the answer


def resolve(
    spec: PackageSpec,
    project: Path,
    npm: Path,
    *,
    registry: str,
    environ: Mapping[str, str],
    timeout_s: int,
) -> ResolvedTree:
    """What ``npm install`` would make of ``project`` for ``spec``. The project stays as it is.

    Raises ``InstallError`` if npm finds no answer, or cannot be asked.
    """
    require_project(project)
    try:
        with tempfile.TemporaryDirectory(prefix="boomstack-", ignore_cleanup_errors=True) as name:
            home = Path(name)
            folder = home / "project"
            folder.mkdir()
            files = read_project(project)
            for place, content in files.items():
                (folder / place).parent.mkdir(parents=True, exist_ok=True)
                (folder / place).write_bytes(content)
            lockfile = SHRINKWRAP if SHRINKWRAP in files else LOCKFILE
            found = examine(npm, project, environ, home)
            _require_own_project(project, found, environ, home)
            env = own_environment(environ, project, home)
            _run_npm(npm, spec, registry, folder, env, timeout_s)
            manifest = _read(folder / MANIFEST, _MAX_MANIFEST_BYTES)
            raw = _read(folder / lockfile, MAX_LOCKFILE_BYTES)
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        raise InstallError(f"the project could not be prepared for npm: {reason}", "tool") from exc
    lock, reason = parse_lockfile(raw, lockfile)
    if lock is None:
        raise InstallError(
            f"npm {found.version} did not say what it would install: {reason}", "tool"
        )
    _reject_unsupported_dependencies(lock["packages"])
    return ResolvedTree(files, manifest, lockfile, raw, lock["packages"], found)


def _reject_unsupported_dependencies(packages: Mapping[str, Any]) -> None:
    """A package from the registry cannot bring in dependencies from somewhere else."""
    for place, entry in packages.items():
        if (
            "node_modules" not in place.lower().split("/")
            or not isinstance(entry, dict)
            or entry.get("link") is True
        ):
            continue
        for section in _DEPENDENCIES:
            dependencies = entry.get(section)
            if not isinstance(dependencies, dict):
                continue
            for source in dependencies.values():
                if not isinstance(source, str):
                    continue
                if _FOLDER_RE.match(source):
                    suffix = source.partition("?")[0].partition("#")[0].lower()
                    kind = "archive" if suffix.endswith((".tgz", ".tar", ".tar.gz")) else "folder"
                    raise InstallError(
                        f"a dependency would come from {'an' if kind == 'archive' else 'a'} "
                        f"{kind} on this computer",
                        "tool",
                    )
                if _REPOSITORY_SPEC_RE.match(source):
                    raise InstallError("a dependency would come from a source repository", "tool")
                if _REMOTE_SPEC_RE.match(source):
                    raise InstallError("a dependency would come from an address on the web", "tool")


def _require_own_project(project: Path, npm: Npm, environ: Mapping[str, str], home: Path) -> None:
    """npm treats a workspace as a part of the project around it, and changes that one."""
    project = project.resolve()
    around = next((folder for folder in project.parents if _has_workspaces(folder)), None)
    if around is None:
        return
    # Which folders are workspaces is a matter of patterns that only npm reads as npm does.
    try:
        answer = run_captured(
            safe_argv(str(npm.path), ["prefix"]),
            cwd=project,
            env=environment_in(project, npm, environ, home),
            timeout_s=QUESTION_TIMEOUT_S,
            max_bytes=MAX_ANSWER_BYTES,
        )
        if os.path.samefile(answer.stdout.decode("utf-8", "replace").strip(), project):
            return
    except (OSError, ValueError, subprocess.TimeoutExpired):
        pass
    raise InstallError(
        f"{project} is a workspace of {around}. Installing into a single workspace is not "
        "supported yet",
        "usage",
    )


def _has_workspaces(folder: Path) -> bool:
    try:
        manifest = parse_json(_read(folder / MANIFEST, _MAX_MANIFEST_BYTES))
    except (OSError, ValueError, InstallError):
        return False
    return isinstance(manifest, dict) and bool(manifest.get("workspaces"))


def read_project(project: Path) -> dict[str, bytes]:
    """What npm reads to plan an install, by path: the manifest, the lockfile and, if there can be
    workspaces, their manifests."""
    files = {MANIFEST: _read_own(project / MANIFEST, _MAX_MANIFEST_BYTES)}
    try:
        manifest = parse_json(files[MANIFEST])
    except ValueError as exc:
        raise InstallError(f"{MANIFEST} is not valid JSON", "usage") from exc
    if not isinstance(manifest, dict):
        raise InstallError(f"{MANIFEST} is not a JSON object", "usage")
    name = lockfile_name(project)
    if (project / name).is_symlink() or (project / name).is_file():
        files[name] = _read_own(project / name, MAX_LOCKFILE_BYTES)
    if _has_own_folders(manifest):
        # Without them npm would take the packages that only a workspace needs out of the lockfile.
        for path in _other_manifests(project):
            files[path.relative_to(project).as_posix()] = _read(path, _MAX_MANIFEST_BYTES)
    return files


def _read_own(path: Path, limit: int) -> bytes:
    """For a file that the install writes as well. In a project from a stranger a link could lead
    to any file of the person."""
    if path.is_symlink():
        raise InstallError(
            f"{path.name} is a link to another file, which is not supported", "usage"
        )
    return _read(path, limit)


def _has_own_folders(manifest: Mapping[str, Any]) -> bool:
    if manifest.get("workspaces"):
        return True
    sections = (manifest.get(section) for section in _DEPENDENCIES)
    return any(
        isinstance(wanted, str) and _FOLDER_RE.match(wanted.strip())
        for section in sections
        if isinstance(section, dict)
        for wanted in section.values()
    )


def _other_manifests(project: Path) -> Iterator[Path]:
    """Every ``package.json`` below the project that is not a part of an installed package.

    Which of them npm needs depends on patterns in the first one, so it gets all of them.
    """
    count = 0
    for visited, (parent, folders, files) in enumerate(os.walk(project)):
        if visited >= _MAX_FOLDERS or count > _MAX_MANIFESTS:
            raise InstallError("the project has too many folders to look for workspaces", "tool")
        folders[:] = [name for name in folders if name not in _NOT_SEARCHED]
        path = Path(parent, MANIFEST)
        if MANIFEST in files and path.parent != project:
            count += 1
            yield path


def _read(path: Path, limit: int) -> bytes:
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise InstallError(f"{path.name} is larger than {limit // (1024 * 1024)} MB", "tool")
    return raw


def _run_npm(
    npm: Path,
    spec: PackageSpec,
    registry: str,
    folder: Path,
    env: Mapping[str, str],
    timeout_s: int,
) -> None:
    try:
        checked = str(parse_spec(str(spec)))
    except SpecError as exc:
        raise InstallError(f"refusing to install an unexpected package: {exc}", "usage") from exc
    if checked.startswith("-"):  # npm would read it as an option
        raise InstallError(f"refusing to install an unexpected package name: {checked!r}", "usage")
    # Without the prefix npm looks for a project with workspaces in the folders above.
    what = (checked, "--save-exact", "--package-lock-only", "--prefix=.")
    arguments = install_arguments(registry, *what)
    try:
        completed = run_captured(
            safe_argv(str(npm), arguments),
            cwd=folder,
            env=env,
            timeout_s=timeout_s,
            max_bytes=MAX_ANSWER_BYTES,
        )
    except subprocess.TimeoutExpired as exc:
        raise InstallError(
            f"npm did not work out what {spec} needs within {timeout_s} seconds", "tool"
        ) from exc
    if completed.returncode != 0:
        raise InstallError(f"npm found no way to install {spec}: {failure(completed)}", "tool")
