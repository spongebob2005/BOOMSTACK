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
* **Package code.** Nothing is installed and install scripts are off, so none of it runs.

npm keeps what it downloads in its usual cache and checks it against the hashes in the lockfile.
"""

from __future__ import annotations

import json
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
    MANIFEST,
    MAX_LOCKFILE_BYTES,
    install_arguments,
    lockfile_name,
    npm_environment,
    npm_version,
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
_MAX_OUTPUT_BYTES = 1024 * 1024
_QUESTION_TIMEOUT_S = 30
_MAX_REASON = 300

_SETTING_PREFIX = "npm_config_"
_SETTINGS = {
    "ignore_scripts": "true",  # on the command line as well
    "allow_git": "none",
    "allow_file": "none",
    "allow_directory": "root",  # the workspaces of the project
    "allow_remote": "all",  # npm 12 refuses them by default, packages that bundle others included
}
_DEPENDENCIES = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
_FOLDER_RE = re.compile(r"file:|[.~]{0,2}[/\\]|[A-Za-z]:[/\\]", re.IGNORECASE)
_NOT_ALLOWED = {
    "EALLOWGIT": "a source repository",
    "EALLOWREMOTE": "an address on the web",
    "EALLOWFILE": "an archive on this computer",
    "EALLOWDIRECTORY": "a folder on this computer",
}
_ERROR_LINE_RE = re.compile(r"npm (?:ERR!|error) (?!code |errno |syscall |A complete log)(.*\S)")


@dataclass(frozen=True, slots=True)
class Platform:
    """As Node.js calls them: ``win32`` and ``x64``."""

    os: str
    cpu: str


@dataclass(frozen=True, slots=True)
class ResolvedTree:
    """The files npm would write into the project. Nothing in them was checked."""

    manifest: bytes
    lockfile_name: str
    lockfile: bytes
    packages: Mapping[str, Any]  # by folder, from the lockfile
    npm_version: str
    platform: Platform | None  # that npm installs for; None if unknown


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
    _require_own_project(project, npm, environ)
    try:
        with tempfile.TemporaryDirectory(prefix="boomstack-", ignore_cleanup_errors=True) as name:
            home = Path(name)
            folder = home / "project"
            folder.mkdir()
            lockfile = _copy_project(project, folder)
            env = _environment(environ, project, home)
            version = npm_version(npm, folder, env)
            if version is None:
                raise InstallError("npm could not be started", "tool")
            _run_npm(npm, spec, registry, folder, env, timeout_s)
            manifest = _read(folder / MANIFEST, _MAX_MANIFEST_BYTES)
            raw = _read(folder / lockfile, MAX_LOCKFILE_BYTES)
            platform = _platform(npm, folder, env)
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        raise InstallError(f"the project could not be prepared for npm: {reason}", "tool") from exc
    lock, reason = parse_lockfile(raw, lockfile)
    if lock is None:
        raise InstallError(f"npm {version} did not say what it would install: {reason}", "tool")
    return ResolvedTree(manifest, lockfile, raw, lock["packages"], version, platform)


def _require_own_project(project: Path, npm: Path, environ: Mapping[str, str]) -> None:
    """npm treats a workspace as a part of the project around it, and changes that one."""
    project = project.resolve()
    around = next((folder for folder in project.parents if _has_workspaces(folder)), None)
    if around is None:
        return
    # Which folders are workspaces is a matter of patterns that only npm reads as npm does.
    argv = safe_argv(str(npm), ["prefix"])
    try:
        answer = run_captured(
            argv,
            cwd=project,
            env=npm_environment(environ, project),
            timeout_s=_QUESTION_TIMEOUT_S,
            max_bytes=_MAX_OUTPUT_BYTES,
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


def _copy_project(project: Path, folder: Path) -> str:
    """Copy what npm reads to plan an install; returns the name of the lockfile."""
    raw = _read(project / MANIFEST, _MAX_MANIFEST_BYTES)
    try:
        manifest = parse_json(raw)
    except ValueError as exc:
        raise InstallError(f"{MANIFEST} is not valid JSON", "usage") from exc
    if not isinstance(manifest, dict):
        raise InstallError(f"{MANIFEST} is not a JSON object", "usage")
    (folder / MANIFEST).write_bytes(raw)
    name = lockfile_name(project)
    if (project / name).is_file():
        (folder / name).write_bytes(_read(project / name, MAX_LOCKFILE_BYTES))
    if _has_own_folders(manifest):
        # Without them npm would take the packages that only a workspace needs out of the lockfile.
        for path in _other_manifests(project):
            copy = folder / path.relative_to(project)
            copy.parent.mkdir(parents=True, exist_ok=True)
            copy.write_bytes(_read(path, _MAX_MANIFEST_BYTES))
    return name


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


def _environment(environ: Mapping[str, str], project: Path, home: Path) -> dict[str, str]:
    """``home`` is a folder that nothing else uses; the files named here are not in it."""
    env = {
        name: value
        for name, value in npm_environment(environ, project).items()
        if not name.lower().startswith(_SETTING_PREFIX)
    }
    settings = {
        **_SETTINGS,
        "userconfig": str(home / "no-user-settings"),
        "globalconfig": str(home / "no-global-settings"),
        "git": str(home / "no-git"),
    }
    return env | {f"{_SETTING_PREFIX}{name}": value for name, value in settings.items()}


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
    arguments = [
        *install_arguments(checked, registry),
        "--package-lock-only",
        "--json",
        # Without it npm looks for a project with workspaces in the folders above.
        "--prefix=.",
    ]
    try:
        completed = run_captured(
            safe_argv(str(npm), arguments),
            cwd=folder,
            env=env,
            timeout_s=timeout_s,
            max_bytes=_MAX_OUTPUT_BYTES,
        )
    except subprocess.TimeoutExpired as exc:
        raise InstallError(
            f"npm did not work out what {spec} needs within {timeout_s} seconds", "tool"
        ) from exc
    if completed.returncode != 0:
        raise InstallError(f"npm found no way to install {spec}: {_failure(completed)}", "tool")


def _failure(completed: subprocess.CompletedProcess[bytes]) -> str:
    """Why npm failed, in its own words. They can quote the registry, so they are untrusted."""
    try:
        error = parse_json(completed.stdout)["error"]
        code, reason = str(error["code"]), str(error["summary"])
        if code in _NOT_ALLOWED:
            reason = f"a dependency would come from {_NOT_ALLOWED[code]}. {error['detail']}"
    except (ValueError, KeyError, TypeError):  # npm 8 and older say it in words only
        lines = _ERROR_LINE_RE.finditer(completed.stderr.decode("utf-8", "replace"))
        reason = next((line[1] for line in lines), "")
    return " ".join(reason.split())[:_MAX_REASON] or f"exit code {completed.returncode}"


def _platform(npm: Path, folder: Path, env: Mapping[str, str]) -> Platform | None:
    """Ask the Node.js that runs npm. It can be for another processor than this Python."""
    node = _find_node(npm, env)
    if node is None:
        return None
    question = "console.log(JSON.stringify([process.platform, process.arch]))"
    try:
        answer = run_captured(
            [str(node), "-e", question],
            cwd=folder,
            env=env,
            timeout_s=_QUESTION_TIMEOUT_S,
            max_bytes=_MAX_OUTPUT_BYTES,
        )
        os_name, cpu = json.loads(answer.stdout)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None
    return Platform(str(os_name), str(cpu))


def _find_node(npm: Path, env: Mapping[str, str]) -> Path | None:
    """As ``npm.cmd`` finds it: beside itself, or else in PATH. Elsewhere only PATH counts."""
    name = "node.exe" if os.name == "nt" else "node"
    path = next((value for key, value in env.items() if key.upper() == "PATH"), "")
    folders = [Path(entry) for entry in path.split(os.pathsep) if entry]
    if os.name == "nt":
        folders.insert(0, npm.parent)
    return next((folder / name for folder in folders if (folder / name).is_file()), None)
