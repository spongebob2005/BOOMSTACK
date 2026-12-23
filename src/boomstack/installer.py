"""Install a scanned npm package with install scripts disabled, after the policy allowed it.

The only command this module runs is ``npm install <name>@<exact version>`` in the current
project, plus ``npm --version``. Three things keep that command from doing anything else:

* Every argument is built from a name, version and registry URL that passed the validators in
  the spec and configuration modules, and is checked again here against a set of characters
  that ``cmd.exe`` treats literally. On Windows npm is ``npm.cmd``, and the arguments of a
  ``.cmd`` file are parsed by ``cmd.exe`` whatever quoting Python applies, so this check, not
  quoting, is what stops an argument from becoming a second command. The package spec cannot
  start with ``-``, so it cannot be read as an npm option either.
* Install scripts are disabled twice: ``--ignore-scripts`` on the command line and
  ``npm_config_ignore_scripts=true`` in npm's environment. Both outrank a project or user
  ``.npmrc``, and the variable also reaches the nested ``npm install`` that npm runs to prepare
  a git dependency, which does not see the command-line flag.
* npm is looked up only in absolute PATH folders outside the project, never in the current
  folder, so a project cannot supply its own ``npm.cmd``, directly or through a link. npm
  itself runs with a PATH cut down to those same folders, because it finds ``node`` (and
  ``git``) by name. On Windows, ``cmd.exe`` would also look in the current folder first;
  ``NoDefaultCurrentDirectoryInExePath`` turns that search off.

npm downloads the package again rather than using the bytes BoomStack scanned, so after it exits
the lockfile is checked: its entry for the package must have the scanned version and integrity.
A difference, or a lockfile that cannot be checked, fails the install. The settings that would
make npm install somewhere else or skip writing the lockfile are pinned in npm's environment, so
the check never reads a lockfile this run did not write. npm also installs the package's
dependencies, which were not scanned (their scripts are disabled too); they are counted so the
report can say so.
"""

from __future__ import annotations

import io
import os
import re
import subprocess
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from .acquisition.integrity import parse_sri
from .config import ConfigError, validate_registry_url
from .ecosystems.npm.spec import is_exact_version, is_valid_name
from .models import Action, InstallExecution, PostCheck, StageStatus
from .report import (
    EXIT_ALLOWED,
    EXIT_BLOCKED,
    EXIT_INSTALL_FAILED,
    EXIT_WARN_NOT_CONFIRMED,
)
from .untrusted import parse_json

MANIFEST = "package.json"
LOCKFILE = "package-lock.json"
# npm writes this one instead of package-lock.json when a project has it.
SHRINKWRAP = "npm-shrinkwrap.json"

# Far larger than any real lockfile, and still a bound on what is read into memory.
_MAX_LOCKFILE_BYTES = 64 * 1024 * 1024
_VERSION_TIMEOUT_S = 30
# Lockfile values are shown in the report; real versions and SRI strings are far shorter.
_MAX_LOCK_VALUE = 200

# Every argument given to npm must match this: characters cmd.exe gives no meaning to.
_SAFE_ARGUMENT_RE = re.compile(r"^[A-Za-z0-9@/._~:=+-]+\Z")
# Python quotes the npm path only when it contains a space, and cmd.exe expands % and ! and
# reads the rest as operators even then, so a path containing any of these is refused.
_UNSAFE_PATH_CHARACTERS = frozenset('%!^"&|<>\r\n')
_STRONGEST_FIRST = ("sha512", "sha384", "sha256", "sha1")

# npm settings a project or user .npmrc could use to run scripts, install somewhere other than
# this project (``location=global`` turns on ``global``), or leave the lockfile unwritten, so
# that the check would read a lockfile from an earlier run. npm's environment outranks every
# .npmrc; only the command line outranks the environment.
_PINNED_SETTINGS = {
    "ignore_scripts": "true",
    "global": "false",
    "location": "user",
    "dry_run": "false",
    "save": "true",
    "package_lock": "true",
    "package_lock_only": "false",
}


class InstallError(Exception):
    """The install cannot be started. ``kind`` picks the exit code: usage error or npm problem."""

    def __init__(self, message: str, kind: Literal["usage", "npm"]) -> None:
        super().__init__(message)
        self.kind = kind


def require_project(project: Path) -> None:
    # Without a package.json here npm walks up the folders and installs into whichever parent
    # project it finds, which is not what the user asked for.
    if not (project / MANIFEST).is_file():
        raise InstallError(
            f"no {MANIFEST} in {project}: run inside a project folder, for example after "
            "`npm init -y`",
            "usage",
        )


def find_npm(project: Path, environ: Mapping[str, str]) -> Path:
    """The npm executable from PATH, skipping relative folders and folders inside the project."""
    names = ("npm.exe", "npm.cmd") if os.name == "nt" else ("npm",)
    project = project.resolve()
    for entry in _outside_folders(environ.get("PATH", ""), project):
        folder = Path(entry)
        for name in names:
            candidate = folder / name
            if not candidate.is_file():
                continue
            if os.name != "nt" and not os.access(candidate, os.X_OK):
                continue
            try:
                # The folder is outside the project, but npm in it can still be a link to a
                # file inside the project.
                target = candidate.resolve()
            except OSError:
                continue
            if _inside(target, project):
                continue
            if os.name == "nt" and _UNSAFE_PATH_CHARACTERS & set(str(candidate)):
                raise InstallError(
                    f"npm was found at a path that cmd.exe would not run safely: {candidate}",
                    "npm",
                )
            return candidate
    raise InstallError("npm was not found on PATH; install Node.js and npm first", "npm")


def _inside(path: Path, project: Path) -> bool:
    return path == project or path.is_relative_to(project)


def install_argv(npm: str, name: str, version: str, registry: str) -> list[str]:
    """The exact npm command line, or ``InstallError`` if any part is not provably safe."""
    if not is_valid_name(name) or name.startswith("-"):
        raise InstallError(f"refusing to install an unexpected package name: {name!r}", "usage")
    if not is_exact_version(version):
        raise InstallError(f"refusing to install a version that is not exact: {version!r}", "usage")
    try:
        registry = validate_registry_url(registry)
    except ConfigError as exc:
        raise InstallError(str(exc), "usage") from exc
    arguments = [
        "install",
        f"{name}@{version}",
        "--ignore-scripts",
        "--save-exact",
        "--no-audit",
        "--no-fund",
        f"--registry={registry}/",
    ]
    if name.startswith("@"):
        # A project .npmrc can send a scope to another registry; pin it to the scanned one.
        scope = name.split("/", 1)[0]
        arguments.append(f"--{scope}:registry={registry}/")
    for argument in arguments:
        if not _SAFE_ARGUMENT_RE.match(argument):
            raise InstallError(f"refusing an unsafe npm argument: {argument!r}", "usage")
    return [npm, *arguments]


def _outside_folders(path_value: str, project: Path) -> list[str]:
    """The PATH entries that are absolute folders outside the project, in their order.

    A relative entry (including an empty one) is resolved against the current folder, which is
    the project being installed into; an absolute one may still point into it, directly or
    through a link.
    """
    kept = []
    for entry in path_value.split(os.pathsep):
        entry = entry.strip().strip('"')
        if not entry or not os.path.isabs(entry):
            continue
        try:
            resolved = Path(entry).resolve()
        except OSError:
            continue
        if not _inside(resolved, project):
            kept.append(entry)
    return kept


def npm_environment(environ: Mapping[str, str], project: Path) -> dict[str, str]:
    env = dict(environ)
    # npm finds node by name through PATH (``npm.cmd`` when no node.exe sits beside it, the
    # ``#!/usr/bin/env node`` line elsewhere), and finds git the same way for a git dependency.
    # A PATH entry such as "." or "node_modules/.bin" would let the project supply either, so
    # npm gets the same PATH that find_npm searched.
    project = project.resolve()
    for key in [k for k in env if k.upper() == "PATH"]:
        env[key] = os.pathsep.join(_outside_folders(env[key], project))
    pinned = {f"npm_config_{name}": value for name, value in _PINNED_SETTINGS.items()}
    # npm reads these names case-insensitively, so every spelling of a pinned one is removed
    # before the value BoomStack needs is set.
    for key in [k for k in env if k.lower() in pinned]:
        del env[key]
    env.update(pinned)
    if os.name == "nt":
        env["NoDefaultCurrentDirectoryInExePath"] = "1"
    return env


def npm_version(npm: Path, project: Path, environ: Mapping[str, str]) -> str | None:
    try:
        completed = subprocess.run(  # noqa: S603 - fixed arguments, npm found by find_npm
            [str(npm), "--version"],
            cwd=project,
            env=npm_environment(environ, project),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=_VERSION_TIMEOUT_S,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    version = completed.stdout.strip()
    return version if completed.returncode == 0 and is_exact_version(version) else None


def _npm_output() -> int:
    """Where npm's own output goes. Never BoomStack's stdout, which holds only the report.

    npm writes straight to BoomStack's stderr when that is a real file descriptor; otherwise its
    output is captured and copied to stderr afterwards.
    """
    try:
        return sys.stderr.fileno()
    except (AttributeError, OSError, ValueError, io.UnsupportedOperation):
        return subprocess.PIPE


def run_npm(
    argv: list[str], project: Path, environ: Mapping[str, str], timeout_s: int
) -> tuple[int | None, str]:
    """npm's exit code (None if it could not run or was stopped) and a description."""
    sys.stdout.flush()
    sys.stderr.flush()
    output = _npm_output()
    try:
        completed = subprocess.run(  # noqa: S603 - every argument checked by install_argv
            argv,
            cwd=project,
            env=npm_environment(environ, project),
            stdin=subprocess.DEVNULL,
            stdout=output,
            timeout=timeout_s,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return None, f"npm did not finish within {timeout_s} seconds and was stopped"
    except OSError as exc:
        return None, f"npm could not be started: {exc.strerror or type(exc).__name__}"
    if output == subprocess.PIPE and completed.stdout:
        sys.stderr.write(completed.stdout.decode("utf-8", "replace"))
    if completed.returncode != 0:
        return completed.returncode, f"npm install failed with exit code {completed.returncode}"
    return 0, "npm install finished"


def lockfile_name(project: Path) -> str:
    """The lockfile npm reads and writes in this project."""
    return SHRINKWRAP if (project / SHRINKWRAP).is_file() else LOCKFILE


def read_lockfile(project: Path) -> tuple[dict[str, Any] | None, str]:
    """The lockfile, or None and the reason it cannot be used."""
    name = lockfile_name(project)
    try:
        with (project / name).open("rb") as stream:
            raw = stream.read(_MAX_LOCKFILE_BYTES + 1)
    except FileNotFoundError:
        return None, f"there is no {name}"
    except OSError as exc:
        return None, f"{name} could not be read: {exc.strerror or type(exc).__name__}"
    if len(raw) > _MAX_LOCKFILE_BYTES:
        return None, f"{name} is larger than {_MAX_LOCKFILE_BYTES // (1024 * 1024)} MB"
    try:
        data = parse_json(raw)
    except ValueError:
        return None, f"{name} is not valid JSON"
    if not isinstance(data, dict) or not isinstance(data.get("packages"), dict):
        return None, f"{name} has no packages map (lockfile version 2 or later is needed)"
    return data, ""


def _lock_value(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    return value if len(value) <= _MAX_LOCK_VALUE else value[:_MAX_LOCK_VALUE] + "..."


def same_integrity(locked: str | None, scanned: str | None) -> bool:
    """True if the lockfile names the scanned digest under the scan's strongest algorithm.

    Only that algorithm counts. Falling back to one both strings happen to share would let a
    lockfile entry that carries only a sha1 pass for a package the scan verified with sha512.
    """
    if not locked or not scanned:
        return False
    ours, theirs = parse_sri(scanned), parse_sri(locked)
    strongest = next((a for a in _STRONGEST_FIRST if a in ours), None)
    if strongest is None or strongest not in theirs:
        return False
    return bool(set(ours[strongest]) & set(theirs[strongest]))


def post_check(
    lock: dict[str, Any] | None,
    reason: str,
    name: str,
    version: str,
    integrity: str | None,
    *,
    lockfile: str = LOCKFILE,
) -> PostCheck:
    if lock is None:
        return PostCheck("skipped", detail=f"post-check skipped: {reason}")
    entry = lock["packages"].get(f"node_modules/{name}")
    if not isinstance(entry, dict):
        return PostCheck("failed", detail=f"{lockfile} has no entry for {name}")
    locked_version = _lock_value(entry.get("version"))
    locked_integrity = _lock_value(entry.get("integrity"))
    if locked_version != version:
        return PostCheck(
            "failed",
            locked_version,
            locked_integrity,
            f"{lockfile} has {name}@{locked_version}, not the scanned {version}",
        )
    if not same_integrity(locked_integrity, integrity):
        return PostCheck(
            "failed",
            locked_version,
            locked_integrity,
            f"the integrity {lockfile} records for {name}@{version} is not the one BoomStack "
            "scanned",
        )
    return PostCheck(
        "passed",
        locked_version,
        locked_integrity,
        f"{lockfile} has {name}@{version} with the scanned integrity",
    )


def unscanned_packages(
    before: dict[str, Any] | None, after: dict[str, Any] | None, name: str
) -> int:
    """Lockfile entries the install added or changed, other than the scanned package."""
    if after is None:
        return 0
    old = before["packages"] if before else {}
    count = 0
    for path, entry in after["packages"].items():
        if path in ("", f"node_modules/{name}") or not isinstance(entry, dict):
            continue
        prior = old.get(path)
        fields = ("version", "integrity", "resolved")
        if not isinstance(prior, dict) or any(prior.get(k) != entry.get(k) for k in fields):
            count += 1
    return count


@dataclass(frozen=True, slots=True)
class Request:
    """A package the policy allowed, and where and how to install it."""

    name: str
    version: str
    integrity: str | None  # the SRI string the scan verified
    registry: str
    project: Path
    timeout_s: int


def install(request: Request, npm: Path, environ: Mapping[str, str]) -> InstallExecution:
    argv = install_argv(str(npm), request.name, request.version, request.registry)
    before, _ = read_lockfile(request.project)
    version = npm_version(npm, request.project, environ)
    exit_code, detail = run_npm(argv, request.project, environ, request.timeout_s)
    if exit_code != 0:
        return InstallExecution(
            attempted=True,
            argv=tuple(argv),
            exit_code=exit_code,
            post_check=PostCheck("skipped", detail="post-check skipped: npm did not succeed"),
            npm_version=version,
            detail=detail,
        )
    after, reason = read_lockfile(request.project)
    check = post_check(
        after,
        reason,
        request.name,
        request.version,
        request.integrity,
        lockfile=lockfile_name(request.project),
    )
    return InstallExecution(
        attempted=True,
        argv=tuple(argv),
        exit_code=0,
        post_check=check,
        unscanned_packages=unscanned_packages(before, after, request.name),
        npm_version=version,
        detail=detail,
    )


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


def installable(package: Mapping[str, Any] | None) -> bool:
    """True if the scan verified the package against a registry hash the lockfile check can use.

    The second condition does not trust the report's flag alone: without a hash this module can
    parse, the lockfile check could never pass, so npm is not run at all.
    """
    if package is None or not package.get("integrity_verified"):
        return False
    return bool(parse_sri(package.get("integrity") or ""))


def gate(
    action: Action,
    confirmed: bool | None,
    package: Mapping[str, Any] | None,
    *,
    execute: bool,
    registry: str,
    project: Path,
    timeout_s: int,
    npm: Path | None,
    environ: Mapping[str, str],
) -> Outcome:
    """Install the scanned package if, and only if, the policy decision allows it.

    ``confirmed`` is the answer to a Warn: True or False when one was given (or implied by a
    non-interactive session), None when nobody was asked.
    """
    # Only the two actions that can lead to an install are handled below; anything else,
    # including a value this version does not know, is treated as a Block.
    if action not in ("allow", "warn"):
        return _not_installed(EXIT_BLOCKED, confirmed, "the policy blocked the package")
    # Checked before the Warn, so nobody confirms a package that could not be installed anyway.
    if not installable(package):
        return _not_installed(
            EXIT_INSTALL_FAILED,
            confirmed,
            "the package's integrity was not verified against the registry",
            status="failed",
        )

    request = Request(
        name=package["name"],
        version=package["version"],
        integrity=package.get("integrity"),
        registry=registry,
        project=project,
        timeout_s=timeout_s,
    )
    if not execute:
        argv = install_argv("npm", request.name, request.version, request.registry)
        dry_run = InstallExecution(attempted=False, argv=tuple(argv), detail="dry run")
        if action == "warn":
            reason = "this was a dry run, and an install would need the Warn confirmed"
            return Outcome(
                "block",
                confirmed,
                EXIT_WARN_NOT_CONFIRMED,
                dry_run,
                "skipped",
                f"not installed: {reason}",
                (f"Nothing was installed: {reason}.",),
            )
        return Outcome(
            "allow",
            confirmed,
            EXIT_ALLOWED,
            dry_run,
            "skipped",
            "dry run: re-run with --execute to install with scripts disabled",
            (
                "Nothing was installed: this was a dry run. Re-run with --execute to install "
                "with scripts disabled.",
            ),
        )
    if action == "warn" and not confirmed:
        return _not_installed(EXIT_WARN_NOT_CONFIRMED, confirmed, "the Warn was not confirmed")
    if npm is None:
        raise InstallError("npm was not found on PATH; install Node.js and npm first", "npm")

    execution = install(request, npm, environ)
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
        # A lockfile that cannot be read proves nothing about what npm installed, so it fails
        # the install as a mismatch does.
        summary = "Integrity alarm" if check.status == "failed" else "Install not verified"
        return Outcome(
            "allow",
            confirmed,
            EXIT_INSTALL_FAILED,
            execution,
            "failed",
            f"{summary.lower()}: {check.detail}",
            (
                f"{summary}: {check.detail}. The package is in node_modules, but its scripts "
                f"did not run; remove it with `npm uninstall {request.name}`.",
            ),
        )
    notes = [f"Installed {request.name}@{request.version} with install scripts disabled."]
    if execution.unscanned_packages:
        count = execution.unscanned_packages
        noun = "package was" if count == 1 else "packages were"
        notes.append(
            f"{count} other {noun} installed or changed without being scanned; their install "
            "scripts did not run either."
        )
    return Outcome(
        "allow",
        confirmed,
        EXIT_ALLOWED,
        execution,
        "ok",
        f"installed with scripts disabled; {check.detail}",
        tuple(notes),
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
