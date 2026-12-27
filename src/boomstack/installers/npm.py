"""Install a scanned npm package with install scripts disabled.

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

import json
import os
import re
import subprocess
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..acquisition.integrity import parse_sri
from ..config import ConfigError, validate_registry_url
from ..ecosystems.npm.spec import is_exact_version, is_valid_name
from ..models import InstallExecution, PostCheck
from ..untrusted import parse_json
from .gate import InstallError
from .programs import is_inside, outside_folders, run_captured, run_install

MANIFEST = "package.json"
LOCKFILE = "package-lock.json"
# npm writes this one instead of package-lock.json when a project has it.
SHRINKWRAP = "npm-shrinkwrap.json"

# Far larger than any real lockfile, and still a bound on what is read into memory.
MAX_LOCKFILE_BYTES = 64 * 1024 * 1024
# In place of the shell for scripts. npm quotes the name if a script would have run.
NO_SHELL = "scripts-are-turned-off"
QUESTION_TIMEOUT_S = 30
MAX_ANSWER_BYTES = 1024 * 1024
# Lockfile values are shown in the report; real versions and SRI strings are far shorter.
_MAX_LOCK_VALUE = 200

# Every argument given to npm must match this: characters cmd.exe gives no meaning to.
_SAFE_ARGUMENT_RE = re.compile(r"^[A-Za-z0-9@/._~:=+-]+\Z")
# Python quotes the npm path only when it contains a space, and cmd.exe expands % and ! and
# reads the rest as operators even then, so a path containing any of these is refused.
_UNSAFE_PATH_CHARACTERS = frozenset('%!^"&|<>\r\n')
_NOT_ALLOWED = {
    "EALLOWGIT": "a source repository",
    "EALLOWREMOTE": "an address on the web",
    "EALLOWFILE": "an archive on this computer",
    "EALLOWDIRECTORY": "a folder on this computer",
}
_ERROR_LINE_RE = re.compile(r"npm (?:ERR!|error) (?!code |errno |syscall |A complete log)(.*\S)")
_MAX_REASON = 300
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

_SETTING_PREFIX = "npm_config_"
# For an npm that uses no settings of the project or the person.
_OWN_SETTINGS = {
    "ignore_scripts": "true",  # on the command line as well
    "allow_git": "none",
    "allow_file": "none",
    "allow_directory": "root",  # the workspaces of the project
    "allow_remote": "all",  # npm 12 refuses them by default, packages that bundle others included
    # To install a copy of a folder instead of a link, npm 10 and older run its "prepare" script.
    "install_links": "false",
    "update_notifier": "false",
    # In milliseconds. By itself npm waits for 10 and then 60 seconds before it asks once more, also
    # if a file has the wrong hash.
    "fetch_retry_mintimeout": "1000",
    "fetch_retry_maxtimeout": "10000",
}
# npm reads the ``.npmrc`` of the project that it runs in, and only a setting in its environment
# comes before that. These would change what is installed, or where.
_SETTINGS_IN_A_PROJECT = {
    "global": "false",
    "location": "user",
    "workspaces": "null",
    "dry_run": "false",
    "usage": "false",
    "package_lock": "true",
    "package_lock_only": "false",
    "include": "dev\n\noptional\n\npeer",  # comes before "omit", which NODE_ENV can set as well
    "install_strategy": "hoisted",
    "legacy_peer_deps": "false",
    "engine_strict": "false",
    "force": "false",
    "bin_links": "true",
    "offline": "false",
    "loglevel": "notice",
}


@dataclass(frozen=True, slots=True)
class Platform:
    """As Node.js calls them: ``win32`` and ``x64``."""

    os: str
    cpu: str


@dataclass(frozen=True, slots=True)
class Npm:
    """An npm, and what it says about itself in a folder where nobody has settings."""

    path: Path
    version: str
    prefix: str  # where it puts global packages
    cache: str
    platform: Platform | None  # that it installs for; None if unknown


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
    for entry in outside_folders(environ.get("PATH", ""), project):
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
            if is_inside(target, project):
                continue
            if os.name == "nt" and _UNSAFE_PATH_CHARACTERS & set(str(candidate)):
                raise InstallError(
                    f"npm was found at a path that cmd.exe would not run safely: {candidate}",
                    "tool",
                )
            return candidate
    raise InstallError("npm was not found on PATH; install Node.js and npm first", "tool")


def install_argv(npm: str, name: str, version: str, registry: str) -> list[str]:
    """The exact npm command line, or ``InstallError`` if any part is not provably safe."""
    if not is_valid_name(name) or name.startswith("-"):
        raise InstallError(f"refusing to install an unexpected package name: {name!r}", "usage")
    if not is_exact_version(version):
        raise InstallError(f"refusing to install a version that is not exact: {version!r}", "usage")
    arguments = install_arguments(f"{name}@{version}", registry)
    if name.startswith("@"):
        # A project .npmrc can send a scope to another registry; pin it to the scanned one.
        scope = name.split("/", 1)[0]
        arguments.append(arguments[-1].replace("--", f"--{scope}:", 1))
    return safe_argv(npm, arguments)


def install_arguments(spec: str, registry: str) -> list[str]:
    """What every ``npm install`` gets. The registry comes last."""
    try:
        registry = validate_registry_url(registry)
    except ConfigError as exc:
        raise InstallError(str(exc), "usage") from exc
    return [
        "install",
        spec,
        "--ignore-scripts",
        "--save-exact",
        "--no-audit",
        "--no-fund",
        f"--registry={registry}/",
    ]


def safe_argv(npm: str, arguments: Sequence[str]) -> list[str]:
    """The command line, or ``InstallError`` if cmd.exe could read an argument in another way."""
    for argument in arguments:
        if not _SAFE_ARGUMENT_RE.match(argument):
            raise InstallError(f"refusing an unsafe npm argument: {argument!r}", "usage")
    return [npm, *arguments]


def failure(completed: subprocess.CompletedProcess[bytes]) -> str:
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


def npm_environment(environ: Mapping[str, str], project: Path) -> dict[str, str]:
    env = dict(environ)
    # npm finds node by name through PATH (``npm.cmd`` when no node.exe sits beside it, the
    # ``#!/usr/bin/env node`` line elsewhere), and finds git the same way for a git dependency.
    # A PATH entry such as "." or "node_modules/.bin" would let the project supply either, so
    # npm gets the same PATH that find_npm searched.
    project = project.resolve()
    for key in [k for k in env if k.upper() == "PATH"]:
        env[key] = os.pathsep.join(outside_folders(env[key], project))
    pinned = {f"npm_config_{name}": value for name, value in _PINNED_SETTINGS.items()}
    # npm reads these names case-insensitively, so every spelling of a pinned one is removed
    # before the value BoomStack needs is set.
    for key in [k for k in env if k.lower() in pinned]:
        del env[key]
    env.update(pinned)
    if os.name == "nt":
        env["NoDefaultCurrentDirectoryInExePath"] = "1"
    return env


def own_environment(environ: Mapping[str, str], project: Path, home: Path) -> dict[str, str]:
    """For an npm that uses no settings of ``project``, of the person or in ``environ``.

    ``home`` is a folder that nothing else uses. The files that are named here are not in it. That
    is the point for the shell: npm 10 and older run the "prepare" script of a package that they
    link to, whatever ``ignore-scripts`` says, and packages that need each other in a circle are
    enough to get such a link. Without a shell the script cannot run, and the install fails.
    """
    env = {
        name: value
        for name, value in npm_environment(environ, project).items()
        if not name.lower().startswith(_SETTING_PREFIX)
    }
    settings = {
        **_OWN_SETTINGS,
        "userconfig": str(home / "no-user-settings"),
        "globalconfig": str(home / "no-global-settings"),
        "git": str(home / "no-git"),
        "script_shell": str(home / NO_SHELL),
    }
    return env | _as_variables(settings)


def environment_in(
    project: Path, npm: Npm, environ: Mapping[str, str], home: Path
) -> dict[str, str]:
    """As ``own_environment``, for an npm that runs in ``project`` and so reads its ``.npmrc``.

    On Windows the prefix decides which npm runs: ``npm.cmd`` starts the one that it finds there. A
    project that sets it would have its own code started in place of npm.
    """
    settings = {
        **_SETTINGS_IN_A_PROJECT,
        "prefix": npm.prefix,
        "cache": npm.cache,
        "logs_dir": os.path.join(npm.cache, "_logs"),
    }
    if npm.platform is not None:
        settings |= {"os": npm.platform.os, "cpu": npm.platform.cpu}
    return own_environment(environ, project, home) | _as_variables(settings)


def _as_variables(settings: Mapping[str, str]) -> dict[str, str]:
    return {f"{_SETTING_PREFIX}{name}": value for name, value in settings.items()}


def examine(npm: Path, project: Path, environ: Mapping[str, str], home: Path) -> Npm:
    """Ask ``npm`` about itself, outside ``project``. Raises ``InstallError`` if it cannot answer.

    ``home`` is a folder that nothing else uses.
    """
    folder = home / "empty"
    folder.mkdir()
    # Without one npm looks for a project in the folders above.
    (folder / MANIFEST).write_text("{}", encoding="utf-8")
    env = own_environment(environ, project, home)
    try:
        answer = run_captured(
            # It does not answer inside a workspace, and somebody can have one around the folder.
            safe_argv(str(npm), ["config", "list", "--long", "--json", "--no-workspaces"]),
            cwd=folder,
            env=env,
            timeout_s=QUESTION_TIMEOUT_S,
            max_bytes=MAX_ANSWER_BYTES,
        )
        found = json.loads(answer.stdout)
        version, prefix, cache = (found[key] for key in ("npm-version", "prefix", "cache"))
        if not is_exact_version(version) or not os.path.isabs(prefix) or not os.path.isabs(cache):
            raise ValueError(version)
    except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as exc:
        raise InstallError("npm could not be started", "tool") from exc
    return Npm(npm, version, prefix, cache, _platform(npm, folder, env))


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
            timeout_s=QUESTION_TIMEOUT_S,
            max_bytes=MAX_ANSWER_BYTES,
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


def npm_version(npm: Path, project: Path, environ: Mapping[str, str]) -> str | None:
    try:
        completed = subprocess.run(  # noqa: S603 - fixed arguments, npm found by find_npm
            [str(npm), "--version"],
            cwd=project,
            env=npm_environment(environ, project),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=QUESTION_TIMEOUT_S,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    version = completed.stdout.strip()
    return version if completed.returncode == 0 and is_exact_version(version) else None


def lockfile_name(project: Path) -> str:
    """The lockfile npm reads and writes in this project."""
    return SHRINKWRAP if (project / SHRINKWRAP).is_file() else LOCKFILE


def read_lockfile(project: Path) -> tuple[dict[str, Any] | None, str]:
    """The lockfile, or None and the reason it cannot be used."""
    name = lockfile_name(project)
    try:
        with (project / name).open("rb") as stream:
            raw = stream.read(MAX_LOCKFILE_BYTES + 1)
    except FileNotFoundError:
        return None, f"there is no {name}"
    except OSError as exc:
        return None, f"{name} could not be read: {exc.strerror or type(exc).__name__}"
    return parse_lockfile(raw, name)


def parse_lockfile(raw: bytes, name: str) -> tuple[dict[str, Any] | None, str]:
    """As ``read_lockfile``. One byte more than the limit is enough to be refused."""
    if len(raw) > MAX_LOCKFILE_BYTES:
        return None, f"{name} is larger than {MAX_LOCKFILE_BYTES // (1024 * 1024)} MB"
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


def installable(package: Mapping[str, Any] | None) -> bool:
    """True if the scan verified the package against a registry hash the lockfile check can use.

    The second condition does not trust the report's flag alone: without a hash this module can
    parse, the lockfile check could never pass, so npm is not run at all.
    """
    if package is None or not package.get("integrity_verified"):
        return False
    return bool(parse_sri(package.get("integrity") or ""))


@dataclass(frozen=True, slots=True)
class NpmInstaller:
    """A scanned npm package, and where and how to install it."""

    package: Mapping[str, Any] | None  # as the report describes it
    registry: str
    project: Path
    timeout_s: int
    npm: Path | None  # not needed for a dry run
    environ: Mapping[str, str]

    safeguard = "with scripts disabled"
    needed = True  # npm itself finds out whether the package is there

    @property
    def obstacle(self) -> str | None:
        if installable(self.package):
            return None
        return "the package's integrity was not verified against the registry"

    def planned(self) -> InstallExecution:
        return InstallExecution(attempted=False, argv=tuple(self._command("npm")), detail="dry run")

    def _command(self, npm: str) -> list[str]:
        return install_argv(npm, self.package["name"], self.package["version"], self.registry)

    def install(self) -> InstallExecution:
        if self.npm is None:
            raise InstallError("npm was not found on PATH; install Node.js and npm first", "tool")
        name = self.package["name"]
        argv = self._command(str(self.npm))
        before, _ = read_lockfile(self.project)
        version = npm_version(self.npm, self.project, self.environ)
        installer = f"npm {version}" if version else None
        exit_code, detail = run_install(
            "npm",
            argv,
            cwd=self.project,
            env=npm_environment(self.environ, self.project),
            timeout_s=self.timeout_s,
        )
        if exit_code != 0:
            return InstallExecution(
                attempted=True,
                argv=tuple(argv),
                exit_code=exit_code,
                post_check=PostCheck("skipped", detail="post-check skipped: npm did not succeed"),
                npm_version=version,
                installer=installer,
                detail=detail,
            )
        after, reason = read_lockfile(self.project)
        check = post_check(
            after,
            reason,
            name,
            self.package["version"],
            self.package.get("integrity"),
            lockfile=lockfile_name(self.project),
        )
        return InstallExecution(
            attempted=True,
            argv=tuple(argv),
            exit_code=0,
            post_check=check,
            unscanned_packages=unscanned_packages(before, after, name),
            npm_version=version,
            installer=installer,
            detail=detail,
        )

    def left_behind(self) -> str:
        return (
            "The package is in node_modules, but its scripts did not run; remove it with "
            f"`npm uninstall {self.package['name']}`."
        )

    def installed_notes(self, execution: InstallExecution) -> tuple[str, ...]:
        name, version = self.package["name"], self.package["version"]
        installed = f"Installed {name}@{version} with install scripts disabled."
        count = execution.unscanned_packages
        if not count:
            return (installed,)
        noun = "package was" if count == 1 else "packages were"
        return (
            installed,
            f"{count} other {noun} installed or changed without being scanned; their install "
            "scripts did not run either.",
        )
