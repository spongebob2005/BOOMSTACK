"""Find npm and run it so that a project has no part in how it works.

* npm is looked up only in absolute PATH folders outside the project, never in the current folder,
  so a project cannot supply its own ``npm.cmd``, directly or through a link. npm itself runs with
  a PATH cut down to those same folders, because it finds ``node`` (and ``git``) by name. On
  Windows, ``cmd.exe`` would also look in the current folder first;
  ``NoDefaultCurrentDirectoryInExePath`` turns that search off.
* Every argument is checked against a set of characters that ``cmd.exe`` treats literally. On
  Windows npm is ``npm.cmd``, and the arguments of a ``.cmd`` file are parsed by ``cmd.exe``
  whatever quoting Python applies, so this check, not quoting, is what stops an argument from
  becoming a second command.
* Install scripts are disabled three times: with ``--ignore-scripts`` on the command line, with the
  same setting in npm's environment, which outranks every ``.npmrc``, and by a shell that does not
  exist, for the scripts that some versions of npm run all the same.
* Settings of the project and of the person are not used. In the project npm reads its ``.npmrc``
  in any case, so there every setting that could change what is installed, or where, or which
  servers npm talks to, is given in the environment.
* The person can have variables that make every Node.js load a file first. A path in them can lead
  into the project that npm runs in, so npm does not get them.
* npm can be a shim of Corepack, which starts the npm that a project names, and takes it from where
  the project says. Corepack is told to leave the project out of it.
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
from ..ecosystems.npm.spec import is_exact_version
from ..untrusted import parse_json
from .gate import InstallError
from .node_project import MANIFEST, Platform
from .programs import find_program, outside_folders, run_captured

LOCKFILE = "package-lock.json"
# npm writes this one instead of package-lock.json when a project has it.
SHRINKWRAP = "npm-shrinkwrap.json"

# Far larger than any real lockfile, and still a bound on what is read into memory.
MAX_LOCKFILE_BYTES = 64 * 1024 * 1024
# In place of the shell for scripts. npm quotes the name if a script would have run.
NO_SHELL = "scripts-are-turned-off"
QUESTION_TIMEOUT_S = 30
MAX_ANSWER_BYTES = 1024 * 1024

# Every argument given to npm must match this: characters cmd.exe gives no meaning to.
_SAFE_ARGUMENT_RE = re.compile(r"^[A-Za-z0-9@/._~:=+-]+\Z")
# Python quotes the npm path only when it contains a space, and cmd.exe expands % and ! and
# reads the rest as operators even then, so a path containing any of these is refused.
_UNSAFE_PATH_CHARACTERS = frozenset('%!^"&|<>\r\n')
_NOT_ALLOWED = {
    "EALLOWGIT": "a source repository",
    "ENOGIT": "a source repository",
    "EALLOWREMOTE": "an address on the web",
    "EALLOWFILE": "an archive on this computer",
    "EALLOWDIRECTORY": "a folder on this computer",
}
_ERROR_LINE_RE = re.compile(r"npm (?:ERR!|error) (?!code |errno |syscall |A complete log)(.*\S)")
_MAX_REASON = 300
_STRONGEST_FIRST = ("sha512", "sha384", "sha256", "sha1")

_SETTING_PREFIX = "npm_config_"
# What Node.js loads, or runs in place of the file that it was given.
_FOR_NODE = frozenset({"NODE_OPTIONS", "NODE_PATH", "NODE_COMPILE_CACHE"})
# Neither "packageManager" in the manifest nor a ".corepack.env" beside it counts then.
_FOR_COREPACK = {"COREPACK_ENABLE_PROJECT_SPEC": "0", "COREPACK_ENV_FILE": "0"}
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
# comes before that. These would change what is installed or where, or where npm asks for it. An
# address can have ``${NAME}`` in it, for which npm puts in a variable of the person. "ca" and
# "cafile" are not here, because nothing in the environment takes them back. They can only make the
# install fail: without a proxy nobody else is asked, and every file has to have the planned hash.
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
    "ignore_extension": "true",  # code of the project that npm 12 runs
    "omit_lockfile_registry_resolved": "false",  # else the record does not say where it was from
    # With null, npm takes the proxy that the person has in the environment, if there is one.
    "proxy": "null",
    "https_proxy": "null",
    "strict_ssl": "true",
    "loglevel": "notice",
}


@dataclass(frozen=True, slots=True)
class Npm:
    """An npm, and what it says about itself in a folder where nobody has settings."""

    path: Path
    version: str
    prefix: str  # where it puts global packages
    cache: str
    platform: Platform | None  # that it installs for; None if unknown


def find_npm(project: Path, environ: Mapping[str, str]) -> Path:
    """The npm executable from PATH, skipping relative folders and folders inside the project."""
    names = ("npm.exe", "npm.cmd") if os.name == "nt" else ("npm",)
    npm = find_program(names, project, environ)
    if npm is None:
        raise InstallError("npm was not found on PATH; install Node.js and npm first", "tool")
    if os.name == "nt" and _UNSAFE_PATH_CHARACTERS & set(str(npm)):
        raise InstallError(
            f"npm was found at a path that cmd.exe would not run safely: {npm}", "tool"
        )
    return npm


def install_arguments(registry: str, *what: str) -> list[str]:
    """For every ``npm install``. ``what`` says what this one is for."""
    try:
        registry = validate_registry_url(registry)
    except ConfigError as exc:
        raise InstallError(str(exc), "usage") from exc
    return [
        "install",
        *what,
        "--ignore-scripts",
        "--no-audit",
        "--no-fund",
        "--json",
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


def own_environment(environ: Mapping[str, str], project: Path, home: Path) -> dict[str, str]:
    """For an npm that uses no settings of ``project``, of the person or in ``environ``.

    ``home`` is a folder that nothing else uses. The files that are named here are not in it. That
    is the point for the shell: npm 10 and older run the "prepare" script of a package that they
    link to, whatever ``ignore-scripts`` says, and packages that need each other in a circle are
    enough to get such a link. Without a shell the script cannot run, and the install fails.
    """
    project = project.resolve()
    env = {}
    for name, value in environ.items():
        if name.lower().startswith(_SETTING_PREFIX) or name.upper() in _FOR_NODE:
            continue
        # npm finds node by name through PATH (``npm.cmd`` when no node.exe sits beside it, the
        # ``#!/usr/bin/env node`` line elsewhere). An entry such as "." or "node_modules/.bin"
        # would let the project supply it.
        is_path = name.upper() == "PATH"
        env[name] = os.pathsep.join(outside_folders(value, project)) if is_path else value
    if os.name == "nt":
        env["NoDefaultCurrentDirectoryInExePath"] = "1"
    settings = {
        **_OWN_SETTINGS,
        "userconfig": str(home / "no-user-settings"),
        "globalconfig": str(home / "no-global-settings"),
        "git": str(home / "no-git"),
        "script_shell": str(home / NO_SHELL),
    }
    return env | _FOR_COREPACK | _as_variables(settings)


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
        # npm passes over an empty setting, so without a value of the person it gets a name that no
        # server has.
        "noproxy": environ.get("no_proxy") or environ.get("NO_PROXY") or "none.invalid",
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


def lockfile_name(project: Path) -> str:
    """The lockfile npm reads and writes in this project."""
    return SHRINKWRAP if (project / SHRINKWRAP).is_file() else LOCKFILE


def parse_lockfile(raw: bytes, name: str) -> tuple[dict[str, Any] | None, str]:
    """The lockfile, or None and the reason it cannot be used. One byte more than the limit is
    enough to be refused."""
    if len(raw) > MAX_LOCKFILE_BYTES:
        return None, f"{name} is larger than {MAX_LOCKFILE_BYTES // (1024 * 1024)} MB"
    try:
        data = parse_json(raw)
    except ValueError:
        return None, f"{name} is not valid JSON"
    if not isinstance(data, dict) or not isinstance(data.get("packages"), dict):
        return None, f"{name} has no packages map (lockfile version 2 or later is needed)"
    return data, ""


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
