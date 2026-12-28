"""Find Bun and run it so that no settings of a project or a person take part.

* Bun is looked up only in absolute PATH folders outside the project. On Windows it is always run
  as ``bun.exe`` and never through the ``bun.cmd`` that npm puts beside it, as ``cmd.exe`` would
  read the arguments in its own way.
* ``bunfig.toml`` can name a script to load first, a scanner to run, and other registries. Bun
  reads one in the project and one in the home folder, and the second even if ``--config`` names a
  third. An ``.npmrc`` can name other registries too. So Bun gets an empty home folder. It is up to
  the caller that there are no such files in the folder that it runs in, or that they do no harm.
* Its cache starts empty. Bun does not compare the hash of a package that it takes from its cache
  with the one in the lockfile.
* It finds no other programs. The only ones it would start are git and those of install scripts,
  which are off.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path

from ..config import ConfigError, validate_registry_url
from ..ecosystems.npm.spec import is_exact_version
from .gate import InstallError
from .node_project import Platform
from .programs import find_program, run_captured

LOCKFILE = "bun.lock"
OLD_LOCKFILE = "bun.lockb"

QUESTION_TIMEOUT_S = 30
MAX_ANSWER_BYTES = 1024 * 1024

# Older versions only write the binary lockfile.
_OLDEST = (1, 2)
# Before that there was only one layout, and Bun ignored an option for another one.
_FIRST_WITH_LAYOUTS = (1, 2, 19)
# npm installs Bun as a package of its own, and only a bun.cmd beside itself.
_NAMES = ("bun.exe", "node_modules/bun/bin/bun.exe") if os.name == "nt" else ("bun",)
# Bun does not read those of Node.js so far, but it takes over more of it with every version.
_NOT_PASSED_ON = ("bun_", "npm_config_", "node_options", "node_path")
_PROXIES = ("http_proxy", "https_proxy", "no_proxy")
_TRUSTED_RE = re.compile(r"^ - (\S+)$", re.MULTILINE)
_ERROR_LINE_RE = re.compile(r"^error: (.*\S)", re.MULTILINE)
_MAX_REASON = 300


@dataclass(frozen=True, slots=True)
class Bun:
    """A Bun, and what it says about itself."""

    path: Path
    version: str
    platform: Platform  # that it installs for
    # The names of packages whose install scripts it runs without being asked to. None if it did
    # not say.
    trusted: frozenset[str] | None = None

    @property
    def has_layouts(self) -> bool:
        """Whether it can install in the isolated layout."""
        release = self.version.partition("-")[0].partition("+")[0]
        return tuple(int(part) for part in release.split(".")) >= _FIRST_WITH_LAYOUTS


def find_bun(project: Path, environ: Mapping[str, str]) -> Path:
    """The Bun executable from PATH, skipping relative folders and folders inside the project."""
    bun = find_program(_NAMES, project, environ)
    if bun is None:
        raise InstallError("Bun was not found on PATH; install it first", "tool")
    return bun


def own_environment(environ: Mapping[str, str], home: Path) -> dict[str, str]:
    """For a Bun that uses no settings of the person or in ``environ``.

    ``home`` is a folder that nothing else uses.
    """
    env = {
        name: value
        for name, value in environ.items()
        if not name.lower().startswith(_NOT_PASSED_ON) and name.upper() != "PATH"
    }
    # Older versions read an ".env" in the folder that they run in, whatever they are told. It only
    # counts for variables that are not set, so all those are that could do harm.
    for name in _PROXIES:
        value = environ.get(name) or environ.get(name.upper()) or ""
        env |= {name.upper(): value} if os.name == "nt" else {name: value, name.upper(): value}
    person = home / "person"
    person.mkdir(exist_ok=True)
    return env | {
        "PATH": str(home / "no-programs"),
        "HOME": str(person),
        "USERPROFILE": str(person),
        "XDG_CONFIG_HOME": str(person),
        "BUN_INSTALL": str(person),
        "BUN_INSTALL_CACHE_DIR": str(home / "cache"),
        "BUN_CONFIG_SKIP_LOAD_LOCKFILE": "0",
    }


def shared_arguments(registry: str, home: Path | None) -> list[str]:
    """For every command that asks the registry. ``home`` is None if it will not be run."""
    try:
        registry = validate_registry_url(registry)
    except ConfigError as exc:
        raise InstallError(str(exc), "usage") from exc
    settings = "no-settings.toml"
    if home is not None:
        # It has to be a file. Older versions end with an error if it is a device such as NUL.
        path = home / settings
        path.touch()
        settings = str(path)
    return [
        "--ignore-scripts",
        "--no-progress",
        f"--config={settings}",
        f"--registry={registry}/",
    ]


def failure(completed: subprocess.CompletedProcess[bytes]) -> str:
    """Why Bun failed, in its own words. They can quote the registry, so they are untrusted."""
    found = _ERROR_LINE_RE.search(completed.stderr.decode("utf-8", "replace"))
    reason = " ".join(found[1].split()) if found else ""
    return reason[:_MAX_REASON] or f"exit code {completed.returncode}"


def examine(bun: Path, environ: Mapping[str, str], home: Path) -> Bun:
    """Ask ``bun`` about itself. Raises ``InstallError`` if it cannot answer, or is too old.

    ``home`` is a folder that nothing else uses.
    """
    folder = home / "empty"
    folder.mkdir()

    def ask(*question: str) -> bytes:
        answer = run_captured(
            [str(bun), *question],
            cwd=folder,
            env=own_environment(environ, home),
            timeout_s=QUESTION_TIMEOUT_S,
            max_bytes=MAX_ANSWER_BYTES,
        )
        return answer.stdout

    question = "console.log(JSON.stringify([Bun.version, process.platform, process.arch]))"
    try:
        version, os_name, cpu = json.loads(ask("-e", question))
        if not is_exact_version(version):
            raise ValueError(version)
    except (OSError, ValueError, TypeError, subprocess.TimeoutExpired) as exc:
        raise InstallError("Bun could not be started", "tool") from exc
    if tuple(int(part) for part in version.split(".")[:2]) < _OLDEST:
        oldest = ".".join(map(str, _OLDEST))
        raise InstallError(f"Bun {version} is too old: {oldest} or newer is needed", "tool")
    return Bun(bun, version, Platform(str(os_name), str(cpu)), _read_trusted(ask, folder))


def _read_trusted(ask: Callable[..., bytes], folder: Path) -> frozenset[str] | None:
    try:
        (folder / "package.json").write_text("{}", encoding="utf-8")  # it only answers in a project
        answer = ask("pm", "default-trusted").decode("utf-8", "replace")
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None
    return frozenset(_TRUSTED_RE.findall(answer.replace("\r", ""))) or None
