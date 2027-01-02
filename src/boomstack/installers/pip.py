"""Run the pip of the Python that packages are installed into, with nothing deciding but BoomStack.

A configuration file or a variable can send pip to another index, add one, change versions with a
constraint, or install somewhere else. What was scanned would then not be what gets installed.
pip's own ``--isolated`` is not enough: it still reads the configuration of the system and that of
the virtual environment, which a project can bring along. So:

* ``PIP_CONFIG_FILE`` names the null device, which makes pip read no configuration file at all.
* Every ``PIP_*`` variable is removed, and the settings that matter are given as options.
* ``-I`` keeps out ``PYTHON*`` variables, the current folder and the packages of the user.
* pip runs in an empty folder, not in the project.

Proxy and certificate settings still come from the environment, as they do for a scan. They decide
how pip reaches the index, and what arrives is checked against the digests that were scanned.

pip may start no other program. To build a package or to fetch one with git is to run code or tools
that nobody has scanned, and an option such as ``--only-binary`` does not cover every way there:
it says nothing about a package that is named by a URL. An audit hook in pip's own process does.
It limits pip, and is no sandbox: hostile code could get around it, but none is running there.
Whatever pip only starts to describe the system, such as ``rustc``, it can do without. The one
exception is the loader of musl, the C library of Alpine: pip asks it for its version to choose
between wheels, and fails without an answer. Only the one in ``/lib`` may start, and only without
arguments, because with a file as its argument it would run that.
"""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
from collections.abc import Mapping, Sequence
from pathlib import Path
from types import MappingProxyType

from packaging.version import Version

from ..ecosystems.pypi.environment import PythonEnvironment, python_variables
from ..ecosystems.pypi.index import PYPI
from .gate import InstallError

# The first with the report that BoomStack reads. pip 23 is what Python 3.11.2 came with.
_OLDEST_PIP = Version("23.0")
_VERSION_RE = re.compile(r"^pip ([0-9][0-9A-Za-z.+-]{0,40}) from ")
_VERSION_TIMEOUT_S = 60
_REPORT = "report.json"
# The report repeats the description of every package; 100 packages have about 5 MB.
_MAX_REPORT_BYTES = 64 * 1024 * 1024
_NO_FILES: Mapping[str, str] = MappingProxyType({})

_RUN_PIP = r"""
import re, runpy, sys
STARTS_A_PROGRAM = {
    "subprocess.Popen", "os.exec", "os.fork", "os.forkpty", "os.posix_spawn", "os.spawn",
    "os.startfile", "os.startfile/2", "os.system", "pty.spawn", "_winapi.CreateProcess",
}
LOADER_RE = re.compile(r"/lib/ld-musl-[a-z0-9_]{1,20}\.so\.1")
def is_loader(program, arguments, folder, variables):
    return (
        type(program) is str and LOADER_RE.fullmatch(program) is not None
        and list(arguments) == [program] and folder is None and variables is None
    )
def refuse(event, arguments):
    if event == "subprocess.Popen" and is_loader(*arguments):
        return
    if event in STARTS_A_PROGRAM:
        raise PermissionError("BoomStack lets pip start no other program")
sys.addaudithook(refuse)
runpy.run_module("pip", run_name="__main__", alter_sys=True)
"""

# For every install, planned or real. pip refuses to run with an option it does not know, so these
# are ones that it has had since the oldest supported version.
INSTALL_OPTIONS = (
    "install",
    "--isolated",
    "--no-input",
    "--disable-pip-version-check",
    "--no-user",
    "--quiet",
    "--progress-bar=off",
    "--only-binary=:all:",
    "--no-cache-dir",  # answers from earlier runs must not decide
    f"--index-url={PYPI}/simple",
)


def pip_variables(environ: Mapping[str, str]) -> dict[str, str]:
    env = {
        key: value
        for key, value in python_variables(environ).items()
        if not key.upper().startswith(("PIP_", "_PIP_"))
    }
    env["PIP_CONFIG_FILE"] = os.devnull
    # Without this, pip sends a password that the person keeps for the index. It needs none.
    env["NETRC"] = os.devnull
    return env


def run_pip(
    python: PythonEnvironment,
    arguments: Sequence[str],
    *,
    folder: Path,
    environ: Mapping[str, str],
    timeout_s: int,
) -> subprocess.CompletedProcess[bytes]:
    """Run pip in ``folder``. Raises ``InstallError`` if it does not run to its end."""
    try:
        return subprocess.run(  # noqa: S603 - a Python the person chose, arguments of this package
            [str(python.python), "-I", "-B", "-c", _RUN_PIP, *arguments],
            cwd=folder,
            env=pip_variables(environ),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout_s,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise InstallError(
            f"pip did not finish within {timeout_s} seconds and was stopped", "tool"
        ) from exc
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        raise InstallError(f"pip could not be started: {reason}", "tool") from exc


def install_with_report(
    python: PythonEnvironment,
    arguments: Sequence[str],
    *,
    environ: Mapping[str, str],
    timeout_s: int,
    files: Mapping[str, str] = _NO_FILES,
) -> tuple[subprocess.CompletedProcess[bytes], bytes | None]:
    """Run ``pip install``; return how it ended, and the report it wrote of what it installs.

    pip has a folder to itself, with nothing in it to read but ``files``. The report is None if
    there is none. Raises ``InstallError`` if pip does not run to its end.
    """
    with tempfile.TemporaryDirectory(prefix="boomstack-", ignore_cleanup_errors=True) as name:
        folder = Path(name)
        for file, text in files.items():
            (folder / file).write_text(text, encoding="ascii", newline="\n")
        arguments = [*INSTALL_OPTIONS, f"--report={folder / _REPORT}", *arguments]
        completed = run_pip(python, arguments, folder=folder, environ=environ, timeout_s=timeout_s)
        try:
            with (folder / _REPORT).open("rb") as stream:
                report = stream.read(_MAX_REPORT_BYTES + 1)
        except OSError:
            return completed, None
    if len(report) > _MAX_REPORT_BYTES:
        raise InstallError(
            f"pip's report is larger than {_MAX_REPORT_BYTES // (1024 * 1024)} MB", "tool"
        )
    return completed, report


def require_pip(python: PythonEnvironment, environ: Mapping[str, str]) -> str:
    """The version of pip in ``python``; ``InstallError`` if there is none that can be used."""
    completed = run_pip(
        python,
        ["--version"],
        folder=python.python.parent,
        environ=environ,
        timeout_s=_VERSION_TIMEOUT_S,
    )
    found = _VERSION_RE.match(completed.stdout.decode("utf-8", "replace"))
    if completed.returncode != 0 or found is None:
        raise InstallError(
            f"there is no working pip for {python.python}: add one with "
            f'"{python.python}" -m ensurepip',
            "tool",
        )
    version = found.group(1)
    try:
        too_old = Version(version) < _OLDEST_PIP
    except ValueError as exc:
        raise InstallError(f"pip has a version that cannot be read: {version}", "tool") from exc
    if too_old:
        raise InstallError(
            f"pip {version} is too old, {_OLDEST_PIP} or later is needed: update it with "
            f'"{python.python}" -m pip install --upgrade pip',
            "tool",
        )
    return version


def failure(completed: subprocess.CompletedProcess[bytes]) -> str:
    """Why pip failed, in its own words. They can quote the index, so they are untrusted."""
    lines = completed.stderr.decode("utf-8", "replace").splitlines()
    errors = [line.removeprefix("ERROR:").strip() for line in lines if line.startswith("ERROR:")]
    # The last one sums up the others.
    reason = next((error for error in reversed(errors) if error), "")
    if reason == "Exception:":  # pip itself broke off, and the last line of its traceback says why
        reason = lines[-1].strip()
    return reason[:300] or f"exit code {completed.returncode}"
