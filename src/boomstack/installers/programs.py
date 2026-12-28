"""Run a package manager without letting the project it installs into take part."""

from __future__ import annotations

import contextlib
import os
import signal
import subprocess
import tempfile
import time
from collections.abc import Mapping, Sequence
from pathlib import Path

_STOP_TIMEOUT_S = 10


def is_inside(path: Path, folder: Path) -> bool:
    return path == folder or path.is_relative_to(folder)


def outside_folders(path_value: str, project: Path) -> list[str]:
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
        if not is_inside(resolved, project):
            kept.append(entry)
    return kept


def find_program(names: Sequence[str], project: Path, environ: Mapping[str, str]) -> Path | None:
    """The first of these programs in PATH, skipping relative folders and all of the project."""
    project = project.resolve()
    for entry in outside_folders(environ.get("PATH", ""), project):
        for name in names:
            candidate = Path(entry, name)
            if not candidate.is_file():
                continue
            if os.name != "nt" and not os.access(candidate, os.X_OK):
                continue
            try:
                # The folder is outside the project, but the program in it can still be a link to
                # a file inside the project.
                target = candidate.resolve()
            except OSError:
                continue
            if not is_inside(target, project):
                return candidate
    return None


def run_captured(
    argv: list[str], *, cwd: Path, env: Mapping[str, str], timeout_s: float, max_bytes: int
) -> subprocess.CompletedProcess[bytes]:
    """Run a program and return the beginning of what it wrote.

    Raises ``subprocess.TimeoutExpired`` after stopping it and what it started. That is more than
    one program for a ``.cmd`` file of Windows, and wherever a version manager starts the real one.
    Its output goes to files: a pipe is read until every program that has it ends, so one that
    lives on could not be left behind. The caller has checked every argument.
    """
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        with subprocess.Popen(  # noqa: S603 - arguments checked by the caller
            argv,
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=out,
            stderr=err,
            start_new_session=True,  # with a group of processes, to stop them together
        ) as process:
            try:
                process.wait(timeout_s)
            except BaseException:
                _stop_all(process)
                raise
        written = []
        for stream in (out, err):
            stream.seek(0)
            written.append(stream.read(max_bytes))
    return subprocess.CompletedProcess(argv, process.returncode, *written)


def _stop_all(process: subprocess.Popen[bytes]) -> None:
    if os.name != "nt":
        _stop_group(process)
    else:
        taskkill = Path(os.environ.get("SYSTEMROOT", r"C:\Windows"), "System32", "taskkill.exe")
        with contextlib.suppress(OSError, subprocess.TimeoutExpired):
            subprocess.run(  # noqa: S603 - fixed arguments
                [str(taskkill), "/T", "/F", "/PID", str(process.pid)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=_STOP_TIMEOUT_S,
                check=False,
            )
    process.kill()


def _stop_group(process: subprocess.Popen[bytes]) -> None:
    """Stop the program and all others in its group, and wait until they are gone: the caller puts
    files back that they could still write to."""
    until = time.monotonic() + _STOP_TIMEOUT_S
    with contextlib.suppress(ProcessLookupError, PermissionError, subprocess.TimeoutExpired):
        os.killpg(process.pid, signal.SIGKILL)
        process.wait(_STOP_TIMEOUT_S)
        while time.monotonic() < until:
            os.killpg(process.pid, 0)  # fails as soon as nobody is left
            time.sleep(0.01)
