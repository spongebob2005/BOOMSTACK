"""Run a package manager without letting the project it installs into take part."""

from __future__ import annotations

import contextlib
import io
import os
import subprocess
import sys
import tempfile
from collections.abc import Mapping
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


def run_captured(
    argv: list[str], *, cwd: Path, env: Mapping[str, str], timeout_s: float, max_bytes: int
) -> subprocess.CompletedProcess[bytes]:
    """Run a program and return the beginning of what it wrote.

    Raises ``subprocess.TimeoutExpired`` after stopping it and what it started. On Windows that is
    more than one program whenever ``argv`` names a ``.cmd`` file. Its output goes to files: a pipe
    is read until every program that has it ends, so one that lives on could not be left behind.
    The caller has checked every argument.
    """
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        with subprocess.Popen(  # noqa: S603 - arguments checked by the caller
            argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=err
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
    if os.name == "nt":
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


def _output() -> int:
    """Where a program's own output goes. Never BoomStack's stdout, which holds only the report.

    The program writes straight to BoomStack's stderr when that is a real file descriptor;
    otherwise its output is captured and copied to stderr afterwards.
    """
    try:
        return sys.stderr.fileno()
    except (AttributeError, OSError, ValueError, io.UnsupportedOperation):
        return subprocess.PIPE


def run_install(
    name: str, argv: list[str], *, cwd: Path, env: Mapping[str, str], timeout_s: int
) -> tuple[int | None, str]:
    """The exit code (None if it could not run or was stopped) and a description.

    The caller has checked every argument; ``name`` is what the description calls the program.
    """
    sys.stdout.flush()
    sys.stderr.flush()
    output = _output()
    try:
        completed = subprocess.run(  # noqa: S603 - arguments checked by the caller
            argv,
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=output,
            timeout=timeout_s,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return None, f"{name} did not finish within {timeout_s} seconds and was stopped"
    except OSError as exc:
        return None, f"{name} could not be started: {exc.strerror or type(exc).__name__}"
    if output == subprocess.PIPE and completed.stdout:
        sys.stderr.write(completed.stdout.decode("utf-8", "replace"))
    if completed.returncode != 0:
        return completed.returncode, f"{name} install failed with exit code {completed.returncode}"
    return 0, f"{name} install finished"
