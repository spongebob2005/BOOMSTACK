"""Run a package manager without letting the project it installs into take part."""

from __future__ import annotations

import io
import os
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path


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
