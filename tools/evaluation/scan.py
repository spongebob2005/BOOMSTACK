"""Scan the downloads inside a sandbox that has no network and sees only what it needs."""

from __future__ import annotations

import json
import multiprocessing
import shutil
import socket
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from unittest import mock

from boomstack.config import load_config
from boomstack.policy.engine import load_policy
from boomstack.scan import run_scan

from .fetch import is_intact, stored
from .likeness import sketch
from .repack import Unusable, pack, package_files

WORKERS = 6
MAX_MEMORY = 3 * 1024**3  # for one worker
INSIDE = "--inside-the-sandbox"


class NotIsolated(RuntimeError):
    pass


def require_isolation() -> None:
    """Refuse to go on where code could reach a network."""
    interfaces = {name for _, name in socket.if_nameindex()}
    if interfaces - {"lo"}:
        raise NotIsolated("samples are opened only in a sandbox without a network")


def scan_one(row: dict[str, Any], data: bytes) -> dict[str, Any]:
    result = {key: row[key] for key in ("id", "ecosystem", "label", "split", "name", "version")}
    result["tier"] = row.get("tier", "")
    if not is_intact(row, data):
        return result | {"unusable": "wrong hash"}
    try:
        kind, files = package_files(row, data)
    except Unusable as exc:
        return result | {"unusable": str(exc)}
    file_name, archive = pack(kind, files)
    started = time.perf_counter()
    # The scanner reads a file; here it gets the bytes, so that nothing is written to a disk.
    with mock.patch("boomstack.acquisition.pipeline._read_local", lambda path, cap_mb: archive):
        run = run_scan(
            f"./{file_name}",
            load_config(),
            load_policy(),
            "developer",
            package_manager="npm" if kind == "npm" else "pip",
        )
    seconds = time.perf_counter() - started
    assessment = run.evaluation.assessment
    signals = {
        (f.signal_id, f.severity.value if f.severity else "", f.confidence, bool(f.in_script))
        for f in assessment.findings
    }
    return (
        result
        | {
            "kind": kind,
            "size": len(archive),
            "seconds": round(seconds, 3),
            "score": round(assessment.risk_index, 6),
            "complete": assessment.complete,
            "action": run.evaluation.decision.action,
            "rules": sorted(assessment.rules_fired),
            "signals": sorted(signals, key=str),
        }
        | sketch(files, row["name"])
    )


def _limit_memory() -> None:
    import resource  # not on Windows, where only the tests of this module run

    resource.setrlimit(resource.RLIMIT_AS, (MAX_MEMORY, MAX_MEMORY))


def _work(task: tuple[dict[str, Any], str]) -> dict[str, Any]:
    row, folder = task
    path = stored(row, Path(folder))
    if not path.exists():
        return row | {"unusable": "not downloaded, or larger than 20 MB"}
    try:
        return scan_one(row, path.read_bytes())
    except Exception as exc:  # one broken download must not end the run; it is counted
        return {**row, "unusable": f"failed: {type(exc).__name__}"}


def _inside(selection: Path, folder: Path) -> None:
    require_isolation()
    rows = json.loads(selection.read_text("utf-8"))
    tasks = [(row, str(folder)) for row in rows]
    with multiprocessing.get_context("spawn").Pool(WORKERS, _limit_memory) as pool:
        for result in pool.imap_unordered(_work, tasks):
            print(json.dumps(result, sort_keys=True), flush=True)


def sandbox_command(selection: Path, folder: Path) -> list[str]:
    bwrap = shutil.which("bwrap")
    if bwrap is None:
        raise NotIsolated("bubblewrap (bwrap) is needed to open the samples")
    root = Path.cwd()
    visible = [Path(sys.prefix), root / "src", root / "tools", selection.resolve(), folder]
    binds = [part for path in visible for part in ("--ro-bind", str(path), str(path))]
    links = [
        part
        for name in ("bin", "sbin", "lib", "lib64")
        for part in ("--symlink", f"usr/{name}", f"/{name}")
    ]
    return [
        *(bwrap, "--unshare-all", "--die-with-parent", "--new-session", "--clearenv"),
        *("--ro-bind", "/usr", "/usr", *links, "--proc", "/proc", "--dev", "/dev"),
        *("--tmpfs", "/tmp", *binds, "--chdir", str(root), "--setenv", "HOME", "/tmp"),  # noqa: S108
        *(
            "--setenv",
            "PYTHONPATH",
            f"{root}:{root / 'src'}",
            "--setenv",
            "PYTHONDONTWRITEBYTECODE",
            "1",
        ),
        *(
            sys.executable,
            "-m",
            "tools.evaluation.scan",
            INSIDE,
            str(selection.resolve()),
            str(folder),
        ),
    ]


def scan_all(selection: Path, folder: Path) -> Iterator[dict[str, Any]]:
    command = sandbox_command(selection, folder)
    with subprocess.Popen(command, stdout=subprocess.PIPE, text=True, encoding="utf-8") as process:  # noqa: S603
        yield from map(json.loads, process.stdout)
    if process.returncode:
        raise RuntimeError(f"the sandbox ended with code {process.returncode}")


if __name__ == "__main__" and sys.argv[1:2] == [INSIDE]:
    _inside(Path(sys.argv[2]), Path(sys.argv[3]))
