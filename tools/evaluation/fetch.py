"""Download the chosen packages, unopened, to a folder outside the repository.

A malicious sample stays the encrypted archive that the dataset publishes. Every download is checked
against the hash in the selection.
"""

from __future__ import annotations

import base64
import hashlib
import os
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import requests

from .select import MAX_BYTES


def is_intact(row: dict[str, Any], data: bytes) -> bool:
    if "git_sha" in row:
        blob = b"blob %d\0%b" % (len(data), data)
        return hashlib.sha1(blob, usedforsecurity=False).hexdigest() == row["git_sha"]
    if "sha256" in row:
        return hashlib.sha256(data).hexdigest() == row["sha256"]
    if row["integrity"].startswith("sha512-"):
        digest = base64.b64encode(hashlib.sha512(data).digest()).decode()
        return row["integrity"].split()[0] == f"sha512-{digest}"
    return hashlib.sha1(data, usedforsecurity=False).hexdigest() == row["shasum"]


def stored(row: dict[str, Any], folder: Path) -> Path:
    """Where a download is kept, named after its hash."""
    return folder / f"{row.get('git_sha') or row.get('sha256') or row['shasum']}.bin"


def fetch(row: dict[str, Any], folder: Path) -> str:
    """Download one package; returns what went wrong, or an empty string."""
    path = stored(row, folder)
    if path.exists() and is_intact(row, path.read_bytes()):
        return ""
    try:
        with requests.get(
            row["url"], headers={"User-Agent": "package-evaluation"}, timeout=60, stream=True
        ) as response:
            response.raise_for_status()
            data = bytearray()
            for part in response.iter_content(1 << 16):
                data += part
                if len(data) > MAX_BYTES:
                    return "too large"
    except requests.RequestException as exc:
        status = getattr(exc.response, "status_code", "")
        return f"{type(exc).__name__} {status}".strip()
    if not is_intact(row, bytes(data)):
        return "wrong hash"
    partial = path.with_suffix(".part")
    partial.write_bytes(data)
    os.replace(partial, path)
    return ""


def fetch_patiently(row: dict[str, Any], folder: Path) -> str:
    """Like ``fetch``, with pauses: servers refuse many downloads in a short time."""
    for pause in (0, 5, 20, 60):
        time.sleep(pause)
        problem = fetch(row, folder)
        if problem in ("", "too large"):
            break
    return problem


def fetch_all(rows: list[dict[str, Any]], folder: Path) -> dict[str, str]:
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    with ThreadPoolExecutor(6) as pool:
        problems = pool.map(lambda row: fetch_patiently(row, folder), rows)
        return {row["id"]: problem for row, problem in zip(rows, problems, strict=True) if problem}
