"""A real Bun for tests, and lockfiles as it writes them."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from boomstack.acquisition.integrity import compute_sri
from boomstack.installers.bun import own_environment

# Its own installer changes PATH only for terminals that are opened later.
_USUAL_PLACE = Path.home() / ".bun" / "bin"
_FOUND = shutil.which("bun.exe" if os.name == "nt" else "bun") or shutil.which(
    "bun", path=str(_USUAL_PLACE)
)
BUN = Path(_FOUND) if _FOUND else None
HASH = compute_sri(b"a package")
REGISTRY = "https://registry.example"


def environment() -> dict[str, str]:
    """For a Bun that only reaches this machine, as tests set a proxy that does not exist."""
    return {**os.environ, "NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1"}


def run_bun(project: Path, home: Path, registry: str, *arguments: str) -> None:
    """Run the real Bun. Everything it can install is handmade."""
    home.mkdir(exist_ok=True)
    settings = home / "none.toml"
    settings.touch()
    options = ("--ignore-scripts", f"--config={settings}", f"--registry={registry}/")
    subprocess.run(  # noqa: S603
        [str(BUN), *arguments, *options],
        cwd=project,
        env=own_environment(environment(), home),
        check=True,
        capture_output=True,
    )


def release(name: str, version: str = "1.0.0", url: str = "", **details: Any) -> list[Any]:
    """The value of a package from the registry."""
    return [f"{name}@{version}", url, details, HASH]


def write_lock(
    packages: Mapping[str, Any], *, workspaces: tuple[str, ...] = (), **fields: Any
) -> bytes:
    """As Bun does, with a comma after the last element of every list that has its own lines."""
    lock = {
        "lockfileVersion": 2,
        "configVersion": 1,
        "workspaces": {place: {"name": place or "app"} for place in ("", *workspaces)},
        **fields,
        "packages": dict(packages),
    }
    return json.dumps(lock, indent=2).replace("\n  }", ",\n  }").encode()
