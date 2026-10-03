"""
interceptor.py
---------------
Step 2 of the build order: pass-through interception.

Every install request flows through here FIRST. Right now there is no
scoring and no blocking (that's Step 3) — this module just proves the
interception point works: it captures the package name/version/metadata
and logs it *before* anything is actually installed.

Log format is JSON Lines (one JSON object per event) written to
~/.boomstack/events.log, so the future risk-scoring engine and dashboard
can both read the same append-only log without any extra plumbing.
"""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import registry

LOG_DIR = Path.home() / ".boomstack"
LOG_FILE = LOG_DIR / "events.log"


def _log_event(event: dict) -> None:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    event["timestamp"] = datetime.now(timezone.utc).isoformat()
    with LOG_FILE.open("a") as f:
        f.write(json.dumps(event) + "\n")


def _print_metadata(meta: dict) -> None:
    click_echo = print  # kept separate so cli.py can swap in click.echo later
    click_echo(f"  name            : {meta['name']}")
    click_echo(f"  ecosystem       : {meta['ecosystem']}")
    click_echo(f"  latest_version  : {meta['latest_version']}")
    click_echo(f"  num_versions    : {meta['num_versions']}")
    if meta["ecosystem"] == "npm":
        click_echo(f"  maintainers     : {', '.join(filter(None, meta['maintainers'])) or '-'}")
        click_echo(f"  has_install_scr : {meta['has_install_scripts']}")
        click_echo(f"  first_published : {meta['time_created']}")
    elif meta["ecosystem"] == "pip":
        click_echo(f"  author          : {meta['author'] or '-'}")
        click_echo(f"  home_page       : {meta['home_page'] or '-'}")


def intercept_npm(package: str, execute: bool) -> int:
    print(f"[boomstack] intercepted: npm install {package}")
    try:
        meta = registry.fetch_npm_metadata(package)
    except registry.RegistryError as e:
        print(f"[boomstack] metadata fetch failed: {e}", file=sys.stderr)
        _log_event({"action": "install", "ecosystem": "npm", "package": package, "status": "metadata_fetch_failed"})
        return 1

    _print_metadata(meta)
    _log_event({"action": "install", "status": "intercepted", **meta})

    print("[boomstack] no risk engine wired in yet (Step 3) \u2014 allowing by default")
    if not execute:
        print("[boomstack] dry-run only. Re-run with --execute to actually install.")
        return 0

    result = subprocess.run(["npm", "install", package])
    return result.returncode


def intercept_pip(package: str, execute: bool) -> int:
    print(f"[boomstack] intercepted: pip install {package}")
    try:
        meta = registry.fetch_pypi_metadata(package)
    except registry.RegistryError as e:
        print(f"[boomstack] metadata fetch failed: {e}", file=sys.stderr)
        _log_event({"action": "install", "ecosystem": "pip", "package": package, "status": "metadata_fetch_failed"})
        return 1

    _print_metadata(meta)
    _log_event({"action": "install", "status": "intercepted", **meta})

    print("[boomstack] no risk engine wired in yet (Step 3) \u2014 allowing by default")
    if not execute:
        print("[boomstack] dry-run only. Re-run with --execute to actually install.")
        return 0

    result = subprocess.run([sys.executable, "-m", "pip", "install", package])
    return result.returncode
