"""
registry.py
-----------
Talks to the real package registries (npm, PyPI) to pull metadata about a
package BEFORE it gets installed. This is the raw material the risk-scoring
engine (Step 3, not built yet) will eventually score. For now we just fetch
and return it.
"""

from __future__ import annotations

import requests

NPM_REGISTRY = "https://registry.npmjs.org"
PYPI_REGISTRY = "https://pypi.org/pypi"

TIMEOUT = 10  # seconds — don't let a slow registry hang the install forever


class RegistryError(RuntimeError):
    """Raised when we can't fetch metadata for a package."""


def fetch_npm_metadata(package: str) -> dict:
    """
    Fetch package metadata from the npm registry.
    Returns a small, normalized dict — not the full raw registry payload —
    since that's what the rest of boomstack will actually consume.
    """
    url = f"{NPM_REGISTRY}/{package}"
    resp = requests.get(url, timeout=TIMEOUT)
    if resp.status_code == 404:
        raise RegistryError(f"npm package '{package}' not found in registry")
    resp.raise_for_status()
    data = resp.json()

    latest = data.get("dist-tags", {}).get("latest", "unknown")
    latest_version_info = data.get("versions", {}).get(latest, {})

    return {
        "ecosystem": "npm",
        "name": data.get("name", package),
        "latest_version": latest,
        "maintainers": [m.get("name") for m in data.get("maintainers", [])],
        "num_versions": len(data.get("versions", {})),
        "time_created": data.get("time", {}).get("created"),
        "time_latest_publish": data.get("time", {}).get(latest),
        "has_install_scripts": bool(
            latest_version_info.get("scripts", {}).get("preinstall")
            or latest_version_info.get("scripts", {}).get("install")
            or latest_version_info.get("scripts", {}).get("postinstall")
        ),
        "repository": (data.get("repository") or {}).get("url"),
    }


def fetch_pypi_metadata(package: str) -> dict:
    """Fetch package metadata from the PyPI JSON API."""
    url = f"{PYPI_REGISTRY}/{package}/json"
    resp = requests.get(url, timeout=TIMEOUT)
    if resp.status_code == 404:
        raise RegistryError(f"PyPI package '{package}' not found in registry")
    resp.raise_for_status()
    data = resp.json()

    info = data.get("info", {})
    releases = data.get("releases", {})

    return {
        "ecosystem": "pip",
        "name": info.get("name", package),
        "latest_version": info.get("version", "unknown"),
        "author": info.get("author") or info.get("author_email"),
        "num_versions": len(releases),
        "home_page": info.get("home_page") or info.get("project_url"),
        "requires_dist": info.get("requires_dist") or [],
    }
