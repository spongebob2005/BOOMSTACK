"""Metadata of a PyPI project, for ``boomstack install pip``.

pip installs are not gated in this version: installing a source distribution runs its build
code, and BoomStack has no analyser for Python packages yet. The command therefore only shows
what PyPI says about the project and installs nothing.

The request goes through the same fetcher as npm downloads: HTTPS to pypi.org only, no
redirects, and a byte cap. The name is checked against the PEP 508 name grammar first, so it
cannot change the path of the URL.
"""

from __future__ import annotations

import re
from typing import Any

from ..acquisition.fetch import Fetcher, FetchError
from ..untrusted import parse_json

PYPI = "https://pypi.org"
# The JSON for projects with thousands of releases runs to several megabytes.
MAX_METADATA_BYTES = 32 * 1024 * 1024
_NAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$")
_MAX_NAME_LENGTH = 200
# Values are shown in the terminal; longer ones are cut.
_MAX_VALUE = 200


class PypiNameError(ValueError):
    """The name is not a valid PyPI project name."""


def normalise(name: str) -> str:
    """The PEP 503 form PyPI serves without a redirect."""
    if len(name) > _MAX_NAME_LENGTH or not _NAME_RE.match(name):
        raise PypiNameError(f"not a valid PyPI project name: {name!r}")
    return re.sub(r"[-_.]+", "-", name).lower()


def _text(value: Any) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    value = value.strip()
    return value if len(value) <= _MAX_VALUE else value[:_MAX_VALUE] + "..."


def fetch_metadata(name: str, fetcher: Fetcher) -> dict[str, Any]:
    """A short summary of the project; raises ``PypiNameError`` or ``FetchError``."""
    url = f"{PYPI}/pypi/{normalise(name)}/json"
    body = fetcher.get(url, accept="application/json", max_bytes=MAX_METADATA_BYTES)
    # A proxy error page or a cut-off body is a failed fetch, not a project with no metadata.
    try:
        data = parse_json(body)
    except ValueError as exc:
        raise FetchError("PyPI's answer is not valid JSON") from exc
    info = data.get("info") if isinstance(data, dict) else None
    if not isinstance(info, dict):
        raise FetchError("PyPI's answer has no project information")
    releases = data.get("releases")
    requires = info.get("requires_dist")
    project_urls = info.get("project_urls")
    home = info.get("home_page") or (
        project_urls.get("Homepage") if isinstance(project_urls, dict) else None
    )
    return {
        "name": _text(info.get("name")) or normalise(name),
        "latest_version": _text(info.get("version")),
        "summary": _text(info.get("summary")),
        "author": _text(info.get("author")) or _text(info.get("author_email")),
        "releases": len(releases) if isinstance(releases, dict) else None,
        "dependencies": len(requires) if isinstance(requires, list) else 0,
        "home_page": _text(home),
    }
