"""Translate a packument into the ecosystem-neutral ``PackageHistory``.

A packument is untrusted. A field with an unexpected type or an unreadable date becomes None, so
the check that needed it has nothing to work with; translating never raises.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from ...models import EarlierVersion, HistorySource, PackageHistory, Release, Timestamp
from ..earlier import version_before
from .manifest import dependencies_of
from .spec import is_preview, version_order


def package_history(packument: Mapping[str, Any], version: str) -> PackageHistory:
    times = _table(packument.get("time"))
    versions = _table(packument.get("versions"))
    entry = _table(versions.get(version))
    publisher = _account(entry.get("_npmUser"))
    release = Release(version, Timestamp.read(times.get(version)), publisher, _build_record(entry))
    releases = tuple(
        Release(
            v,
            Timestamp.read(times.get(v)),
            _account(_table(e).get("_npmUser")),
            _build_record(_table(e)),
        )
        for v, e in versions.items()
    )
    listed = entry.get("maintainers")
    maintainers = packument.get("maintainers")
    return PackageHistory(
        release=release,
        releases=releases,
        created=Timestamp.read(times.get("created")),
        maintainers=len(maintainers) if isinstance(maintainers, list) else None,
        publisher_is_maintainer=any(_account(m) == publisher for m in listed)
        if publisher is not None and isinstance(listed, list)
        else None,
        has_repository=_names_repository(versions.get(version)),
        source=HistorySource(
            created="time.created",
            published=f"time.{version}",
            releases="versions",
            publisher=f"versions.{version}._npmUser",
            maintainers="maintainers",
            repository=f"versions.{version}.repository",
            build_record=f"versions.{version}.dist.attestations",
        ),
        earlier=_earlier(release, releases, versions),
    )


def _earlier(
    release: Release, releases: tuple[Release, ...], versions: Mapping[str, Any]
) -> EarlierVersion | None:
    found = version_before(release, releases, version_order, is_preview)
    if found is None:
        return None
    entry = _table(versions.get(found.version))
    return EarlierVersion(found.version, dependencies_of(entry), f"versions.{found.version}")


def _build_record(entry: Mapping[str, Any]) -> bool | None:
    """Whether the registry names one. Its signature is not checked."""
    dist = entry.get("dist")
    if not isinstance(dist, dict):
        return None
    return bool(_table(dist.get("attestations")).get("provenance"))


def _table(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, dict) else {}


def _account(value: Any) -> str | None:
    name = _table(value).get("name")
    return name if isinstance(name, str) and name else None


def _names_repository(entry: Any) -> bool | None:
    """Whether a version names its repository, as a string or as an object with a ``url``."""
    if not isinstance(entry, dict):
        return None
    value = entry.get("repository")
    if isinstance(value, dict):
        value = value.get("url")
    if value is None:
        return False
    return bool(value.strip()) if isinstance(value, str) else None
