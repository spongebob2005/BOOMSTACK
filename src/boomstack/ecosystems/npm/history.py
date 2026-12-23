"""Translate a packument into the ecosystem-neutral ``PackageHistory``.

A packument is untrusted. A field with an unexpected type or an unreadable date becomes None, so
the check that needed it has nothing to work with; translating never raises.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from typing import Any

from ...models import HistorySource, PackageHistory, Release, Timestamp


def package_history(packument: Mapping[str, Any], version: str) -> PackageHistory:
    times = _table(packument.get("time"))
    versions = _table(packument.get("versions"))
    entry = _table(versions.get(version))
    publisher = _account(entry.get("_npmUser"))
    listed = entry.get("maintainers")
    maintainers = packument.get("maintainers")
    return PackageHistory(
        release=Release(version, _timestamp(times.get(version)), publisher),
        releases=tuple(
            Release(v, _timestamp(times.get(v)), _account(_table(e).get("_npmUser")))
            for v, e in versions.items()
        ),
        created=_timestamp(times.get("created")),
        maintainers=len(maintainers) if isinstance(maintainers, list) else None,
        publisher_is_maintainer=publisher is not None
        and isinstance(listed, list)
        and any(_account(m) == publisher for m in listed),
        has_repository=bool(entry.get("repository")),
        source=HistorySource(
            created="time.created",
            published=f"time.{version}",
            releases="versions",
            publisher=f"versions.{version}._npmUser",
            maintainers="maintainers",
            repository=f"versions.{version}.repository",
        ),
    )


def _table(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, dict) else {}


def _account(value: Any) -> str | None:
    name = _table(value).get("name")
    return name if isinstance(name, str) and name else None


def _timestamp(value: Any) -> Timestamp | None:
    if not isinstance(value, str):
        return None
    try:
        moment = datetime.fromisoformat(value)
    except ValueError:
        return None
    # Without a timezone it cannot be compared with the scan's clock.
    return Timestamp(moment, value) if moment.tzinfo is not None else None
