"""Findings from the package's publication history in the registry.

These are context signals: a new package, a new publisher or a sudden major-version jump is common
in malicious packages (new accounts, taken-over accounts, dependency confusion) and also in
legitimate ones, so the severities are low or medium placeholders. Local tarballs have no registry
history, and the plugin reports itself as skipped for them.

Packument fields are untrusted. A field with an unexpected type or an unparseable date only turns
off the check that needed it; it is never treated as evidence of safety or of risk.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from datetime import datetime, timedelta
from typing import Any

from ...models import Evidence, PluginFinding, Severity
from ..base import AnalysisContext, SkipPlugin, make_finding

NEW_PACKAGE_DAYS = 30
RECENT_VERSION_DAYS = 3
FEW_VERSIONS = 2
PUBLISHER_LOOKBACK = 5
SUSPICIOUS_MAJOR = 50
MAJOR_JUMP = 10
_MAJOR_RE = re.compile(r"^(\d{1,9})\.")


def _when(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        moment = datetime.fromisoformat(value)
    except ValueError:
        return None
    return moment if moment.tzinfo is not None else None


def _publisher(entry: Any) -> str | None:
    if not isinstance(entry, dict):
        return None
    user = entry.get("_npmUser")
    name = user.get("name") if isinstance(user, dict) else None
    return name if isinstance(name, str) and name else None


def _major(version: str) -> int | None:
    match = _MAJOR_RE.match(version)
    return int(match.group(1)) if match else None


class MetadataAnomalyPlugin:
    id = "metadata-anomaly"
    version = "0.1.0"
    mandatory = False
    summary = "Registry history: package age, publishers, version jumps, repository"

    def analyse(self, context: AnalysisContext) -> Iterable[PluginFinding]:
        packument = context.packument
        if packument is None:
            raise SkipPlugin("no registry history for a local tarball")
        version = context.identity.version
        times = packument.get("time") if isinstance(packument.get("time"), dict) else {}
        versions = packument.get("versions") if isinstance(packument.get("versions"), dict) else {}
        entry = versions.get(version) if isinstance(versions.get(version), dict) else {}
        now = context.now

        created = _when(times.get("created"))
        if created and now - created < timedelta(days=NEW_PACKAGE_DAYS):
            age = (now - created).days
            yield self._finding(
                "meta.new_package",
                Severity.MEDIUM,
                "time.created",
                f"created {times['created']} ({age} days ago)",
                f"The package was first published less than {NEW_PACKAGE_DAYS} days ago.",
            )

        published = _when(times.get(version))
        if published and now - published < timedelta(days=RECENT_VERSION_DAYS):
            yield self._finding(
                "meta.new_version_recent",
                Severity.LOW,
                f"time.{version}",
                f"published {times[version]}",
                f"This version was published less than {RECENT_VERSION_DAYS} days ago.",
            )

        if len(versions) <= FEW_VERSIONS:
            yield self._finding(
                "meta.few_versions",
                Severity.LOW,
                "versions",
                f"{len(versions)} published version(s)",
                "The package has very few published versions.",
            )

        repository = entry.get("repository")
        if not repository:
            yield self._finding(
                "meta.no_repository",
                Severity.LOW,
                f"versions.{version}.repository",
                "missing",
                "This version names no source repository.",
            )

        yield from self._publisher_change(version, versions, times, entry)
        yield from self._version_jump(version, versions, times)

        maintainers = packument.get("maintainers")
        if isinstance(maintainers, list) and len(maintainers) == 1:
            yield self._finding(
                "meta.single_maintainer",
                Severity.INFO,
                "maintainers",
                "1 maintainer",
                "One account controls every release of this package.",
            )

    def _previous_versions(
        self, version: str, versions: Mapping[str, Any], times: Mapping[str, Any]
    ) -> list[str]:
        """Versions published before this one, newest first, by registry publish time."""
        current = _when(times.get(version))
        if current is None:
            return []
        dated = [
            (moment, v)
            for v in versions
            if v != version and (moment := _when(times.get(v))) is not None and moment < current
        ]
        return [v for _, v in sorted(dated, reverse=True)]

    def _publisher_change(
        self,
        version: str,
        versions: Mapping[str, Any],
        times: Mapping[str, Any],
        entry: Mapping[str, Any],
    ) -> Iterable[PluginFinding]:
        publisher = _publisher(entry)
        previous = self._previous_versions(version, versions, times)[:PUBLISHER_LOOKBACK]
        earlier = {p for v in previous if (p := _publisher(versions.get(v)))}
        if not publisher or not earlier or publisher in earlier:
            return
        maintainers = entry.get("maintainers")
        listed = isinstance(maintainers, list) and any(
            isinstance(m, dict) and m.get("name") == publisher for m in maintainers
        )
        # Co-maintainers take turns publishing; an account that is not even a listed maintainer
        # is the stronger sign of a hijacked or transferred package.
        yield self._finding(
            "meta.publisher_change",
            Severity.LOW if listed else Severity.MEDIUM,
            f"versions.{version}._npmUser",
            f"published by {publisher}; previous {len(previous)} by {', '.join(sorted(earlier))}",
            "This version was published by an account that published none of the previous "
            f"{len(previous)} versions.",
        )

    def _version_jump(
        self, version: str, versions: Mapping[str, Any], times: Mapping[str, Any]
    ) -> Iterable[PluginFinding]:
        major = _major(version)
        if major is None:
            return
        previous = self._previous_versions(version, versions, times)
        earlier = [m for v in previous if (m := _major(v)) is not None]
        highest = max(earlier, default=None)
        if major >= SUSPICIOUS_MAJOR or (highest is not None and major - highest >= MAJOR_JUMP):
            yield self._finding(
                "meta.version_jump",
                Severity.MEDIUM,
                "version",
                f"{version} (previous highest major: {highest if highest is not None else 'none'})",
                "The version number is unusually high or jumps many major versions, a pattern "
                "used in dependency-confusion attacks.",
            )

    def _finding(
        self, signal: str, severity: Severity, location: str, excerpt: str, explanation: str
    ) -> PluginFinding:
        return make_finding(
            self, signal, severity, 1.0, [Evidence("metadata", location, excerpt)], explanation
        )
