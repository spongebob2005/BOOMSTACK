"""Findings from the package's publication history in the registry.

These are context signals: a new package, a new publisher or a sudden major-version jump is common
in malicious packages (new accounts, taken-over accounts, dependency confusion) and also in
legitimate ones, so the severities are low or medium placeholders. Local tarballs have no registry
history, and the plugin reports itself as skipped for them.

A fact the registry does not give, or gives in a form that cannot be read, only turns off the check
that needed it; it is never treated as evidence of safety or of risk.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from datetime import datetime, timedelta

from ...models import (
    Evidence,
    PackageHistory,
    PluginFinding,
    Release,
    Severity,
    Timestamp,
)
from ..base import HISTORY_NOT_READ, AnalysisContext, SkipPlugin, make_finding

NEW_PACKAGE_DAYS = 30
RECENT_VERSION_DAYS = 3
FEW_VERSIONS = 2
PUBLISHER_LOOKBACK = 5
SUSPICIOUS_MAJOR = 50
MAJOR_JUMP = 10
# A version this much older than the scanned one shows how the package really counts. Without it,
# an attacker's second release would look ordinary beside the first.
ESTABLISHED_DAYS = 30
# "1!2.0" is version 2.0 in PyPI's notation. Longer numbers than this are not valid versions.
_VERSION_RE = re.compile(
    r"^(?:[0-9]{1,128}!)?([0-9]{1,128})(?![0-9])(?:\.([0-9]{1,128})(?![0-9]))?"
)


def _major(version: str) -> int | None:
    match = _VERSION_RE.match(version)
    return int(match.group(1)) if match else None


def _is_calendar_version(version: str, published: datetime) -> bool:
    """Whether the version is the date of its own release: "2026.1", "24.3.0" or "20241206"."""
    match = _VERSION_RE.match(version)
    if match is None:
        return False
    major, minor = match.groups()
    if len(major) == 2:
        # "24" alone is an ordinary number, so a month has to follow.
        return (
            abs(int(major) - published.year % 100) <= 1
            and minor is not None
            and 1 <= int(minor) <= 12
        )
    if len(major) not in (4, 6, 8, 10, 12, 14) or abs(int(major[:4]) - published.year) > 1:
        return False
    month, day = major[4:6] or "1", major[6:8] or "1"
    return 1 <= int(month) <= 12 and 1 <= int(day) <= 31


def _first_published(history: PackageHistory) -> Timestamp | None:
    """When the scanned version came out, which can be long before the scanned file."""
    version = history.release.version
    known = (r.published for r in history.releases if r.version == version and r.published)
    return next(known, history.release.published)


def _previous_releases(history: PackageHistory) -> list[Release]:
    """Versions published before the scanned one, newest first, by registry publish time."""
    current = _first_published(history)
    if current is None:
        return []
    earlier = [
        (r.published.at, r)
        for r in history.releases
        if r.version != history.release.version and r.published and r.published.at < current.at
    ]
    earlier.sort(key=lambda pair: (pair[0], pair[1].version), reverse=True)
    return [release for _, release in earlier]


class MetadataAnomalyPlugin:
    id = "metadata-anomaly"
    version = "0.1.0"
    mandatory = False
    ecosystems = frozenset({"npm", "pypi"})
    summary = "Registry history: package age, publishers, version jumps, repository"

    def analyse(self, context: AnalysisContext) -> Iterable[PluginFinding]:
        history = context.history
        if history is None:
            raise SkipPlugin(
                "no registry history for a local tarball" if context.is_local else HISTORY_NOT_READ
            )
        now = context.now
        source = history.source

        created = history.created
        if created and now - created.at < timedelta(days=NEW_PACKAGE_DAYS):
            age = (now - created.at).days
            yield self._finding(
                "meta.new_package",
                Severity.MEDIUM,
                source.created,
                f"created {created.text} ({age} days ago)",
                f"The package was first published less than {NEW_PACKAGE_DAYS} days ago.",
            )

        first = _first_published(history)
        published = history.release.published
        recent = timedelta(days=RECENT_VERSION_DAYS)
        if published and now - published.at < recent:
            # PyPI accepts more files for a version that is already in use.
            added = first is not None and published.at - first.at >= recent
            yield self._finding(
                "meta.new_version_recent",
                Severity.LOW,
                source.published,
                f"published {published.text}",
                f"This version was published less than {RECENT_VERSION_DAYS} days ago."
                if not added
                else f"The file was added less than {RECENT_VERSION_DAYS} days ago to a version "
                "that had been published before.",
            )

        if len(history.releases) <= FEW_VERSIONS:
            yield self._finding(
                "meta.few_versions",
                Severity.LOW,
                source.releases,
                f"{len(history.releases)} published version(s)",
                "The package has very few published versions.",
            )

        if history.has_repository is False:
            yield self._finding(
                "meta.no_repository",
                Severity.LOW,
                source.repository,
                "missing",
                "This version names no source repository.",
            )

        previous = _previous_releases(history)
        yield from self._publisher_change(history, previous[:PUBLISHER_LOOKBACK])
        yield from self._version_jump(Release(history.release.version, first), previous)

        if history.maintainers == 1:
            yield self._finding(
                "meta.single_maintainer",
                Severity.INFO,
                source.maintainers,
                "1 maintainer",
                "One account controls every release of this package.",
            )

    def _publisher_change(
        self, history: PackageHistory, previous: list[Release]
    ) -> Iterable[PluginFinding]:
        publisher = history.release.publisher
        earlier = {r.publisher for r in previous if r.publisher}
        if not publisher or not earlier or publisher in earlier:
            return
        # Co-maintainers take turns publishing; an account that is not even a listed maintainer
        # is the stronger sign of a hijacked or transferred package.
        yield self._finding(
            "meta.publisher_change",
            Severity.LOW if history.publisher_is_maintainer else Severity.MEDIUM,
            history.source.publisher,
            f"published by {publisher}; previous {len(previous)} by {', '.join(sorted(earlier))}",
            "This version was published by an account that published none of the previous "
            f"{len(previous)} versions.",
        )

    def _version_jump(self, release: Release, previous: list[Release]) -> Iterable[PluginFinding]:
        version, published = release.version, release.published
        major = _major(version)
        if major is None or (published and _is_calendar_version(version, published.at)):
            return
        # Only releases with a date are in the list, and only if this one has a date too.
        numbered = [(r, number) for r in previous if (number := _major(r.version)) is not None]
        earlier = [number for _, number in numbered]
        established = [
            number
            for r, number in numbered
            if published.at - r.published.at >= timedelta(days=ESTABLISHED_DAYS)
        ]
        # A package that has long counted this high is not suspicious, however high that is.
        if established:
            suspicious = major - max(established) >= MAJOR_JUMP
        else:
            suspicious = major >= SUSPICIOUS_MAJOR or (
                bool(earlier) and major - min(earlier) >= MAJOR_JUMP
            )
        if suspicious:
            highest = max(established or earlier, default=None)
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
