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
from datetime import timedelta

from ...models import Evidence, PackageHistory, PluginFinding, Release, Severity
from ..base import AnalysisContext, SkipPlugin, make_finding

NEW_PACKAGE_DAYS = 30
RECENT_VERSION_DAYS = 3
FEW_VERSIONS = 2
PUBLISHER_LOOKBACK = 5
SUSPICIOUS_MAJOR = 50
MAJOR_JUMP = 10
_MAJOR_RE = re.compile(r"^([0-9]{1,9})\.")


def _major(version: str) -> int | None:
    match = _MAJOR_RE.match(version)
    return int(match.group(1)) if match else None


def _previous_releases(history: PackageHistory) -> list[Release]:
    """Versions published before the scanned one, newest first, by registry publish time."""
    current = history.release.published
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
    ecosystems = frozenset({"npm"})
    summary = "Registry history: package age, publishers, version jumps, repository"

    def analyse(self, context: AnalysisContext) -> Iterable[PluginFinding]:
        history = context.history
        if history is None:
            raise SkipPlugin("no registry history for a local tarball")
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

        published = history.release.published
        if published and now - published.at < timedelta(days=RECENT_VERSION_DAYS):
            yield self._finding(
                "meta.new_version_recent",
                Severity.LOW,
                source.published,
                f"published {published.text}",
                f"This version was published less than {RECENT_VERSION_DAYS} days ago.",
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
        yield from self._version_jump(history.release.version, previous)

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

    def _version_jump(self, version: str, previous: list[Release]) -> Iterable[PluginFinding]:
        major = _major(version)
        if major is None:
            return
        earlier = [m for r in previous if (m := _major(r.version)) is not None]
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
