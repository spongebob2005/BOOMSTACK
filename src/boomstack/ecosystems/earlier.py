"""Which version to compare a release with, to see what is new in it."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from datetime import timedelta
from typing import Any

from ..models import Release

# Whoever takes over a package can publish twice in a row, so that the second release has nothing
# new. So a version counts for more if it had been out for this long when the scanned one came.
SETTLED_AFTER = timedelta(days=3)


def version_before(
    scanned: Release,
    releases: Iterable[Release],
    order: Callable[[str], Any],
    is_preview: Callable[[str], bool],
) -> Release | None:
    """The highest version below the scanned one that was out before it.

    A package can have several lines that go on side by side, so the last one published can be of
    another line. Versions without a date only count if there is no other, and previews such as
    release candidates only if there is no finished version.
    """
    place = order(scanned.version)
    best: tuple[tuple[Any, ...], Release] | None = None
    for release in releases:
        rank = order(release.version)
        if not rank < place:
            continue
        settled = False
        if scanned.published and release.published:
            age = scanned.published.at - release.published.at
            if age <= timedelta():
                continue
            settled = age >= SETTLED_AFTER
        key = (settled, release.published is not None, not is_preview(release.version), rank)
        if best is None or key > best[0]:
            best = (key, release)
    return best[1] if best else None
