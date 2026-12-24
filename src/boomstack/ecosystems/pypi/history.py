"""Translate what PyPI says about a project into the ecosystem-neutral ``PackageHistory``.

The index lists files, not versions, and a file can be added to a version years after its release.
It does not say who uploaded a file or who maintains the project. It has no trace of files that
were deleted, so a project can be older than its history.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from urllib.parse import urlsplit

from packaging.version import Version

from ...deadline import NO_DEADLINE, Deadline
from ...models import HistorySource, PackageHistory, Release, Timestamp
from .core_metadata import CoreMetadata
from .filenames import parse_file_name
from .index import Project
from .select import Resolution

# The labels that mean source code, in the form without punctuation that the packaging
# specifications compare: https://packaging.python.org/specifications/well-known-project-urls
_SOURCE_LABELS = frozenset(
    {"source", "sourcecode", "repository", "github", "code", "repo", "gitlab", "git"}
)
_CODE_HOSTS = frozenset(
    {"github.com", "gitlab.com", "bitbucket.org", "codeberg.org", "git.sr.ht", "sourceforge.net"}
)


def package_history(
    project: Project,
    resolution: Resolution,
    metadata: CoreMetadata | None,
    deadline: Deadline = NO_DEADLINE,
) -> PackageHistory:
    """``release`` has the time of the chosen file, ``releases`` that of each version's first file.

    Raises ``OutOfTime``.
    """
    uploads: dict[Version, list[Timestamp | None]] = {}
    every: list[Timestamp | None] = []
    for file in project.files:
        deadline.check()
        uploaded = Timestamp.read(file.uploaded)
        every.append(uploaded)
        parsed = parse_file_name(file.name, project.name)
        if parsed is not None:
            uploads.setdefault(parsed.version, []).append(uploaded)
    # The same version can be written in several ways; the scanned one keeps the form it has.
    scanned = Version(resolution.version)
    path = metadata.path if metadata else "metadata"
    return PackageHistory(
        release=Release(resolution.version, Timestamp.read(resolution.file.uploaded)),
        releases=tuple(
            Release(resolution.version if version == scanned else str(version), _earliest(times))
            for version, times in uploads.items()
        ),
        created=_earliest(every),
        maintainers=None,
        publisher_is_maintainer=None,
        has_repository=_names_repository(metadata.project_urls) if metadata else None,
        source=HistorySource(
            created="files[].upload-time",
            published=f"files[{resolution.file.name}].upload-time",
            releases="files",
            publisher="",
            maintainers="",
            repository=f"{path}: Project-URL",
        ),
    )


def _earliest(times: Iterable[Timestamp | None]) -> Timestamp | None:
    """None if a time is missing, because that could be the earliest one."""
    known = list(times)
    if not known or None in known:
        return None
    return min(known, key=lambda time: time.at)


def _names_repository(urls: Iterable[tuple[str, str]]) -> bool | None:
    """None if there are addresses, but none that can be recognised as source code."""
    addresses = list(urls)
    if not addresses:
        return False
    if any(_is_source(label, address) for label, address in addresses):
        return True
    return None


def _is_source(label: str, address: str) -> bool:
    if re.sub(r"[\W_]+", "", label).lower() in _SOURCE_LABELS:
        return True
    try:
        host = urlsplit(address).hostname or ""
    except ValueError:
        return False
    return host.removeprefix("www.") in _CODE_HOSTS
