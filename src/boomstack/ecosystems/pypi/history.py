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
from ..earlier import version_before
from .core_metadata import CoreMetadata
from .filenames import parse_file_name
from .index import IndexFile, Project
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
    recorded: dict[Version, list[bool | None]] = {}
    every: list[Timestamp | None] = []
    for file in project.files:
        deadline.check()
        uploaded = Timestamp.read(file.uploaded)
        every.append(uploaded)
        parsed = parse_file_name(file.name, project.name)
        if parsed is not None:
            uploads.setdefault(parsed.version, []).append(uploaded)
            recorded.setdefault(parsed.version, []).append(file.build_record)
    # The same version can be written in several ways; the scanned one keeps the form it has.
    scanned = Version(resolution.version)
    path = metadata.path if metadata else "metadata"
    return PackageHistory(
        release=Release(
            resolution.version,
            Timestamp.read(resolution.file.uploaded),
            build_record=resolution.file.build_record,
        ),
        releases=tuple(
            Release(
                resolution.version if version == scanned else str(version),
                _earliest(times),
                build_record=_any_record(recorded[version]),
            )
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
            build_record=f"files[{resolution.file.name}].provenance",
        ),
    )


def version_before_this(history: PackageHistory) -> str | None:
    found = version_before(
        history.release, history.releases, Version, lambda text: Version(text).is_prerelease
    )
    return found.version if found else None


def first_wheel(project: Project, version: str) -> IndexFile | None:
    """The wheel of ``version`` that was there first, as others can be added at any time.

    Only among those whose metadata the index has as a separate file.
    """
    wanted = Version(version)
    first: tuple[tuple[bool, float], IndexFile] | None = None
    for file in project.files:
        if file.metadata_sha256 is None:
            continue
        parsed = parse_file_name(file.name, project.name)
        if parsed is None or parsed.kind != "wheel" or parsed.version != wanted:
            continue
        uploaded = Timestamp.read(file.uploaded)
        key = (uploaded is None, uploaded.at.timestamp() if uploaded else 0.0)
        if first is None or key < first[0]:
            first = (key, file)
    return first[1] if first else None


def _any_record(files: Iterable[bool | None]) -> bool | None:
    known = [record for record in files if record is not None]
    return any(known) if known else None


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
