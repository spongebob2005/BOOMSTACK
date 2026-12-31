"""Translate PyPI's entry for a file and the metadata in the file into ``Manifest``.

PyPI offers the METADATA of a wheel as a file of its own, with a hash. pip reads that one to find
out what else to install, and then installs the wheel, whose own METADATA is what everybody sees
afterwards. For a source distribution there is no such file.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Iterator

from packaging.markers import InvalidMarker, Marker, UndefinedEnvironmentName
from packaging.requirements import InvalidRequirement, Requirement

from ...deadline import NO_DEADLINE, Deadline
from ...models import ArchiveContents, Dependency, Manifest, Manifests
from .core_metadata import DIST_INFO, CoreMetadata
from .select import Resolution
from .spec import canonical_name, canonical_version

# Longer than any real one. The time limit cannot be checked while a single one is read.
_MAX_REQUIREMENT_LENGTH = 5000
_OPERAND = r"""("[^"]*"|'[^']*'|\b\w+)"""
_COMPARISON_RE = re.compile(rf"{_OPERAND} (?:[<>=!~]+|in|not in) {_OPERAND}")
_ALWAYS_TRUE = 'python_version >= "0"'


def read_manifests(
    contents: ArchiveContents,
    metadata: CoreMetadata | None,
    resolution: Resolution | None,
    deadline: Deadline = NO_DEADLINE,
) -> Manifests:
    """``resolution`` is None for a local file, which the index does not describe.

    Raises ``OutOfTime``.
    """
    listed = None
    if resolution is not None:
        listed = Manifest(
            source=f"files[{resolution.file.name}]",
            name=canonical_name(resolution.name),
            version=canonical_version(resolution.version),
            sha256=resolution.file.metadata_sha256,
        )
    packaged = () if metadata is None else tuple(_packaged(contents, metadata, deadline))
    return Manifests(listed, packaged)


def dependencies_of(
    requirements: Iterable[str], deadline: Deadline = NO_DEADLINE
) -> tuple[Dependency, ...]:
    """What ``Requires-Dist`` names. Raises ``OutOfTime``."""
    found = []
    for text in dict.fromkeys(requirements):
        deadline.check()
        found.append(_dependency(text.strip()))
    return tuple(found)


def _dependency(text: str) -> Dependency:
    try:
        if len(text) > _MAX_REQUIREMENT_LENGTH:
            raise InvalidRequirement("too long")
        requirement = Requirement(text)
    except InvalidRequirement:
        # pip refuses it, or an old pip reads it in its own way. It must not vanish.
        return Dependency(text[:_MAX_REQUIREMENT_LENGTH], "")
    wanted = requirement.url or str(requirement.specifier)
    kind = "extra" if _needs_an_extra(requirement.marker) else "required"
    return Dependency(canonical_name(requirement.name), wanted, kind)


def _needs_an_extra(marker: Marker | None) -> bool:
    """Whether no system installs it unless somebody asks for an extra.

    A marker can name an extra and still hold without one, as ``os_name == "nt" or extra == "x"``.
    So every comparison with something else counts as true here.
    """
    text = str(marker or "")
    if "extra" not in text:
        return False
    text = _COMPARISON_RE.sub(lambda m: m[0] if "extra" in m.groups() else _ALWAYS_TRUE, text)
    try:
        return not Marker(text).evaluate({"extra": ""})
    except (InvalidMarker, UndefinedEnvironmentName):
        return False


def _packaged(
    contents: ArchiveContents, metadata: CoreMetadata, deadline: Deadline
) -> Iterator[Manifest]:
    folder = metadata.path.rpartition("/")[0]
    if folder.endswith(DIST_INFO):
        # For an installed package, pip and Python read the name and the version from here. Like
        # them, this splits at the first hyphen: the format wants a hyphen of the name to be
        # written as an underscore, and what pip gets from a folder without that is the point.
        name, _, version = folder.removesuffix(DIST_INFO).partition("-")
        yield Manifest(folder, canonical_name(name), canonical_version(version))
    entry = contents.get(metadata.path)
    raw = entry.data if entry.data is not None else (entry.text or "").encode()
    names = tuple(dict.fromkeys(map(canonical_name, metadata.names))) or (None,)
    versions = tuple(dict.fromkeys(map(canonical_version, metadata.versions))) or (None,)
    yield Manifest(
        source=metadata.path,
        name=names[0],
        version=versions[0],
        dependencies=dependencies_of(metadata.requires_dist, deadline),
        sha256=hashlib.sha256(raw).hexdigest(),
        is_before_build=not folder.endswith(DIST_INFO),
    )
    # A field can be repeated, and tools differ in which one counts. These only say what is
    # different: with the dependencies in each, thousands of them would hold up the scan.
    for name in names[1:]:
        yield Manifest(metadata.path, name, versions[0])
    for version in versions[1:]:
        yield Manifest(metadata.path, names[0], version)
