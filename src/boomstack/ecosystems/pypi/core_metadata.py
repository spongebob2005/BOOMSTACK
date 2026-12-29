"""What a wheel or a source distribution says about itself, and whether the index agrees.

The index and the file are separate documents. pip drops a file whose name, version or
``Requires-Python`` does not fit and goes on to another one, so a scan of such a file would be about
something that is not installed.

The metadata of a source distribution is only a statement: the metadata that counts is made when
pip builds it, by code of the package, and is not known without running that.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from email.parser import HeaderParser
from typing import Literal

from ...acquisition.archive import finding
from ...models import ArchiveContents, PluginFinding, Severity
from .select import Resolution
from .spec import canonical_name, canonical_version
from .target import PythonTarget

DIST_INFO = ".dist-info"


@dataclass(frozen=True, slots=True)
class CoreMetadata:
    """The fields are lists because a file can repeat them, and tools differ in which one counts."""

    path: str
    names: tuple[str, ...]
    versions: tuple[str, ...]
    requires_python: tuple[str, ...]
    project_urls: tuple[tuple[str, str], ...]  # label and address
    requires_dist: tuple[str, ...] = ()


def read_core_metadata(
    contents: ArchiveContents, kind: Literal["wheel", "sdist"]
) -> CoreMetadata | None:
    """The metadata in the archive, or None if it was not found or not read."""
    path = _wheel_metadata_path(contents) if kind == "wheel" else _sdist_metadata_path(contents)
    entry = contents.get(path)
    if entry is None or entry.text is None:
        return None
    # The parser that pip uses. It accepts any text and skips what it cannot read.
    headers = HeaderParser().parsestr(entry.text)

    def values(field: str) -> tuple[str, ...]:
        # As written: to pip, a name followed by a space is a different name.
        return tuple(str(value) for value in headers.get_all(field, []))

    labelled = [value.partition(",") for value in values("Project-URL")]
    addresses = [(label.strip(), address.strip()) for label, _, address in labelled]
    # Fields from before Project-URL existed.
    addresses += [("homepage", value.strip()) for value in values("Home-page")]
    addresses += [("download", value.strip()) for value in values("Download-URL")]
    return CoreMetadata(
        path=path,
        names=values("Name"),
        versions=values("Version"),
        requires_python=values("Requires-Python"),
        # Old tools wrote "UNKNOWN" for a field that was left empty.
        project_urls=tuple(pair for pair in addresses if pair[1] not in ("", "UNKNOWN")),
        requires_dist=values("Requires-Dist"),
    )


def required_by(metadata: str) -> tuple[str, ...]:
    """The ``Requires-Dist`` lines of a METADATA that is not in an archive."""
    return tuple(map(str, HeaderParser().parsestr(metadata).get_all("Requires-Dist", [])))


def _wheel_metadata_path(contents: ArchiveContents) -> str:
    folders = {file.path.partition("/")[0] for file in contents.files}
    dist_info = [folder for folder in folders if folder.endswith(DIST_INFO)]
    # With more than one, pip refuses the wheel, which is reported when it is read.
    return f"{dist_info[0]}/METADATA" if len(dist_info) == 1 else ""


def _sdist_metadata_path(contents: ArchiveContents) -> str:
    return f"{contents.root}/PKG-INFO" if contents.root else "PKG-INFO"


def missing_metadata(contents: ArchiveContents) -> list[PluginFinding]:
    """The finding for a file without metadata, unless the contents already say why."""
    if not contents.complete:
        return []
    return [
        finding(
            "manifest.missing",
            Severity.INFO,  # some tools of the past wrote none
            "archive",
            "The source distribution has no PKG-INFO, so nothing in it says which project and "
            "version it is.",
        )
    ]


def metadata_findings(
    contents: ArchiveContents,
    metadata: CoreMetadata | None,
    resolution: Resolution,
    target: PythonTarget,
) -> list[PluginFinding]:
    """Why the file may not be the one that pip would install.

    Any finding leaves the scan incomplete. An archive that was not read to its end has said so
    already.
    """
    if metadata is None:
        return missing_metadata(contents)

    findings = []
    if not _names(resolution, metadata):
        findings.append(
            finding(
                "manifest.identity_mismatch",
                Severity.HIGH,
                metadata.path,
                f"The metadata in the file does not name {resolution.name} {resolution.version}, "
                "the project and version the index lists it under.",
                f"name {_shown(metadata.names)}, version {_shown(metadata.versions)}",
            )
        )
    unsupported = [r for r in metadata.requires_python if not target.satisfies(r)]
    if unsupported:
        findings.append(
            finding(
                "manifest.python_unsupported",
                Severity.INFO,  # an index that lacks the field is old, not suspicious
                metadata.path,
                "The file asks for another Python than the one it was chosen for, which the index "
                "does not say. pip would install a different version.",
                f"Requires-Python {unsupported[0]}; {target.label}",
            )
        )
    return findings


def _names(resolution: Resolution, metadata: CoreMetadata) -> bool:
    folder = metadata.path.rpartition("/")[0]
    names, versions = list(metadata.names), list(metadata.versions)
    if folder.endswith(DIST_INFO):
        # For an installed package, pip and Python read both from the name of this folder.
        name, _, version = folder.removesuffix(DIST_INFO).partition("-")
        names.append(name)
        versions.append(version)
    return (
        bool(metadata.names and metadata.versions)
        and _all_equal(canonical_name, names, resolution.name)
        and _all_equal(canonical_version, versions, resolution.version)
    )


def _all_equal(canonical: Callable[[str], str], values: list[str], expected: str) -> bool:
    return all(canonical(value) == canonical(expected) for value in values)


def _shown(values: tuple[str, ...]) -> str:
    return " and ".join(map(repr, values[:3])) or "missing"
