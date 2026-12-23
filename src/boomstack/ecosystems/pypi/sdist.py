"""Read a source distribution in memory, without building it.

pip unpacks a source distribution and then builds a wheel from it, which runs code of the package.
"""

from __future__ import annotations

import bz2
import dataclasses
import io

from ...acquisition.archive import ArchiveReader, finding, take_inventory
from ...acquisition.tar_entries import Decompressor, TarEntries, gunzip
from ...acquisition.zip_entries import ZipEntries, looks_like_zip
from ...config import Limits
from ...deadline import NO_DEADLINE, Deadline
from ...models import ArchiveContents, Severity
from .unpack import PIP_LAYOUT, archive_contents

_BUILD_FILES = frozenset({"setup.py", "pyproject.toml"})
_MANIFESTS = _BUILD_FILES | {"setup.cfg", "PKG-INFO"}


def _is_manifest(path: str) -> bool:
    # Usually all files lie in one folder, but they can also lie at the top of the archive.
    return path.count("/") <= 1 and path.rpartition("/")[2] in _MANIFESTS


_ZIP = dataclasses.replace(PIP_LAYOUT, archive="source distribution", is_manifest=_is_manifest)
_TAR = dataclasses.replace(_ZIP, format="compressed tar archive", creates_links=True)


def _bunzip2(data: io.BytesIO) -> io.BufferedIOBase:
    return bz2.BZ2File(data)


# PyPI does not accept the other formats that pip can unpack, and xz lets an archive demand
# gigabytes of memory.
_DECOMPRESSORS: dict[str, Decompressor] = {
    ".tar.gz": gunzip,
    ".tgz": gunzip,
    ".tar.bz2": _bunzip2,
    ".tbz": _bunzip2,
}


def read_sdist(
    data: bytes, extension: str, limits: Limits, deadline: Deadline = NO_DEADLINE
) -> ArchiveContents:
    """Inventory a source distribution and decode the text the analysers need.

    ``extension`` is that of the file name, from which pip takes the format. The root is the
    folder that all files share, which pip drops, or "" if they share none.
    """
    reader: ArchiveReader
    if extension == ".zip":
        layout, reader = _ZIP, ZipEntries(data, deadline)
    elif extension in _DECOMPRESSORS:
        layout = _TAR
        reader = TarEntries(data, limits, deadline, _DECOMPRESSORS[extension])
        if looks_like_zip(data):
            # Versions of pip before 26.1 unpack such a file as a zip archive.
            reader.doubts.append("the file can also be read as a zip archive")
    else:
        unsupported = finding(
            "archive.unsupported",
            Severity.INFO,  # not read is not the same as risky; the scan is incomplete
            "archive",
            "Source distributions in this format are not read.",
            extension,
        )
        return ArchiveContents("", (), (unsupported,), complete=False)

    inventory = take_inventory(reader, layout, len(data), limits)
    root = next(iter(inventory.roots)) if len(inventory.roots) == 1 else ""
    prefix = f"{root}/" if root else ""
    paths = {file.path for file in inventory.files if file.kind != "dir"}
    problem = ""
    if not any(f"{prefix}{name}" in paths for name in _BUILD_FILES):
        problem = "The archive has neither a setup.py nor a pyproject.toml at its root."
    return archive_contents(root, inventory, layout, problem, prefix)
