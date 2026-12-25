"""Read a wheel in memory, without installing it.

A wheel is a zip archive that pip copies into place: its paths are where the files land. pip
copies every file, whether or not the list in the wheel, RECORD, names it.
"""

from __future__ import annotations

import dataclasses
import re
from email.parser import HeaderParser

from ...acquisition.archive import finding, take_inventory
from ...acquisition.zip_entries import ZipEntries
from ...config import Limits
from ...deadline import NO_DEADLINE, Deadline
from ...models import ArchiveContents, Severity
from .unpack import PIP_LAYOUT, STARTUP_EXTENSIONS, archive_contents

_METADATA = frozenset({"METADATA", "WHEEL", "RECORD", "entry_points.txt", "top_level.txt"})
_REQUIRED = ("METADATA", "WHEEL")

# Version 1 is the only one so far. In another one, the archive could hold something other than the
# files to install.
_FORMAT_VERSION_RE = re.compile(r"^[01](?:\.[0-9]{1,9})*\Z")

# Folders of a wheel whose contents pip moves to the folder for modules. "data" is the root of the
# Python installation, from where a path can lead to that same folder. What is in between depends on
# the system and the kind of installation: "lib/python3.12", "Python312" or "lib/python", for
# example, and Debian has "dist-packages".
_MODULES_RE = re.compile(
    r"[^/]+\.data/(?:purelib|platlib|data/(?:.*?/)?(?:site|dist)-packages)/", re.IGNORECASE
)


def installed_path(path: str) -> str:
    """Where pip puts a file of a wheel, relative to the folder for modules.

    Files for other places, such as commands, keep the path they have in the wheel.
    """
    match = _MODULES_RE.match(path)
    return path[match.end() :] if match else path


def _is_manifest(path: str) -> bool:
    folder, _, name = path.partition("/")
    if folder.endswith(".dist-info"):
        return name in _METADATA
    installed = installed_path(path)
    return "/" not in installed and installed.lower().endswith(STARTUP_EXTENSIONS)


_WHEEL = dataclasses.replace(
    PIP_LAYOUT, archive="wheel", is_manifest=_is_manifest, destination=installed_path
)


def read_wheel(data: bytes, limits: Limits, deadline: Deadline = NO_DEADLINE) -> ArchiveContents:
    """Inventory a wheel and decode the text the analysers need. Its root is "".

    pip refuses a wheel without exactly one ``.dist-info`` folder that has the metadata, so
    anything else is incomplete.
    """
    inventory = take_inventory(ZipEntries(data, deadline), _WHEEL, len(data), limits)
    files = {file.path for file in inventory.files if file.kind == "file"}
    folders = sorted(root for root in inventory.roots if root.endswith(".dist-info"))
    problem = ""
    if not folders:
        problem = "The wheel has no .dist-info folder."
    elif len(folders) > 1:
        problem = "The wheel has more than one .dist-info folder."
    elif missing := [name for name in _REQUIRED if f"{folders[0]}/{name}" not in files]:
        problem = f"The wheel has no {' and no '.join(missing)} file in its .dist-info folder."
    contents = archive_contents("", inventory, _WHEEL, problem, ", ".join(folders[:5]))
    if not contents.complete:
        return contents
    return _check_format_version(contents, f"{folders[0]}/WHEEL")


def _check_format_version(contents: ArchiveContents, path: str) -> ArchiveContents:
    version = HeaderParser().parsestr(contents.get(path).text)["Wheel-Version"]
    if version is not None and _FORMAT_VERSION_RE.match(str(version).strip()):
        return contents
    unsupported = finding(
        "archive.unsupported",
        Severity.INFO,  # not read is not the same as risky; the scan is incomplete
        path,
        "The wheel does not say that it has format version 1, the only one that is read.",
        "missing" if version is None else str(version),
    )
    return dataclasses.replace(contents, findings=(*contents.findings, unsupported), complete=False)
