"""Read a wheel in memory, without installing it.

A wheel is a zip archive that pip copies into place: its paths are where the files land. pip
copies every file, whether or not the list in the wheel, RECORD, names it.
"""

from __future__ import annotations

import dataclasses
import re
from email.parser import HeaderParser

from ...acquisition.archive import finding, not_well_formed, take_inventory
from ...acquisition.zip_entries import ZipEntries
from ...config import Limits
from ...deadline import NO_DEADLINE, Deadline, OutOfTime
from ...models import ArchiveContents, PluginFinding, Severity
from .record import RecordTooLong, UnreadableRecord, compare
from .unpack import PIP_LAYOUT, STARTUP_EXTENSIONS, archive_contents

_METADATA = frozenset({"METADATA", "WHEEL", "entry_points.txt", "top_level.txt"})
_REQUIRED = ("METADATA", "WHEEL", "RECORD")
_READ_AS_UTF8 = ("METADATA", "WHEEL", "entry_points.txt")  # and RECORD, which is read separately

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
    entries = ZipEntries(data, deadline)
    inventory = take_inventory(entries, _WHEEL, len(data), limits)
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
    if contents.complete:
        contents = _incomplete(contents, _check_metadata(contents, folders[0]))
    if inventory.ended and len(folders) == 1 and f"{folders[0]}/RECORD" in files:
        contents = _compare_files(contents, data, folders[0], entries.doubts, limits, deadline)
    return contents


def _incomplete(contents: ArchiveContents, problems: list[PluginFinding]) -> ArchiveContents:
    if not problems:
        return contents
    return dataclasses.replace(contents, findings=(*contents.findings, *problems), complete=False)


def _check_metadata(contents: ArchiveContents, folder: str) -> list[PluginFinding]:
    problems = []
    for name in _READ_AS_UTF8:
        file = contents.get(f"{folder}/{name}")
        if file is not None and file.data is not None:
            problems.append(_invalid(file.path, f"{name} is not valid UTF-8, so pip refuses it."))
    path = f"{folder}/WHEEL"
    version = HeaderParser().parsestr(contents.get(path).text)["Wheel-Version"]
    if version is None or not _FORMAT_VERSION_RE.match(str(version).strip()):
        problems.append(
            finding(
                "archive.unsupported",
                Severity.INFO,  # not read is not the same as risky; the scan is incomplete
                path,
                "The wheel does not say that it has format version 1, the only one that is read.",
                "missing" if version is None else str(version),
            )
        )
    return problems


def _invalid(path: str, explanation: str, detail: str = "") -> PluginFinding:
    return finding("manifest.invalid", Severity.HIGH, path, explanation, detail)


def _compare_files(
    contents: ArchiveContents,
    data: bytes,
    folder: str,
    known_doubts: list[str],
    limits: Limits,
    deadline: Deadline,
) -> ArchiveContents:
    path = f"{folder}/RECORD"
    try:
        file_list, doubts = compare(data, folder, _WHEEL.normalise, limits.max_members, deadline)
    except UnreadableRecord as exc:
        problem = _invalid(
            path,
            "RECORD, the list of the files, cannot be read. pip fails on it only after it has "
            "copied the files.",
            str(exc),
        )
    except RecordTooLong:
        problem = finding(
            "analysis.truncated",
            Severity.INFO,  # not read is not the same as risky; the scan is incomplete
            path,
            "The files were not compared with the list of them, because that is too long.",
        )
    except OutOfTime:
        problem = finding(
            "analysis.out_of_time",
            Severity.INFO,
            path,
            "The time limit for the scan was reached before the files were compared with the "
            "list of them.",
        )
    else:
        # A large file is only read to its end here.
        new = [doubt for doubt in doubts if doubt not in known_doubts]
        contents = dataclasses.replace(contents, file_list=file_list)
        return _incomplete(contents, [not_well_formed(_WHEEL, new)] if new else [])
    return _incomplete(contents, [problem])
