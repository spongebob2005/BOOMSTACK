"""Compare the files of a wheel with RECORD, the list of them that the wheel has.

Whoever builds a wheel writes the path and the hash of every file into RECORD, and the standard
asks installers to refuse a wheel with any other file. pip does not look at the hashes, and PyPI
compares only the names. So a file that was changed or added after the build goes unnoticed, unless
somebody compares. A list that fits is no proof of anything: who builds a harmful wheel has one.

pip keeps the list and deletes what it names when the package is removed or updated, also files of
other packages.
"""

from __future__ import annotations

import csv
import hashlib
from base64 import urlsafe_b64encode
from collections import defaultdict
from collections.abc import Callable, Collection, Mapping

from ...acquisition.archive import MB
from ...acquisition.zip_entries import ZipEntries
from ...deadline import Deadline
from ...models import FileList

# The list of the longest wheels has about 100 bytes for each file.
MAX_BYTES = 8 * MB

# Those that the standard allows. A list with another one says as little as one without.
_HASHES = {"sha256": hashlib.sha256, "sha384": hashlib.sha384, "sha512": hashlib.sha512}
# They cannot be in the list: it would have to have its own hash, and signatures come after it.
_NOT_LISTED = ("RECORD", "RECORD.jws", "RECORD.p7s")


class UnreadableRecord(Exception):
    """pip cannot read the list either."""


class RecordTooLong(Exception):
    pass


def compare(
    data: bytes,
    folder: str,
    normalise: Callable[[str], str],
    max_files: int,
    deadline: Deadline,
) -> tuple[FileList, list[str]]:
    """``folder`` is the ``.dist-info`` folder of the wheel ``data``.

    Also returns why the archive could be read differently, because this reads every file to its
    end. Raises ``UnreadableRecord``, ``RecordTooLong`` and ``OutOfTime``.
    """
    source = f"{folder}/RECORD"
    listed = _read(_find(data, source, normalise, deadline), normalise, max_files)
    expected = {name: _usable(hashes) for name, hashes in listed.items()}

    altered, unlisted, present = [], [], set()
    exempt = {f"{folder}/{name}" for name in _NOT_LISTED}
    entries = ZipEntries(data, deadline)
    for entry in entries:
        if entry.kind == "dir":
            continue
        name = normalise(entry.name)
        present.add(name)
        wanted = expected.get(name, {})
        hashers = {kind: _HASHES[kind]() for kind in wanted}
        for piece in entry.pieces():
            for hasher in hashers.values():
                hasher.update(piece)
        if name in exempt:
            continue
        if not wanted:
            unlisted.append(name)
        elif any(wanted[kind] - _spellings(hasher) for kind, hasher in hashers.items()):
            altered.append(name)

    missing = [name for name in listed if name not in present]
    return FileList(source, tuple(altered), tuple(unlisted), tuple(missing)), entries.doubts


def _find(data: bytes, source: str, normalise: Callable[[str], str], deadline: Deadline) -> bytes:
    found = b""
    for entry in ZipEntries(data, deadline):
        if normalise(entry.name) == source:  # of several, pip reads the last one
            if entry.size > MAX_BYTES:
                raise RecordTooLong
            found = entry.read(entry.size)
    return found


def _read(
    data: bytes, normalise: Callable[[str], str], max_files: int
) -> Mapping[str, Collection[str]]:
    """The hashes in the list by path, read as pip does."""
    listed: dict[str, set[str]] = defaultdict(set)
    try:
        for count, row in enumerate(csv.reader(data.decode("utf-8").splitlines())):
            if count > 2 * max_files:
                raise RecordTooLong
            if not row:
                raise UnreadableRecord("it has an empty line")
            # Some tools on Windows write backslashes.
            listed[normalise(row[0])].add(row[1] if len(row) > 1 else "")
    except UnicodeDecodeError as exc:
        raise UnreadableRecord("it is not valid UTF-8") from exc
    except csv.Error as exc:
        raise UnreadableRecord(str(exc)) from exc
    return listed


def _usable(hashes: Collection[str]) -> dict[str, set[str]]:
    found: dict[str, set[str]] = defaultdict(set)
    for text in hashes:
        kind, _, value = text.partition("=")
        if kind in _HASHES:
            found[kind].add(value.rstrip("="))
    return dict(found)


def _spellings(hasher: hashlib._Hash) -> set[str]:
    """As the standard has it, and in hex, which some tools write by mistake."""
    return {urlsafe_b64encode(hasher.digest()).decode("ascii").rstrip("="), hasher.hexdigest()}
