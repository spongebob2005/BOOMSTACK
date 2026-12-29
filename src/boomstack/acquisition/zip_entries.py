"""Walk the entries of a zip archive so that none of them can hide.

A zip archive names every entry twice: in a header before its data, and in a directory at the end.
Tools differ in which of the two they follow, in how they find the directory, and in what they do
when the two disagree. An archive can be built so that the scan sees other files, names or
contents than the ones that get installed.

pip follows the directory, and so does this module. Each entry is also checked for the plain form
that every tool writes and reads alike: both headers agree, and headers, data and directory follow
one another without a gap, so that no byte of the archive is unaccounted for. If they do not,
``doubts`` says why the contents are not certain, and the scan must not be reported as complete.
An archive whose directory is not where it belongs is not read at all.

The standard library's ``zipfile`` is not used. It loads the whole directory before anything can
be counted, does not report any of the above, and its rules differ between Python versions.
"""

from __future__ import annotations

import struct
import zlib
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from functools import partial

from ..deadline import Deadline
from .archive import ArchiveEntry, UnreadableArchive

_ENTRY_MAGIC = b"PK\x03\x04"
_DIRECTORY_MAGIC = b"PK\x01\x02"
_END_MAGIC = b"PK\x05\x06"
_LARGE_END_MAGIC = b"PK\x06\x07"

# Offset of the magic, then: flags, method, time, date, CRC, stored size, size, length of the name
# and of the extra fields. Both headers have these in the same order.
_COMMON = "4H3L2H"
_ENTRY = struct.Struct("<4s2x" + _COMMON)
# After the magic the version needed, after the common fields: comment length, attributes, offset.
_DIRECTORY = struct.Struct("<4s2xBx" + _COMMON + "H4x2L")
_END = struct.Struct("<4s2H2H2LH")
_LARGE_END_BYTES = 20
_MAX_COMMENT = 0xFFFF

# Version 6.3 of the format. Python, and so pip, opens no archive that asks for a later one.
_NEWEST_VERSION = 63
_STORED, _DEFLATED = 0, 8
_UTF8_NAME = 0x0800
# The name is UTF-8, and two bits that say how hard the packer tried.
_PLAIN_FLAGS = _UTF8_NAME | 0x0006
_UNICODE_PATH = 0x7075  # an extra field with a second name, which only some tools use
# Extra fields hold timestamps and owners, a few dozen bytes. Few archives have any.
_MAX_EXTRA_BYTES = 1024

_FOLDER_MODE, _FILE_MODE = 0o040000, 0o100000

# Input is decompressed in pieces, so that reading the start of a large entry stays cheap. Such a
# piece can expand a thousand times, so there is a limit for what comes out of it, too.
_PIECE_BYTES = 64 * 1024
_MAX_UNPACKED_BYTES = 1024 * 1024


@dataclass(frozen=True, slots=True)
class ZipEntry(ArchiveEntry):
    # All of its data, for files that are too large to be held in memory. It is checked at the end.
    pieces: Callable[[], Iterator[bytes]] = field(kw_only=True)


@dataclass(frozen=True, slots=True)
class _Header:
    """What the directory says about one entry."""

    raw_name: bytes
    extra: bytes
    version: int  # of the format, needed to read the entry
    common: tuple[int, ...]  # the fields both headers have
    flags: int
    method: int
    crc: int
    stored_size: int
    size: int
    mode: int  # Unix file type, or 0
    offset: int
    end: int  # where the next header of the directory starts


class ZipEntries:
    """The entries of an archive, in order. Iterate once.

    Raises ``UnreadableArchive``, and ``OutOfTime`` at the deadline. ``doubts`` is final after the
    last entry.
    """

    def __init__(self, data: bytes, deadline: Deadline) -> None:
        self.doubts: list[str] = []
        self._data = data
        self._view = memoryview(data)
        self._deadline = deadline

    def __iter__(self) -> Iterator[ZipEntry]:
        start, end, stated_count = _find_directory(self._data)
        at, position, count = start, 0, 0
        while at < end:
            self._deadline.check()
            header = self._directory_header(at, end)
            at = header.end
            count += 1
            self._doubt(_header_problem(header))
            if header.offset < position:
                # Small archives can expand without limit when entries share their data.
                raise UnreadableArchive("entries overlap or are out of order")
            if header.offset > position:
                self._doubt("the archive holds data that belongs to no entry")
            data_start = self._check_entry_header(header, start)
            position = data_start + header.stored_size
            name = self._name(header)
            # A folder is known by its name alone, and pip skips whatever data it has.
            is_folder = name.endswith(("/", "\\"))
            if is_folder and (header.size or name.endswith("\\")):
                self._doubt("an entry is both a folder and a file")
            yield ZipEntry(
                name,
                "dir" if is_folder else "file",
                header.size,
                partial(self._read, header, data_start),
                pieces=partial(self._pieces, header, data_start),
            )
        if position != start:
            self._doubt("the archive holds data that belongs to no entry")
        if count != stated_count:
            self._doubt("the archive states another number of entries than it has")

    def _directory_header(self, at: int, end: int) -> _Header:
        if at + _DIRECTORY.size > end:
            raise UnreadableArchive("the directory is cut short")
        fields = _DIRECTORY.unpack_from(self._data, at)
        magic, version, *common, comment_length, attributes, offset = fields
        flags, method, _, _, crc, stored_size, size, name_length, extra_length = common
        name_at = at + _DIRECTORY.size
        extra_at = name_at + name_length
        comment_at = extra_at + extra_length
        if magic != _DIRECTORY_MAGIC or comment_at + comment_length > end:
            raise UnreadableArchive("the directory is damaged")
        return _Header(
            raw_name=self._data[name_at:extra_at],
            extra=self._data[extra_at:comment_at],
            version=version,
            common=tuple(common[:-1]),  # each header has extra fields of its own
            flags=flags,
            method=method,
            crc=crc,
            stored_size=stored_size,
            size=size,
            mode=(attributes >> 16) & 0o170000,
            offset=offset,
            end=comment_at + comment_length,
        )

    def _check_entry_header(self, header: _Header, limit: int) -> int:
        """Compare the header before the data with the directory; return where the data starts."""
        name_at = header.offset + _ENTRY.size
        if name_at > limit:
            raise UnreadableArchive("an entry lies outside the archive")
        magic, *common, extra_length = _ENTRY.unpack_from(self._data, header.offset)
        extra_at = name_at + common[-1]
        data_start = extra_at + extra_length
        if magic != _ENTRY_MAGIC or data_start + header.stored_size > limit:
            raise UnreadableArchive("an entry lies outside the archive")
        if tuple(common) != header.common or self._data[name_at:extra_at] != header.raw_name:
            self._doubt("an entry is described in two ways")
        self._doubt(_extra_problem(self._data[extra_at:data_start]))
        return data_start

    def _name(self, header: _Header) -> str:
        if not header.flags & _UTF8_NAME:
            return header.raw_name.decode("cp437")
        try:
            return header.raw_name.decode("utf-8")
        except UnicodeDecodeError:
            self._doubt("an entry has a name that cannot be read")
            return header.raw_name.decode("utf-8", "replace")

    def _read(self, header: _Header, start: int, size: int) -> bytes:
        """The first ``size`` bytes of an entry, checked when that is all of it."""
        content = bytearray()
        for piece in self._pieces(header, start, min(size, _MAX_UNPACKED_BYTES)):
            content += piece
            if size <= len(content) < header.size:
                break
        return bytes(content[:size])

    def _pieces(
        self, header: _Header, start: int, longest: int = _MAX_UNPACKED_BYTES
    ) -> Iterator[bytes]:
        """The data of an entry, no more than declared, and checked if it is read to its end."""
        stored = self._view[start : start + header.stored_size]
        longest = max(longest, 1)
        if header.method == _STORED:
            unpacked = self._split(stored, longest)
        elif header.method == _DEFLATED:
            unpacked = self._inflate(stored, longest)
        else:
            return  # _header_problem has reported the method
        crc, missing = 0, header.size
        try:
            for piece in unpacked:
                crc = zlib.crc32(piece, crc)
                missing -= len(piece)
                yield piece if missing >= 0 else piece[:missing]
                if missing < 0:
                    break
            sound = missing == 0 and crc == header.crc
        except zlib.error:
            sound = False
        if not sound:
            self._doubt("the data of an entry does not match its header")

    def _split(self, stored: memoryview, longest: int) -> Iterator[bytes]:
        for at in range(0, len(stored), longest):
            self._deadline.check()
            yield bytes(stored[at : at + longest])

    def _inflate(self, stored: memoryview, longest: int) -> Iterator[bytes]:
        """Raises ``zlib.error`` if the data is damaged, ends early, or something follows it."""
        inflater = zlib.decompressobj(-zlib.MAX_WBITS)
        for at in range(0, len(stored), _PIECE_BYTES):
            if inflater.eof:
                break
            piece: bytes | memoryview = stored[at : at + _PIECE_BYTES]
            full = True
            # When the output has reached its limit, the inflater can hold more of it even if all
            # of the input is used up.
            while piece or full:
                self._deadline.check()
                content = inflater.decompress(piece, longest)
                piece = inflater.unconsumed_tail
                full = len(content) == longest
                yield content
            used = at + _PIECE_BYTES
        if not inflater.eof or inflater.unused_data or used < len(stored):
            raise zlib.error("the data does not end where the entry does")

    def _doubt(self, reason: str) -> None:
        if reason and reason not in self.doubts:
            self.doubts.append(reason)


def _find_directory(data: bytes) -> tuple[int, int, int]:
    """Where the directory starts and ends, and how many entries it is said to have.

    Tools look for the record after the directory from the end of the file, from its start, or
    where a second record for large archives points. So there must be one that all of them find.
    """
    end = data.rfind(_END_MAGIC, max(0, len(data) - _END.size - _MAX_COMMENT))
    if end < 0 or end + _END.size > len(data):
        raise UnreadableArchive("no directory was found")
    _, disk, first_disk, count_here, count, size, start, comment = _END.unpack_from(data, end)
    if (
        end + _END.size + comment != len(data)
        or start + size != end
        or (disk, first_disk, count_here) != (0, 0, count)
        or data.find(_END_MAGIC, start) != end
        or data.startswith(_LARGE_END_MAGIC, max(0, end - _LARGE_END_BYTES))
    ):
        raise UnreadableArchive("the directory is not where the archive says it is")
    return start, end, count


def _header_problem(header: _Header) -> str:
    """Why tools could read an entry differently, or "" if its header has the plain form."""
    if header.version > _NEWEST_VERSION:
        return "an entry needs a later version of the format"
    if header.flags & ~_PLAIN_FLAGS:
        return "an entry is encrypted or has unusual flags"
    if header.method not in (_STORED, _DEFLATED):
        return "an entry is compressed in an unusual way"
    # pip writes an ordinary file whatever the attributes say, but other tools create the link.
    if header.mode not in (0, _FILE_MODE, _FOLDER_MODE):
        return "an entry has the attributes of a link or device"
    return _extra_problem(header.extra)


def _extra_problem(extra: bytes) -> str:
    if len(extra) > _MAX_EXTRA_BYTES:
        return "an entry has an oversized extra field"
    at = 0
    while at + 4 <= len(extra):
        kind, length = struct.unpack_from("<HH", extra, at)
        at += 4 + length
        if kind == _UNICODE_PATH:
            return "an entry is named in two ways"
    return "an entry has a malformed extra field" if at > len(extra) else ""


def looks_like_zip(data: bytes) -> bool:
    """Whether any tool could find the directory of a zip archive in ``data``."""
    return data.find(_END_MAGIC, max(0, len(data) - _END.size - _MAX_COMMENT)) >= 0
