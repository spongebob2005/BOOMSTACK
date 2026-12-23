"""Walk the entries of a compressed tar archive so that none of them can hide.

Python's ``tarfile`` and the library npm extracts with agree on ordinary archives and disagree on
odd ones. ``tarfile`` takes the first empty block or unreadable header for the end, for example,
while npm skips it and extracts what follows. An archive can be built so that the scan sees other
files, names or sizes than the ones that get installed.

Following npm's behaviour in every detail would tie the scan to one version of it. Instead, each
header is checked for the plain form that every tool writes and reads alike. The rest is still
read as far as possible, but ``doubts`` then says why the contents are not certain, and the scan
must not be reported as complete.

What is decompressed before an entry is known is limited too. Names and other attributes can come
in extended headers of any length, which ``tarfile`` reads into memory in one piece.
"""

from __future__ import annotations

import gzip
import io
import re
import tarfile
import zlib
from collections.abc import Callable, Iterator
from functools import partial
from typing import TypeVar

from ..config import Limits
from ..deadline import Deadline
from ..models import ArchiveEntryKind
from .archive import MB, ArchiveEntry, ArchiveTooLarge, UnreadableArchive

_BLOCK = tarfile.BLOCKSIZE
# A header with a long path and its attributes takes a few kilobytes. npm ignores an extended
# header over 1 MB, so this must not be larger.
_MAX_HEADER_BYTES = MB
# What one entry adds to the archive beside its data: its header, an extended one, and padding.
_ENTRY_OVERHEAD_BYTES = 4 * _BLOCK

# What tarfile raises for hostile input beside its own errors: ValueError and ArithmeticError from
# numbers in extended headers, RecursionError from a long chain of them.
_READ_ERRORS = (
    tarfile.TarError,
    EOFError,
    zlib.error,
    OSError,
    ValueError,
    ArithmeticError,
    RecursionError,
)

T = TypeVar("T")
# Wraps the compressed archive in a file that reads as the decompressed one.
Decompressor = Callable[[io.BytesIO], io.BufferedIOBase]


def gunzip(data: io.BytesIO) -> io.BufferedIOBase:
    return gzip.GzipFile(fileobj=data, mode="rb")


class TarEntries:
    """The entries of an archive, in order. Iterate once, reading each entry before the next.

    Raises ``UnreadableArchive`` or ``ArchiveTooLarge``, and ``OutOfTime`` at the deadline.
    ``doubts`` is final after the last entry.
    """

    def __init__(
        self,
        data: bytes,
        limits: Limits,
        deadline: Deadline,
        decompressor: Decompressor = gunzip,
    ) -> None:
        self.doubts: list[str] = []
        self._source = decompressor(io.BytesIO(data))
        self._deadline = deadline
        self._max_bytes = (
            limits.max_declared_total_mb * MB
            + limits.max_members * _ENTRY_OVERHEAD_BYTES
            + _MAX_HEADER_BYTES
        )
        self._archive: tarfile.TarFile | None = None

    def __iter__(self) -> Iterator[ArchiveEntry]:
        stream = _TarStream(self._source, self._max_bytes, self._deadline)
        # ignore_zeros reads on after empty blocks and after unreadable headers.
        archive = self._archive = _guarded(
            lambda: tarfile.open(  # noqa: SIM115 - it holds nothing but the stream in memory
                fileobj=stream, mode="r|", ignore_zeros=True
            )
        )
        members = iter(archive)
        while (member := _guarded(lambda: next(members, None))) is not None:
            self._doubt(_header_problem(stream.header_before(member.offset_data), member))
            stream.expect_header_at(_end_of(member))
            yield ArchiveEntry(
                member.name,
                _kind_of(member),
                member.size,
                partial(self._read, member),
                member.linkname,
            )
        if stream.rest_has_content():
            self._doubt("data follows the last entry")

    def _read(self, member: tarfile.TarInfo, size: int) -> bytes:
        archive = self._archive
        return _guarded(lambda: archive.extractfile(member).read(size))

    def _doubt(self, reason: str) -> None:
        if reason and reason not in self.doubts:
            self.doubts.append(reason)


class _TarStream:
    """The decompressed archive, for ``tarfile`` to read, with the current header kept.

    ``tarfile`` does not tell what it skipped or how a header was written, so the bytes between
    the end of one entry and the data of the next are kept for ``_header_problem``.
    """

    def __init__(self, source: io.BufferedIOBase, max_bytes: int, deadline: Deadline) -> None:
        self._source = source
        self._max_bytes = max_bytes
        self._deadline = deadline
        self._position = 0
        self._kept = bytearray()
        self._kept_from = 0
        self.expect_header_at(0)

    def read(self, size: int) -> bytes:
        self._deadline.check()
        # read1 hands over what came before a damaged part instead of only raising for it.
        chunk = self._source.read1(size)
        self._kept += chunk[max(0, self._kept_from - self._position) :]
        self._position += len(chunk)
        if self._position > self._stop_at:
            raise ArchiveTooLarge("the archive expands to far more than its entries hold")
        return chunk

    def expect_header_at(self, offset: int) -> None:
        """Forget what comes before ``offset`` and allow one header's length after it."""
        del self._kept[: offset - self._kept_from]
        self._kept_from = offset
        self._stop_at = min(offset + _MAX_HEADER_BYTES, self._max_bytes)

    def header_before(self, offset: int) -> bytes:
        return bytes(self._kept[: offset - self._kept_from])

    def rest_has_content(self) -> bool:
        return any(self._kept)


def _guarded(step: Callable[[], T]) -> T:
    try:
        return step()
    except _READ_ERRORS as exc:
        raise UnreadableArchive(type(exc).__name__) from exc


def _kind_of(member: tarfile.TarInfo) -> ArchiveEntryKind:
    if member.isdir():
        return "dir"
    if member.issym():
        return "symlink"
    if member.islnk():
        return "hardlink"
    return "file" if member.isfile() else "special"


def _end_of(member: tarfile.TarInfo) -> int:
    """Where the header after ``member`` starts, by the rule tarfile itself follows."""
    if not member.isreg() and member.type in tarfile.SUPPORTED_TYPES:
        return member.offset_data  # folders and links have no data
    return member.offset_data + _padded(member.size)


def _padded(size: int) -> int:
    return -(-size // _BLOCK) * _BLOCK


# The plain form of a header

_FILE_TYPES = frozenset({b"0", b"\0", b"7"})
_LINK_TYPES = frozenset({b"1", b"2"})
_OTHER_TYPES = frozenset({b"3", b"4", b"5", b"6"})  # devices, folders and pipes
_EXTENSION_TYPES = frozenset({b"x", b"g", b"L", b"K"})

_USTAR_MAGIC = b"ustar\x0000"
_NUMBER_RE = re.compile(rb"^ *([0-7]+)[ \0]*\Z")
_PAX_LENGTH_RE = re.compile(rb"([1-9][0-9]{0,6}) ")
# Attributes that only one of the two tools acts on.
_DISPUTED_KEYS = frozenset({b"type", b"hdrcharset"})
_DISPUTED_PREFIX = b"GNU.sparse"
# In a header for the whole archive, Python applies these to every entry and npm does not.
_ENTRY_KEYS = frozenset({b"path", b"linkpath", b"size"})


def _header_problem(raw: bytes, member: tarfile.TarInfo) -> str:
    """Why tools could read the header in ``raw`` differently, or "" if it has the plain form.

    ``raw`` is everything between the previous entry and the data of ``member``: any extended
    headers, then the entry's own.
    """
    if len(raw) > _MAX_HEADER_BYTES:
        return "an entry has an oversized header"
    at = 0
    extensions: set[bytes] = set()
    long_name = b""  # these two come from an extended header
    declared_size: int | None = None
    while True:
        block = raw[at : at + _BLOCK]
        size = _number(block[124:136])
        if len(block) < _BLOCK or size is None or not _checksum_matches(block):
            return "an empty or damaged block stands before an entry"
        kind = block[156:157]
        if not _text_fields_are_plain(block):
            return "an entry has a header with hidden text"
        at += _BLOCK
        if kind not in _EXTENSION_TYPES:
            break
        if kind in extensions:
            return "an entry has two extended headers of one kind"
        extensions.add(kind)
        data = raw[at : at + size]
        at += _padded(size)
        if kind in (b"L", b"K"):
            name = data.rstrip(b"\0")
            if not name or b"\0" in name:
                return "an entry has a malformed long name"
            if kind == b"L":
                long_name = name
            continue
        records = _pax_records(data)
        if records is None:
            return "an entry has a malformed extended header"
        if any(k in _DISPUTED_KEYS or k.startswith(_DISPUTED_PREFIX) for k in records):
            return "an extended header changes what kind of entry follows"
        if kind == b"g":
            if _ENTRY_KEYS & records.keys():
                return "a header for the whole archive changes its entries"
            continue
        long_name = records.get(b"path", b"")
        if b"size" in records:
            declared_size = _decimal(records[b"size"])
            if declared_size is None:
                return "an entry has a malformed extended header"
    if {b"x", b"L"} <= extensions or {b"x", b"K"} <= extensions:
        return "an entry is named in two ways"
    if at != len(raw):
        return "an entry has a malformed extended header"
    if size != member.size or declared_size not in (None, size):
        return "an entry states two sizes"
    if kind in _FILE_TYPES:
        # npm skips a file that names a link target, and takes a file whose name ends in a slash
        # for a folder. It then looks for the next header where the data of the file starts.
        name = long_name or member.name.encode("utf-8", "surrogateescape")
        if member.linkname or member.isdir() or name.endswith(b"/"):
            return "a file has the header of a link or a folder"
    elif kind not in _LINK_TYPES | _OTHER_TYPES:
        return "an entry has an unknown type"
    elif size:
        return "a link, folder or device claims to hold data"
    return ""


def _number(field: bytes) -> int | None:
    """A number in a header field: octal digits, or binary for one too large for them."""
    if field[:1] == b"\x80":
        return int.from_bytes(field[1:], "big")
    match = _NUMBER_RE.match(field)
    return int(match.group(1), 8) if match else None


def _decimal(value: bytes) -> int | None:
    return int(value) if re.fullmatch(rb"[0-9]{1,15}", value) else None


def _checksum_matches(block: bytes) -> bool:
    # The checksum is the sum of all bytes, its own field counted as eight spaces.
    return _number(block[148:156]) == sum(block) - sum(block[148:156]) + 8 * 0x20


def _text_fields_are_plain(block: bytes) -> bool:
    """Whether names end at their first zero byte, with nothing after it that a tool could show."""
    fields = [block[0:100], block[157:257]]
    if block[257:265] != _USTAR_MAGIC:
        # Older formats have no name prefix here, but tarfile reads one in every format.
        fields.append(b"\0" + block[345:500])
    elif block[475]:
        fields.append(block[345:500])
    else:
        fields.append(block[345:475])  # some tools keep two timestamps in the rest
    return not any(field.partition(b"\0")[2].strip(b"\0") for field in fields)


def _pax_records(data: bytes) -> dict[bytes, bytes] | None:
    """The ``length key=value`` lines of an extended header, or None if any is malformed.

    ``tarfile`` finds the records by their length and npm by their line breaks, so a record that
    is not exactly one line is refused.
    """
    records: dict[bytes, bytes] = {}
    at = 0
    while at < len(data):
        match = _PAX_LENGTH_RE.match(data, at)
        if match is None:
            return None
        line = data[match.end() : at + int(match.group(1))]
        key, separator, value = line[:-1].partition(b"=")
        if not (key and separator and line.endswith(b"\n")) or b"\n" in line[:-1]:
            return None
        if b"\0" in line:
            return None
        records[key] = value
        at += int(match.group(1))
    return records
