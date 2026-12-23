"""Walk the entries of a gzipped tar archive with a limit on everything that is decompressed.

The caps on entries and their sizes apply once an entry is known. Names and other attributes can
come before that, in extended headers of any length, which ``tarfile`` reads into memory in one
piece. So the stream it reads from has limits of its own.
"""

from __future__ import annotations

import gzip
import io
import tarfile
import zlib
from collections.abc import Callable, Iterator
from typing import TypeVar

from ..config import Limits

MB = 1024 * 1024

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


class UnreadableArchive(Exception):
    """The data is not a gzipped tar archive, or it is damaged or cut short."""


class ArchiveTooLarge(Exception):
    """The archive expands to more than its entries account for."""


class TarEntries:
    """The entries of an archive, in order. Iterate once, reading each entry before the next.

    Raises ``UnreadableArchive`` or ``ArchiveTooLarge``.
    """

    def __init__(self, data: bytes, limits: Limits) -> None:
        self._data = data
        self._max_bytes = (
            limits.max_declared_total_mb * MB
            + limits.max_members * _ENTRY_OVERHEAD_BYTES
            + _MAX_HEADER_BYTES
        )
        self._archive: tarfile.TarFile | None = None

    def __iter__(self) -> Iterator[tarfile.TarInfo]:
        stream = _TarStream(self._data, self._max_bytes)
        archive = self._archive = _guarded(
            lambda: tarfile.open(  # noqa: SIM115 - it holds nothing but the stream in memory
                fileobj=stream, mode="r|"
            )
        )
        members = iter(archive)
        while (member := _guarded(lambda: next(members, None))) is not None:
            stream.expect_header_at(_end_of(member))
            yield member

    def read(self, member: tarfile.TarInfo, size: int) -> bytes:
        """The first ``size`` bytes of the entry the iteration has just returned."""
        archive = self._archive
        return _guarded(lambda: archive.extractfile(member).read(size))


class _TarStream:
    """The decompressed archive, for ``tarfile`` to read."""

    def __init__(self, data: bytes, max_bytes: int) -> None:
        self._source = gzip.GzipFile(fileobj=io.BytesIO(data), mode="rb")
        self._max_bytes = max_bytes
        self._position = 0
        self.expect_header_at(0)

    def read(self, size: int) -> bytes:
        # read1 hands over what came before a damaged part instead of only raising for it.
        chunk = self._source.read1(size)
        self._position += len(chunk)
        if self._position > self._stop_at:
            raise ArchiveTooLarge("the archive expands to far more than its entries hold")
        return chunk

    def expect_header_at(self, offset: int) -> None:
        """Allow one header's length after ``offset``, where the data of an entry ends."""
        self._stop_at = min(offset + _MAX_HEADER_BYTES, self._max_bytes)


def _guarded(step: Callable[[], T]) -> T:
    try:
        return step()
    except _READ_ERRORS as exc:
        raise UnreadableArchive(type(exc).__name__) from exc


def _end_of(member: tarfile.TarInfo) -> int:
    """Where the header after ``member`` starts, by the rule tarfile itself follows."""
    if not member.isreg() and member.type in tarfile.SUPPORTED_TYPES:
        return member.offset_data  # folders and links have no data
    return member.offset_data + _padded(member.size)


def _padded(size: int) -> int:
    return -(-size // _BLOCK) * _BLOCK
