"""Zip archives written field by field, so that any of them can be wrong.

Python's ``zipfile`` writes only well-formed archives. All contents are harmless text.
"""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import struct
import zlib
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field

STORED, DEFLATED = 0, 8
UTF8_NAME = 0x0800


def deflate(data: bytes) -> bytes:
    packer = zlib.compressobj(9, zlib.DEFLATED, -zlib.MAX_WBITS)
    return packer.compress(data) + packer.flush()


@dataclass(frozen=True)
class ZipMember:
    """One entry. A field set to None has the value that fits the data."""

    name: str | bytes
    data: bytes = b""
    method: int = STORED
    flags: int = 0
    size: int | None = None
    crc: int | None = None
    packed: bytes | None = None  # the data as stored
    packed_size: int | None = None
    extra: bytes = b""
    mode: int = 0
    version: int = 20  # of the format, that the directory says is needed
    comment: bytes = b""
    gap: bytes = b""  # bytes before the entry that nothing accounts for
    offset: int | None = None  # where the directory looks for it; nothing is written there
    # What the header before the data says, where it differs from the directory.
    local: dict[str, object] = field(default_factory=dict)


def make_wheel_archive(folder: str, members: Sequence[ZipMember]) -> bytes:
    """The members and, in the ``.dist-info`` folder, a RECORD that fits them."""
    rows = [
        (member.name, f"sha256={encoded_hash(member.data)}", len(member.data))
        for member in members
        if not member.name.endswith("/")
    ]
    record = record_of([*rows, (f"{folder}/RECORD", "", "")])
    return make_zip([*members, ZipMember(f"{folder}/RECORD", record)])


def record_of(rows: Iterable[Sequence[object]]) -> bytes:
    text = io.StringIO()
    csv.writer(text, lineterminator="\n").writerows(rows)
    return text.getvalue().encode()


def encoded_hash(data: bytes, kind: str = "sha256") -> str:
    digest = hashlib.new(kind, data).digest()
    return base64.urlsafe_b64encode(digest).decode().rstrip("=")


def _raw(name: str | bytes) -> bytes:
    return name if isinstance(name, bytes) else name.encode()


def make_zip(
    members: Iterable[ZipMember],
    *,
    prefix: bytes = b"",
    before_directory: bytes = b"",
    after_directory: bytes = b"",
    comment: bytes = b"",
    suffix: bytes = b"",
    count: int | None = None,
    directory_size: int | None = None,
) -> bytes:
    out = bytearray(prefix)
    directory = bytearray()
    total = 0
    for member in members:
        total += 1
        name = _raw(member.name)
        packed = member.packed
        if packed is None:
            packed = deflate(member.data) if member.method == DEFLATED else member.data
        said = {
            "flags": member.flags | (0 if name.isascii() else UTF8_NAME),
            "method": member.method,
            "crc": zlib.crc32(member.data) if member.crc is None else member.crc,
            "packed_size": len(packed) if member.packed_size is None else member.packed_size,
            "size": len(member.data) if member.size is None else member.size,
        }
        out += member.gap
        offset = len(out) if member.offset is None else member.offset
        if member.offset is None:
            local = {"name": name, "extra": b"", **said, **member.local}
            local_name, local_extra = _raw(local.pop("name")), local.pop("extra")
            out += b"PK\3\4" + struct.pack("<H", 20) + _fields(local, local_name, local_extra)
            out += local_name + local_extra + packed
        directory += b"PK\1\2" + struct.pack("<2H", 0x0314, member.version)
        directory += _fields(said, name, member.extra)
        directory += struct.pack("<3H2L", len(member.comment), 0, 0, member.mode << 16, offset)
        directory += name + member.extra + member.comment
    out += before_directory
    start = len(out)
    stated = total if count is None else count
    size = len(directory) if directory_size is None else directory_size
    out += directory + after_directory
    out += b"PK\5\6" + struct.pack("<4H2LH", 0, 0, stated, stated, size, start, len(comment))
    return bytes(out + comment + suffix)


def _fields(said: dict[str, int], name: bytes, extra: bytes) -> bytes:
    """The fields that both headers of an entry have. The time is midnight on 1 January 1980."""
    return struct.pack(
        "<4H3L2H",
        said["flags"],
        said["method"],
        0,
        33,
        said["crc"],
        said["packed_size"],
        said["size"],
        len(name),
        len(extra),
    )
