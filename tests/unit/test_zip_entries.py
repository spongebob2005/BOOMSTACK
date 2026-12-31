"""The zip reader must account for every byte, or say that it cannot vouch for the contents."""

import io
import os
import struct
import tracemalloc
import zipfile
import zlib

import pytest

from boomstack.acquisition import zip_entries
from boomstack.acquisition.archive import UnreadableArchive
from boomstack.acquisition.zip_entries import ZipEntries, looks_like_zip
from boomstack.deadline import NO_DEADLINE, OutOfTime
from tests.conftest import ExpiresAfter
from tests.fixtures.zip_builder import DEFLATED, ZipMember, deflate, make_zip

GOOD = ZipMember("pkg/a.py", b"A = 1\n")
OTHER = ZipMember("pkg/b.py", b"B = 2\n" * 50, method=DEFLATED)


def read(data: bytes, deadline=NO_DEADLINE) -> tuple[dict[str, bytes], list[str]]:
    entries = ZipEntries(data, deadline)
    files = {entry.name: entry.read(entry.size) for entry in entries}
    return files, entries.doubts


@pytest.mark.parametrize("method", [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED])
def test_ordinary_archives_are_read_as_python_reads_them(method):
    raw = io.BytesIO()
    contents = {
        "a.py": b"A = 1\n",
        "empty.py": b"",
        "m\u00fc.py": b"B = 2\n",
        "noise.bin": os.urandom(200_000),
        "zeros.bin": bytes(300_000),
    }
    with zipfile.ZipFile(raw, "w", method) as archive:
        archive.mkdir("pkg")
        for name, data in contents.items():
            archive.writestr(name, data)
        archive.comment = b"built by a tool"
    assert read(raw.getvalue()) == ({"pkg/": b"", **contents}, [])


def test_a_name_without_a_stated_encoding_is_read_as_python_reads_it():
    data = make_zip([ZipMember("mX.py", b"A = 1\n")]).replace(b"mX.py", b"m\x81.py")
    assert zipfile.ZipFile(io.BytesIO(data)).namelist() == ["m\u00fc.py"]
    assert read(data) == ({"m\u00fc.py": b"A = 1\n"}, [])


def test_the_start_of_an_entry_is_read_without_the_rest():
    data = make_zip([ZipMember("a.dll", b"MZ" + bytes(10_000_000), method=DEFLATED), GOOD])
    first, second = ZipEntries(data, NO_DEADLINE)
    tracemalloc.start()
    assert first.read(4) == b"MZ\0\0"
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert peak < 200_000
    assert second.read(6) == b"A = 1\n"


@pytest.mark.parametrize("method", [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED])
def test_a_large_entry_can_be_read_in_pieces(method):
    data = bytes(3_500_000) + b"end"
    entries = ZipEntries(make_zip([ZipMember("a.bin", data, method=method)]), NO_DEADLINE)
    (entry,) = entries
    pieces = list(entry.pieces())
    assert b"".join(pieces) == data
    assert max(map(len, pieces)) <= 1024 * 1024
    assert entries.doubts == []


def test_the_rest_of_the_output_is_not_lost_when_the_input_is_used_up(monkeypatch):
    """The last symbols of the input can stand for more than fits into a piece."""
    monkeypatch.setattr(zip_entries, "_MAX_UNPACKED_BYTES", 1000)
    content = bytes(range(200, 204)) * 251  # the last symbols are in one byte with those before
    inflater = zlib.decompressobj(-zlib.MAX_WBITS)
    assert len(inflater.decompress(deflate(content), 1000)) == 1000
    assert not inflater.unconsumed_tail and not inflater.eof
    member = ZipMember("a", content, method=DEFLATED)
    assert read(make_zip([member])) == ({"a": content}, [])


NAMED_TWICE = struct.pack("<HHBL", 0x7075, 9, 1, zlib.crc32(b"pkg/a.py")) + b"b.py"


@pytest.mark.parametrize(
    ("member", "doubt"),
    [
        # The two headers of an entry disagree. pip follows the directory, other tools do not.
        (ZipMember("a.py", b"x", local={"name": "b.py"}), "described in two ways"),
        (ZipMember("a.py", b"x", local={"size": 0}), "described in two ways"),
        (ZipMember("a.py", b"x", local={"packed_size": 9}), "described in two ways"),
        (ZipMember("a.py", b"x", local={"method": DEFLATED}), "described in two ways"),
        (ZipMember("a.py", b"x", local={"crc": 0}), "described in two ways"),
        (ZipMember("a.py", b"x", local={"flags": 8}), "described in two ways"),
        (ZipMember("a.py", b"x", extra=NAMED_TWICE), "named in two ways"),
        (ZipMember("a.py", b"x", local={"extra": NAMED_TWICE}), "named in two ways"),
        (ZipMember("a.py", b"x", extra=b"\1\0\xff\0"), "malformed extra field"),
        (ZipMember("a.py", b"x", extra=b"\x99\x99\0\0" * 300), "oversized extra field"),
        (ZipMember("a.py", b"x", flags=1), "encrypted or has unusual flags"),
        (ZipMember("a.py", b"x", flags=8), "encrypted or has unusual flags"),
        (ZipMember("a.py", b"x", method=12), "compressed in an unusual way"),
        (ZipMember("a.py", b"x", version=64), "later version of the format"),
        (ZipMember("a.py", b"b.py", mode=0o120777), "attributes of a link"),
        (ZipMember(b"\xff.py", b"x", flags=0x800), "name that cannot be read"),
        (ZipMember("a.py", b"x", gap=b"hidden"), "belongs to no entry"),
        (ZipMember("pkg/", b"x"), "both a folder and a file"),
        (ZipMember("pkg\\"), "both a folder and a file"),
        # The data is not what the header says.
        (ZipMember("a.py", b"x", crc=1), "does not match its header"),
        (ZipMember("a.py", b"xyz", size=2), "does not match its header"),
        (ZipMember("a.py", b"xyz", size=5), "does not match its header"),
        (ZipMember("a.py", b"xyz", size=2, method=DEFLATED), "does not match its header"),
        (ZipMember("a.py", b"xyz", size=5, method=DEFLATED), "does not match its header"),
        (ZipMember("a.py", b"x", packed=b"\xff", method=DEFLATED), "does not match its header"),
        (ZipMember("a.py", b"x", packed=deflate(b"x")[:-1], method=DEFLATED), "does not match"),
        (ZipMember("a.py", b"x", packed=deflate(b"x") + b"y", method=DEFLATED), "does not match"),
    ],
)
def test_an_entry_that_tools_read_differently_is_doubted(member, doubt):
    files, doubts = read(make_zip([GOOD, member, OTHER]))
    assert any(doubt in reason for reason in doubts)
    assert files["pkg/a.py"] == GOOD.data and files["pkg/b.py"] == OTHER.data


@pytest.mark.parametrize("method", [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED])
def test_data_that_goes_on_after_the_declared_size_is_cut_off(method):
    data = make_zip([ZipMember("a.py", bytes(5_000_000), size=10, method=method)])
    files, doubts = read(data)
    assert files == {"a.py": bytes(10)}
    assert doubts
    entries = ZipEntries(data, NO_DEADLINE)
    (entry,) = entries
    assert list(entry.pieces()) == [bytes(10)]
    assert entries.doubts == doubts


def test_data_after_a_compressed_entry_is_doubted_wherever_it_ends():
    for size in (65_530, 65_531, 65_532):  # with its header, the second one fills a piece of input
        content = bytes(size)
        packed = b"\x01" + struct.pack("<2H", size, size ^ 0xFFFF) + content
        whole = ZipMember("a.bin", content, method=DEFLATED, packed=packed)
        assert read(make_zip([whole])) == ({"a.bin": content}, [])
        longer = ZipMember("a.bin", content, method=DEFLATED, packed=packed + b"more")
        assert read(make_zip([longer])) == (
            {"a.bin": content},
            ["the data of an entry does not match its header"],
        )


@pytest.mark.parametrize(
    "fields",
    [{"prefix": b"#!/bin/sh\n"}, {"before_directory": b"x"}, {"count": 1}, {"count": 3}],
)
def test_data_outside_the_entries_is_doubted(fields):
    files, doubts = read(make_zip([GOOD, OTHER], **fields))
    assert files == {"pkg/a.py": GOOD.data, "pkg/b.py": OTHER.data}
    assert doubts


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"PK\5\6",
        b"not a zip archive",
        make_zip([GOOD])[:-1],
        make_zip([GOOD], suffix=b"\0"),
        make_zip([GOOD], after_directory=b"x"),
        # Python finds the directory by its size and would start with the second entry.
        make_zip([GOOD, OTHER], directory_size=46 + len(OTHER.name)),
        # A second directory, which tools that search from the other end would find first.
        make_zip([GOOD], comment=make_zip([OTHER])),
        make_zip([GOOD, ZipMember("b.py", comment=b"PK\5\6" + bytes(18))]),
        # A pointer to the directory of a large archive, which replaces the ordinary one.
        make_zip([GOOD, ZipMember("b.py", comment=b"PK\6\7" + bytes(16))]),
    ],
)
def test_an_archive_without_one_clear_directory_is_not_read(data):
    with pytest.raises(UnreadableArchive):
        read(data)


@pytest.mark.parametrize("offset", [0, 10**6, 0xFFFFFFFF])
def test_entries_that_overlap_or_lie_elsewhere_stop_the_reading(offset):
    entries = iter(ZipEntries(make_zip([GOOD, ZipMember("b.py", offset=offset)]), NO_DEADLINE))
    assert next(entries).name == "pkg/a.py"
    with pytest.raises(UnreadableArchive):
        next(entries)


def test_an_entry_cannot_reach_into_the_directory():
    with pytest.raises(UnreadableArchive):
        read(make_zip([ZipMember("a.py", b"x", packed_size=2)]))


def test_the_newest_version_that_python_opens_is_read():
    data = make_zip([ZipMember("a.py", b"x", version=63)])
    assert zipfile.ZipFile(io.BytesIO(data)).read("a.py") == b"x"
    assert read(data) == ({"a.py": b"x"}, [])
    with pytest.raises(NotImplementedError):
        zipfile.ZipFile(io.BytesIO(make_zip([ZipMember("a.py", b"x", version=64)])))


def test_a_nested_archive_is_ordinary_data():
    nested = make_zip([OTHER])
    assert read(make_zip([GOOD, ZipMember("b.zip", nested)]))[1] == []


def test_reading_stops_at_the_deadline():
    with pytest.raises(OutOfTime):
        read(make_zip([GOOD, OTHER]), ExpiresAfter(checks=1))


@pytest.mark.parametrize("method", [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED])
def test_the_deadline_is_checked_within_a_large_entry(method):
    deadline = ExpiresAfter(checks=10_000)
    (entry,) = ZipEntries(make_zip([ZipMember("a", bytes(5_000_000), method=method)]), deadline)
    before = deadline.checked
    assert sum(map(len, entry.pieces())) == 5_000_000
    assert deadline.checked - before >= 5


def test_a_zip_archive_is_recognised_wherever_it_starts():
    assert looks_like_zip(b"another format" + make_zip([GOOD], comment=b"x" * 65_535))
    assert not looks_like_zip(b"PK\3\4 and no directory")
