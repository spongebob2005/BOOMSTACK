"""Archives built by hand, header by header.

The library npm extracts with reads the odd ones here differently from Python's ``tarfile``: files
could be installed that the scan never saw, or under other names.
"""

import gzip
import tarfile
import tracemalloc

import pytest

from boomstack.acquisition.unpack import read_archive

BLOCK = 512
END = b"\0" * 2 * BLOCK


def entry(name: str, data: bytes = b"", **fields) -> bytes:
    """One entry in the plain ustar format: its header, its data and the padding."""
    header = tarfile.TarInfo(name)
    header.size = len(data)
    for field, value in fields.items():
        setattr(header, field, value)
    return header.tobuf(tarfile.USTAR_FORMAT) + data + b"\0" * (-len(data) % BLOCK)


def record(key: str, value: str) -> bytes:
    """One line of an extended header. Its length counts its own digits."""
    line = f" {key}={value}\n".encode()
    length = len(line)
    while length != len(line) + len(str(length)):
        length = len(line) + len(str(length))
    return str(length).encode() + line


def extended(data: bytes, kind: bytes = tarfile.XHDTYPE) -> bytes:
    return entry("extended", data, type=kind)


MANIFEST = entry("package/package.json", b'{"name": "demo", "version": "1.0.0"}')
SCRIPT = entry("package/index.js", b"module.exports = 1;\n")


def read(config, *parts: bytes):
    return read_archive(gzip.compress(b"".join(parts)), config.limits)


def paths(contents) -> list[str]:
    return [file.path for file in contents.files]


def signals(contents) -> list[str]:
    return [finding.signal_id for finding in contents.findings]


@pytest.mark.parametrize("kind", [tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.GNUTYPE_LONGNAME])
def test_an_extended_header_cannot_expand_without_limit(config, kind):
    size = 64 * 1024 * 1024
    header = tarfile.TarInfo("extended")
    header.type, header.size = kind, size
    archive = gzip.compress(header.tobuf(tarfile.USTAR_FORMAT) + bytes(size))
    tracemalloc.start()
    try:
        contents = read_archive(archive, config.limits)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert "archive.limit_exceeded" in signals(contents)
    assert not contents.complete
    assert peak < 8 * 1024 * 1024


def test_a_long_path_in_an_extended_header_is_read(config):
    path = "package/" + "/".join(["folder"] * 40) + "/index.js"
    contents = read(config, MANIFEST, extended(record("path", path)), SCRIPT, END)
    assert paths(contents) == ["package/package.json", path]
    assert contents.complete


@pytest.mark.parametrize(
    "headers",
    [
        pytest.param(extended(record("comment", "a")) * 1500, id="a long chain"),
        pytest.param(extended(record("GNU.sparse.map", "a,b")), id="a sparse map of letters"),
    ],
)
def test_headers_tarfile_fails_on_make_the_archive_unreadable(config, headers):
    contents = read(config, MANIFEST, headers, SCRIPT, END)
    assert "archive.invalid" in signals(contents)
    assert not contents.complete
    assert paths(contents) == ["package/package.json"]


HIDDEN = entry("package/hidden.js", b"console.log(1);\n")
EMPTY = b"\0" * BLOCK


@pytest.mark.parametrize(
    "between",
    [
        pytest.param(EMPTY, id="an empty block"),
        pytest.param(EMPTY * 2, id="the usual end of an archive"),
        pytest.param(b"x" * BLOCK, id="a damaged header"),
        pytest.param(extended(b"0 a=1\n"), id="an extended header without a length"),
    ],
)
def test_files_after_a_supposed_end_are_read_and_reported(config, between):
    contents = read(config, MANIFEST, between, HIDDEN, END)
    assert paths(contents) == ["package/package.json", "package/hidden.js"]
    assert signals(contents) == ["archive.invalid"]
    assert not contents.complete


def test_files_in_a_second_gzip_section_are_read(config):
    archive = gzip.compress(MANIFEST) + gzip.compress(HIDDEN + END)
    contents = read_archive(archive, config.limits)
    assert paths(contents) == ["package/package.json", "package/hidden.js"]
    assert contents.complete


def renamed(header: bytes, hidden: bytes) -> bytes:
    """The header with text after the zero byte that ends its name, and a matching checksum."""
    changed = bytearray(header)
    changed[60 : 60 + len(hidden)] = hidden
    changed[148:156] = b" " * 8
    changed[148:156] = b"%06o\0 " % sum(changed[:BLOCK])
    return bytes(changed)


@pytest.mark.parametrize(
    "parts",
    [
        pytest.param([extended(record("path", "package/a.js"), b"g"), HIDDEN], id="global path"),
        pytest.param([extended(record("size", "3")), HIDDEN], id="two sizes"),
        pytest.param([extended(record("size", "abc")), HIDDEN], id="size in letters"),
        pytest.param([extended(b"zz comment=1\n"), HIDDEN], id="malformed record"),
        pytest.param([extended(record("path", "a\n9 path=b")), HIDDEN], id="line in a record"),
        pytest.param([extended(record("path", "a")) * 2, HIDDEN], id="two extended headers"),
        pytest.param([extended(record("hdrcharset", "BINARY")), HIDDEN], id="other encoding"),
        pytest.param(
            [extended(record("path", "a")), extended(b"b\0", tarfile.GNUTYPE_LONGNAME), HIDDEN],
            id="long name in two formats",
        ),
        pytest.param([renamed(HIDDEN, b"hidden")], id="text after the name"),
        pytest.param([entry("package/hidden.js", b"1;\n", linkname="x")], id="file with a link"),
        pytest.param([entry("package/hidden.js/", b"1;\n", type=b"0")], id="file named as folder"),
        pytest.param(
            [entry("package/folder", b"1;\n", type=tarfile.DIRTYPE)], id="folder with data"
        ),
        pytest.param([entry("package/hidden.js", b"1;\n", type=b"Q")], id="unknown type"),
        pytest.param([HIDDEN, END, b"x" * BLOCK], id="data after the end"),
    ],
)
def test_entries_that_tools_read_differently_leave_the_scan_incomplete(config, parts):
    contents = read(config, MANIFEST, *parts, END)
    assert "archive.invalid" in signals(contents)
    assert not contents.complete


@pytest.mark.parametrize(
    "form",
    [tarfile.USTAR_FORMAT, tarfile.GNU_FORMAT, tarfile.PAX_FORMAT],
    ids=["ustar", "gnu", "pax"],
)
def test_the_formats_that_tools_write_are_plain(config, form):
    names = ["package/index.js", "package/" + "folder/" * 12 + "deep.js", "package/caf\u00e9.js"]
    if form != tarfile.USTAR_FORMAT:
        names.append("package/" + "folder/" * 60 + "deeper.js")
    parts = [MANIFEST]
    for name in names:
        header = tarfile.TarInfo(name)
        header.size, header.mtime, header.uname = 3, 1234567890.5, "caf\u00e9"
        parts.append(header.tobuf(form) + b"1;\n".ljust(BLOCK, b"\0"))
    folder = tarfile.TarInfo("package/lib")
    folder.type = tarfile.DIRTYPE
    contents = read(config, *parts, folder.tobuf(form), END)
    assert paths(contents) == ["package/package.json", *names, "package/lib"]
    assert signals(contents) == []
    assert contents.complete


def test_what_comes_before_a_damaged_part_is_kept(config):
    archive = gzip.compress(MANIFEST + SCRIPT) + b"not gzip"
    contents = read_archive(archive, config.limits)
    assert paths(contents) == ["package/package.json", "package/index.js"]
    assert signals(contents) == ["archive.invalid"]
    assert not contents.complete
