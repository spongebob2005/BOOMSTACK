"""Archives built by hand, header by header, to be read differently by different tools."""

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


def test_what_comes_before_a_damaged_part_is_kept(config):
    archive = gzip.compress(MANIFEST + SCRIPT) + b"not gzip"
    contents = read_archive(archive, config.limits)
    assert paths(contents) == ["package/package.json", "package/index.js"]
    assert signals(contents) == ["archive.invalid"]
    assert not contents.complete
