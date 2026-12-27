"""Which package is in a folder can be told from its files."""

import hashlib
import os

import pytest

from boomstack.installers.bun_files import OwnFiles, ScannedFiles, files_of, is_from, own_files
from boomstack.installers.folders import as_is
from boomstack.models import ArchiveContents, ArchiveFile
from tests.fixtures.build_fixtures import Member, make_tgz
from tests.fixtures.bun_trees import LIMITS, put, read_archive
from tests.fixtures.npm_registry import link_folder


def sha256(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def scanned(content):
    archive = make_tgz([Member(f"package/{path}", data) for path, data in content.items()])
    return ScannedFiles.of(files_of(read_archive(archive, LIMITS)))


def test_the_files_of_an_archive_as_bun_unpacks_them():
    text, image = b"text", b"\x89PNG\0"
    contents = ArchiveContents(
        "package",
        (
            ArchiveFile("package/a.js", 4, "file", text="text"),
            ArchiveFile("package/b", 4, "file", data=text),
            ArchiveFile("other/lib/logo.png", len(image), "file", is_binary=True),
            ArchiveFile("in-no-folder.js", 4, "file", text="text"),
            ArchiveFile("package/link", 0, "symlink", link_target="../x"),
            ArchiveFile("package/lib", 0, "dir"),
        ),
    )
    assert files_of(contents) == {
        "a.js": sha256(text),
        "b": sha256(text),
        "lib/logo.png": "5 bytes",
    }


def test_a_text_that_is_not_valid_is_told_by_its_bytes(tmp_path):
    content = {"package.json": b"{}", "latin.js": "// h\u00e9".encode("latin-1")}
    assert is_from(scanned(content), put(tmp_path, content))


CONTENT = {"package.json": b"{}", "lib/a.js": b"a", "lib/logo.png": b"\x89PNG\0"}


@pytest.mark.parametrize(
    ("change", "same"),
    [
        ({}, True),
        ({"node_modules/other/index.js": b"x"}, True),  # looked at as a package of its own
        ({"lib/a.js": b"b"}, False),
        ({"lib/logo.png": b"\x89PNG"}, False),
        ({"lib/b.js": b"a"}, False),
        ({"lib/node_modules/other/index.js": b"x"}, False),
        ({".hidden": b""}, False),
    ],
)
def test_every_file_of_a_folder_has_to_be_in_the_archive(tmp_path, change, same):
    assert is_from(scanned(CONTENT), put(tmp_path, CONTENT | change)) is same


def test_a_link_in_a_package_is_never_from_its_archive(tmp_path):
    folder = put(tmp_path / "a", CONTENT)
    link_folder(folder / "more", tmp_path)
    assert (("more", None) in own_files(folder)) is True
    assert not is_from(scanned(CONTENT), folder)


def test_where_case_makes_no_difference_one_of_two_files_is_left(tmp_path):
    source = scanned({"package.json": b"{}", "A.js": b"1", "a.js": b"2"})
    for content in (b"1", b"2"):
        assert is_from(source, put(tmp_path, {"a.js": content}))
    assert not is_from(source, put(tmp_path, {"a.js": b"3"}))


def test_after_a_part_of_an_archive_only_the_known_files_are_compared(tmp_path):
    known = ArchiveFile("package/a.js", 1, "file", text="a")
    source = ScannedFiles.of(files_of(ArchiveContents("package", (known,), complete=False)))
    assert is_from(source, put(tmp_path, {"a.js": b"a", "unknown.js": b"x"}))
    assert not is_from(source, put(tmp_path, {"a.js": b"b"}))
    assert source.inside("any") is not None


def test_packages_that_came_inside_an_archive(tmp_path):
    inner = {f"node_modules/@team/in/{path}": data for path, data in CONTENT.items()}
    source = scanned(CONTENT | inner)
    folder = put(tmp_path, inner) / "node_modules/@team/in"
    assert is_from(source.inside("@team/in"), folder)
    assert source.inside("@team/i") is None
    assert source.inside("other") is None
    put(folder, {"lib/a.js": b"b"})
    assert not is_from(source.inside("@team/in"), folder)


def test_a_folder_of_the_project_is_compared_with_its_copy(tmp_path):
    own = put(tmp_path / "own", CONTENT | {"node_modules/in/a.js": b"in"})
    copy = put(tmp_path / "copy", CONTENT)
    source = OwnFiles(own)
    assert is_from(source, copy)
    assert is_from(source.inside("in"), put(tmp_path / "in", {"a.js": b"in"}))
    assert not is_from(source.inside("in"), put(tmp_path / "other", {"a.js": b"x"}))
    assert not is_from(source, put(copy, {"new.js": b""}))


def test_long_paths_and_names(tmp_path):
    deep = "/".join(["d" * 100] * 4) + "/a.js"
    content = {"package.json": b"{}", deep: b"a"}
    folder = tmp_path / "long"
    os.makedirs(as_is((folder / deep).parent))
    for path, data in content.items():
        with open(as_is(folder / path), "wb") as stream:
            stream.write(data)
    assert is_from(scanned(content), folder)
    with open(as_is(folder / deep), "wb") as stream:
        stream.write(b"b")
    assert not is_from(scanned(content), folder)
