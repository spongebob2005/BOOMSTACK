"""Source distributions: what the scan lists must be what pip would unpack and build."""

import bz2
import dataclasses
import gzip

import pytest

from boomstack.ecosystems.pypi.sdist import read_sdist
from boomstack.models import Severity
from tests.fixtures.build_fixtures import Member, make_tgz
from tests.fixtures.zip_builder import ZipMember, make_zip

SETUP = Member("demo-1.0/setup.py", b"SETUP = 1\n")
INFO = Member("demo-1.0/PKG-INFO", b"Name: demo\n")
MODULE = Member("demo-1.0/demo.py", b"ANSWER = 42\n")


def link(name: str, target: str, kind: str = "symlink") -> Member:
    return Member(f"demo-1.0/{name}", kind=kind, linkname=target)


def signals(contents) -> list[str]:
    return [finding.signal_id for finding in contents.findings]


def excerpts(contents) -> str:
    return " ".join(finding.evidence[0].excerpt for finding in contents.findings)


@pytest.mark.parametrize("extension", [".tar.gz", ".tgz", ".tar.bz2", ".tbz", ".zip"])
def test_every_supported_format_is_read_completely(config, extension):
    members = [SETUP, INFO, MODULE]
    data = make_tgz(members)
    if "b" in extension:
        data = bz2.compress(gzip.decompress(data))
    if extension == ".zip":
        data = make_zip(ZipMember(member.name, member.data) for member in members)
    contents = read_sdist(data, extension, config.limits)
    assert contents.complete
    assert contents.findings == ()
    assert contents.root == "demo-1.0"
    assert {file.path: file.text for file in contents.files} == {
        member.name: member.data.decode() for member in members
    }


@pytest.mark.parametrize("extension", [".tar.xz", ".tar", ".tar.lzma"])
def test_other_formats_are_incomplete_and_say_so(config, extension):
    contents = read_sdist(b"", extension, config.limits)
    (finding,) = contents.findings
    assert (finding.signal_id, finding.severity) == ("archive.unsupported", Severity.INFO)
    assert finding.evidence[0].excerpt == extension
    assert not contents.complete


@pytest.mark.parametrize(
    ("data", "extension"),
    [(b"", ".tar.gz"), (b"x", ".tar.bz2"), (b"x", ".zip"), (make_tgz([SETUP]), ".tar.bz2")],
)
def test_a_file_in_another_format_than_its_name_says_is_unreadable(config, data, extension):
    contents = read_sdist(data, extension, config.limits)
    assert signals(contents) == ["archive.invalid"]
    assert not contents.complete


def test_files_without_a_common_folder_have_no_root(config):
    members = [Member("pyproject.toml", b"[project]\n"), Member("demo/a.py", b"A = 1\n")]
    contents = read_sdist(make_tgz(members), ".tar.gz", config.limits)
    assert contents.root == ""
    assert contents.get("pyproject.toml").text == "[project]\n"
    assert contents.complete


@pytest.mark.parametrize(
    "members",
    [
        [INFO, MODULE],
        # With a second folder at the top, pip keeps both and finds no setup.py beside them.
        [SETUP, Member("other/a.py", b"")],
        [Member("setup.py/a.txt", b"")],
    ],
)
def test_an_archive_that_pip_cannot_build_is_incomplete(config, members):
    contents = read_sdist(make_tgz(members), ".tar.gz", config.limits)
    assert "manifest.missing" in signals(contents)
    assert not contents.complete


def test_a_build_file_that_is_too_large_to_read_leaves_the_scan_incomplete(config):
    limits = dataclasses.replace(config.limits, max_file_mb=1)
    large = Member("demo-1.0/pyproject.toml", b"#" * (1024 * 1024 + 1))
    contents = read_sdist(make_tgz([SETUP, large]), ".tar.gz", limits)
    assert signals(contents) == ["analysis.truncated"]
    assert not contents.complete


@pytest.mark.parametrize("kind", ["symlink", "hardlink"])
def test_an_ordinary_link_is_only_mentioned(config, kind):
    members = [SETUP, MODULE, link("copy.py", "demo-1.0/demo.py", kind)]
    contents = read_sdist(make_tgz(members), ".tar.gz", config.limits)
    (finding,) = contents.findings
    assert (finding.signal_id, finding.severity) == ("archive.link", Severity.INFO)
    assert contents.files[-1].link_target == "demo-1.0/demo.py"
    assert contents.complete


@pytest.mark.parametrize(
    ("members", "doubt"),
    [
        # Writing to the second name of a file changes the file: setup.py is replaced here.
        (
            [link("a.txt", "demo-1.0/setup.py", "hardlink"), Member("demo-1.0/a.txt", b"X = 1")],
            "written through a link",
        ),
        (
            [link("a.txt", "demo-1.0/setup.py", "hardlink"), Member("demo-1.0/A.TXT", b"X = 1")],
            "written through a link",
        ),
        ([link("here", "."), Member("demo-1.0/here/setup.py", b"X = 1")], "written through a link"),
        ([link("a", "."), Member("demo-1.0/a/b/c.py", b"X = 1")], "written through a link"),
        ([MODULE, link("pyproject.toml", "demo.py")], "a link stands in for a file"),
        ([MODULE, link("demo.py", "other.py")], "a link takes the place of another entry"),
        ([MODULE, link("DEMO.py", "other.py")], "a link takes the place of another entry"),
        ([Member("demo-1.0/./setup.py", b"X = 1")], "empty or '.' parts"),
        ([Member("demo-1.0\\setup.py", b"X = 1")], "backslash"),
        ([Member("demo-1.0/setup.py.", b"X = 1")], "take for another file"),
    ],
)
def test_entries_that_can_replace_another_file_leave_the_scan_incomplete(config, members, doubt):
    contents = read_sdist(make_tgz([SETUP, *members]), ".tar.gz", config.limits)
    assert "archive.invalid" in signals(contents)
    assert doubt in excerpts(contents)
    assert not contents.complete


def test_an_entry_for_the_top_folder_is_harmless(config):
    members = [Member(".", kind="dir"), Member("setup.py", b"SETUP = 1\n"), Member("a.py", b"")]
    contents = read_sdist(make_tgz(members), ".tar.gz", config.limits)
    assert contents.root == ""
    assert contents.findings == ()
    assert contents.complete


def test_a_name_at_the_top_of_the_archive_cannot_hide_behind_a_dot(config):
    members = [Member("setup.py", b"SETUP = 1\n"), Member("./setup.py", b"SETUP = 2\n")]
    contents = read_sdist(make_tgz([*members, MODULE]), ".tar.gz", config.limits)
    assert contents.get("setup.py").text == "SETUP = 2\n"
    assert {"archive.invalid", "archive.duplicate_entry"} <= set(signals(contents))


def test_a_file_that_is_also_a_zip_archive_leaves_the_scan_incomplete(config):
    # A gzip header can hold data of any kind, such as a whole zip archive.
    hidden = make_zip([ZipMember("demo-1.0/setup.py", b"OTHER = 1\n")])
    raw = make_tgz([SETUP])
    assert raw[3] == 0  # no optional header fields yet
    extra = len(hidden).to_bytes(2, "little") + hidden
    data = raw[:3] + b"\4" + raw[4:10] + extra + raw[10:]
    assert gzip.decompress(data) == gzip.decompress(raw)
    contents = read_sdist(data, ".tar.gz", config.limits)
    assert contents.get("demo-1.0/setup.py").text == "SETUP = 1\n"
    assert signals(contents) == ["archive.invalid"]
    assert "zip archive" in excerpts(contents)
    assert not contents.complete
