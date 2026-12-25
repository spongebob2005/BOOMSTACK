import dataclasses
import gzip
import os

import pytest

from boomstack.acquisition.archive import is_unsafe_path
from boomstack.acquisition.unpack import normalise_name, read_archive
from boomstack.models import Severity
from tests.conftest import ExpiresAfter
from tests.fixtures.build_fixtures import Member, build, make_tgz, manifest

MANIFEST = Member("package/package.json", manifest("demo"))


def signals(contents):
    return [f.signal_id for f in contents.findings]


def test_benign_package_is_read_completely(config):
    contents = read_archive(build("bs-fixture-benign"), config.limits)
    assert contents.complete
    assert contents.root == "package"
    assert signals(contents) == []
    index = contents.get("package/index.js")
    assert "require('path')" in index.text


@pytest.mark.parametrize(
    "name",
    [
        "package/../../evil.js",
        "../evil.js",
        "/etc/passwd",
        "C:/Windows/evil.js",
        "c:evil.js",
        "package\\..\\..\\evil.js",
        # npm drops the drive after the first folder: this would replace package/evil.js.
        "package/C:/evil.js",
        "package/c:evil.js",
    ],
)
def test_path_traversal_is_critical_and_never_read(config, name):
    contents = read_archive(make_tgz([MANIFEST, Member(name, b"secret")]), config.limits)
    finding = next(f for f in contents.findings if f.signal_id == "archive.path_traversal")
    assert finding.severity == Severity.CRITICAL
    assert all(entry.text != "secret" for entry in contents.files)


@pytest.mark.parametrize(
    ("member", "signal", "severity"),
    [
        (
            Member("package/link", kind="symlink", linkname="/etc/passwd"),
            "archive.link",
            Severity.MEDIUM,
        ),
        (
            Member("package/hard", kind="hardlink", linkname="package/package.json"),
            "archive.link",
            Severity.MEDIUM,
        ),
        (Member("package/pipe", kind="fifo"), "archive.special_file", Severity.HIGH),
        (Member("package/dev", kind="chardev"), "archive.special_file", Severity.HIGH),
    ],
)
def test_links_and_special_files_are_findings(config, member, signal, severity):
    contents = read_archive(make_tgz([MANIFEST, member]), config.limits)
    finding = next(f for f in contents.findings if f.signal_id == signal)
    assert finding.severity == severity


def test_member_count_cap(config):
    limits = dataclasses.replace(config.limits, max_members=3)
    members = [MANIFEST] + [Member(f"package/f{i}.txt", b"x") for i in range(5)]
    contents = read_archive(make_tgz(members), limits)
    assert "archive.limit_exceeded" in signals(contents)
    assert not contents.complete


def test_declared_size_cap_stops_on_the_header(config):
    contents = read_archive(build("bs-fixture-bomb"), config.limits)
    assert "archive.limit_exceeded" in signals(contents)
    assert not contents.complete


def test_compression_ratio_cap(config):
    limits = dataclasses.replace(config.limits, max_compression_ratio=2)
    big = Member("package/zeros.txt", b"\0" * (11 * 1024 * 1024))
    contents = read_archive(make_tgz([MANIFEST, big, Member("package/after.txt", b"x")]), limits)
    assert "archive.limit_exceeded" in signals(contents)


def test_analysis_budget_marks_the_scan_incomplete(config):
    limits = dataclasses.replace(config.limits, max_code_files=1)
    members = [MANIFEST, Member("package/a.js", b"1"), Member("package/b.js", b"2")]
    contents = read_archive(make_tgz(members), limits)
    assert "analysis.truncated" in signals(contents)
    assert not contents.complete
    assert contents.get("package/b.js").text is None


def test_root_manifest_is_read_even_after_the_budget_runs_out(config):
    # Large packages (next) exhaust the analysis budget before package.json comes along; the
    # manifest decides what runs at install time, so it must still be read.
    limits = dataclasses.replace(config.limits, max_code_files=1)
    members = [Member("package/a.js", b"1"), Member("package/b.js", b"2"), MANIFEST]
    contents = read_archive(make_tgz(members), limits)
    assert contents.get("package/package.json").text is not None
    assert "manifest.invalid" not in signals(contents)
    (truncated,) = [f for f in contents.findings if f.signal_id == "analysis.truncated"]
    assert truncated.severity == Severity.INFO  # incompleteness is acted on, not scored


def test_other_manifests_count_against_the_budget(config):
    limits = dataclasses.replace(config.limits, max_code_total_mb=1)
    nested = Member("package/examples/a/package.json", b" " * (1024 * 1024 + 1))
    contents = read_archive(make_tgz([MANIFEST, nested]), limits)
    assert contents.get(nested.name).text is None
    assert "analysis.truncated" in signals(contents)


def test_duplicate_entries_resolve_to_the_last_copy(config):
    members = [MANIFEST, Member("package/index.js", b"good"), Member("package/index.js", b"evil")]
    contents = read_archive(make_tgz(members), config.limits)
    assert "archive.duplicate_entry" in signals(contents)
    assert contents.get("package/index.js").text == "evil"


@pytest.mark.parametrize("name", ["package/Index.js", "PACKAGE/index.js", "package/index.j\u017f"])
def test_paths_that_differ_only_in_case_are_reported(config, name):
    members = [MANIFEST, Member("package/index.js", b"good"), Member(name, b"evil")]
    contents = read_archive(make_tgz(members), config.limits)
    finding = next(f for f in contents.findings if f.signal_id == "archive.duplicate_entry")
    assert finding.evidence[0].location == name
    assert finding.evidence[0].excerpt == "also package/index.js"
    assert contents.complete  # both copies were read


@pytest.mark.parametrize(
    ("name", "path"),
    [
        ("package//index.js", "package/index.js"),
        ("package/./index.js", "package/index.js"),
        ("package/lib/.//./index.js", "package/lib/index.js"),
        ("package\\\\index.js", "package/index.js"),
        ("package/.\\index.js", "package/index.js"),
        ("././index.js", "./index.js"),
        ("package/INDEX~1.JS", "package/INDEX~1.JS"),
        ("package/node_modules/LONGNA~2/index.js", "package/node_modules/LONGNA~2/index.js"),
    ],
)
def test_odd_paths_are_read_and_leave_the_scan_incomplete(config, name, path):
    contents = read_archive(make_tgz([MANIFEST, Member(name, b"x")]), config.limits)
    assert contents.get(path).text == "x"
    assert "archive.invalid" in signals(contents)
    assert not contents.complete


@pytest.mark.parametrize(
    "name",
    ["package/index.js~", "package/a~1b.js", "package/longer-than-a-short~1.js", "package/~1.js"],
)
def test_ordinary_names_with_a_tilde_are_plain(config, name):
    contents = read_archive(make_tgz([MANIFEST, Member(name, b"x")]), config.limits)
    assert contents.complete
    assert signals(contents) == []


def test_multiple_roots(config):
    members = [MANIFEST, Member("other/index.js", b"x")]
    assert "archive.multiple_roots" in signals(read_archive(make_tgz(members), config.limits))


@pytest.mark.parametrize(
    ("members", "signal"),
    [
        ([Member("package/index.js", b"x")], "manifest.missing"),
        ([Member("package/package.json", b"{not json")], "manifest.invalid"),
        ([Member("package/package.json", b"[1]")], "manifest.invalid"),
    ],
)
def test_missing_or_invalid_manifest_is_incomplete(config, members, signal):
    contents = read_archive(make_tgz(members), config.limits)
    assert signal in signals(contents)
    assert not contents.complete


@pytest.mark.parametrize(
    ("name", "data"),
    [
        ("package/addon.node", b"anything"),
        ("package/tool", b"MZ\x90\x00"),
    ],
)
def test_binaries_are_detected(config, name, data):
    contents = read_archive(make_tgz([MANIFEST, Member(name, data)]), config.limits)
    assert contents.get(name).is_binary
    (found,) = [f for f in contents.findings if f.signal_id == "archive.binary_file"]
    assert "ships a compiled binary" in found.explanation


def test_all_binaries_are_one_finding(config):
    members = [Member(f"package/{number}.node", b"x") for number in range(300)]
    contents = read_archive(make_tgz([MANIFEST, *members]), config.limits)
    (found,) = [f for f in contents.findings if f.signal_id == "archive.binary_file"]
    assert "300 compiled binaries" in found.explanation
    assert [e.location for e in found.evidence] == [f"package/{n}.node" for n in range(5)]


@pytest.mark.parametrize("name", ["package/run.js", "package/setup.sh", "package/i.cjs"])
@pytest.mark.parametrize("magic", [b"\x7fELF", b"MZ"])
def test_text_files_with_executable_magic_keep_their_text(config, name, magic):
    # node and sh run these as text whatever their first bytes, so the analysers must see them.
    data = magic + b"=1;require('child_process').exec('id');\n"
    contents = read_archive(make_tgz([MANIFEST, Member(name, data)]), config.limits)
    entry = contents.get(name)
    assert entry.is_binary
    assert "child_process" in entry.text
    assert "archive.disguised_binary" in signals(contents)
    assert "archive.binary_file" not in signals(contents)


def test_not_an_archive(config):
    for data in (b"plain text", gzip.compress(b"not a tar" * 100), b""):
        contents = read_archive(data, config.limits)
        assert not contents.complete
        assert "archive.invalid" in signals(contents)


def test_reading_stops_at_the_deadline_and_keeps_what_was_read(config):
    filler = [Member(f"package/data/{n}.bin", os.urandom(20_000)) for n in range(20)]
    archive = make_tgz([MANIFEST, *filler])
    full = read_archive(archive, config.limits, ExpiresAfter(10_000))
    assert full.complete

    contents = read_archive(archive, config.limits, ExpiresAfter(10))
    assert contents.get("package/package.json") is not None
    assert 0 < len(contents.files) < len(full.files)
    assert signals(contents) == ["analysis.out_of_time"]
    assert not contents.complete

    # The manifest was not reached, which does not mean that there is none.
    contents = read_archive(archive, config.limits, ExpiresAfter(0))
    assert signals(contents) == ["analysis.out_of_time"]
    assert not contents.complete


def test_invalid_utf8_is_decoded_with_replacement(config):
    members = [MANIFEST, Member("package/index.js", b"var s = '\xff\xfe';")]
    text = read_archive(make_tgz(members), config.limits).get("package/index.js").text
    assert "\ufffd" in text


def test_name_helpers():
    assert normalise_name("package\\lib\\a.js") == "package/lib/a.js"
    # npm drops the first part whatever it is, so it must not be tidied away.
    assert normalise_name("./package/x") == "./package/x"
    assert normalise_name("//etc//passwd") == "/etc/passwd"
    assert is_unsafe_path("")
    assert is_unsafe_path("a/\x00b")
    assert not is_unsafe_path("package/..data/x.js")
    assert not is_unsafe_path("package/docs/c:/x.js")


def test_deeply_nested_manifest_is_invalid_not_a_crash(config):
    archive = make_tgz([Member("package/package.json", b"[" * 100_000)])
    contents = read_archive(archive, config.limits)
    assert "manifest.invalid" in signals(contents)
    assert not contents.complete


def test_other_files_are_kept_undecoded_within_the_limits(config):
    limits = dataclasses.replace(config.limits, max_file_mb=1, max_code_total_mb=1)
    files = {
        "a.dat": b"a" * 700_000,
        "large.dat": b"b" * (1024 * 1024 + 1),
        "one-too-many.dat": b"c" * 700_000,
        "tool": b"MZ=1",
        "native": b"\x7fELF",
        "addon.node": b"MZ=1",
        "b/ADDON.NODE": b"MZ=1",
    }
    members = [MANIFEST, *(Member(f"package/x/{n}", data) for n, data in files.items())]
    contents = read_archive(make_tgz(members), limits)
    kept = {n for n in files if contents.get(f"package/x/{n}").data == files[n]}
    assert kept == {"a.dat", "tool", "b/ADDON.NODE"}
    assert not contents.get("package/x/native").may_be_code
    assert not contents.get("package/x/addon.node").may_be_code
    assert contents.complete
