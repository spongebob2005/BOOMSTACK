"""The files of a wheel against RECORD, the list of them that it comes with."""

import dataclasses
import hashlib
import time
import tracemalloc
from datetime import UTC, datetime

import pytest

from boomstack.acquisition.archive import MB
from boomstack.ecosystems.pypi import record
from boomstack.ecosystems.pypi.wheel import read_wheel
from boomstack.models import FileList, Severity
from boomstack.policy.engine import load_policy
from boomstack.report import build_report
from boomstack.scan import run_scan
from tests.conftest import ExpiresAfter, StaticAdvisories, serve_pypi
from tests.fixtures.python_packages import TARGET, WHEEL_NAME
from tests.fixtures.zip_builder import (
    DEFLATED,
    ZipMember,
    encoded_hash,
    make_wheel_archive,
    make_zip,
    record_of,
)

INFO = "demo-1.0.dist-info"
LIST = f"{INFO}/RECORD"
FILES = {
    "demo/__init__.py": b"ANSWER = 42\n",
    "demo/data/names.txt": b"a\nb\n",
    f"{INFO}/METADATA": b"Metadata-Version: 2.1\nName: demo\nVersion: 1.0\n",
    f"{INFO}/WHEEL": b"Wheel-Version: 1.0\n",
}
FITS = FileList(LIST)


def row(name: str, data: bytes = b"", kind: str = "sha256") -> tuple[str, str, int]:
    return name, f"{kind}={encoded_hash(data, kind)}", len(data)


def rows() -> dict[str, tuple]:
    """The rows of a list that fits, by path."""
    fitting = {name: row(name, data) for name, data in FILES.items()}
    return {**fitting, LIST: (LIST, "", "")}


def wheel(listed, more=()) -> bytes:
    """``listed`` is the RECORD as bytes, or its rows."""
    raw = listed if isinstance(listed, bytes) else record_of(listed)
    members = [ZipMember(name, data, DEFLATED) for name, data in FILES.items()]
    return make_zip([*members, *more, ZipMember(LIST, raw)])


def compared(config, listed, more=()):
    contents = read_wheel(wheel(listed, more), config.limits)
    assert contents.complete, contents.findings
    return contents.file_list


def test_a_list_that_fits(config):
    assert compared(config, rows().values()) == FITS
    assert compared(config, reversed(rows().values())) == FITS


@pytest.mark.parametrize("kind", ["sha256", "sha384", "sha512"])
def test_the_hashes_that_the_standard_allows_are_checked(config, kind):
    listed = rows()
    for name, data in FILES.items():
        listed[name] = row(name, data, kind)
    assert compared(config, listed.values()) == FITS
    listed["demo/__init__.py"] = row("demo/__init__.py", b"ANSWER = 41\n", kind)
    assert compared(config, listed.values()) == FileList(LIST, altered=("demo/__init__.py",))


@pytest.mark.parametrize("size", [100, 5 * MB])
@pytest.mark.parametrize("method", [0, DEFLATED])
def test_the_last_byte_of_a_large_file_counts(config, size, method):
    """The rest of the scan reads only the start of files like these."""
    name, data = "demo/core.pyd", b"\x7fELF" + bytes(size)
    member = [ZipMember(name, data[:-1] + b"\x01", method)]
    limits = dataclasses.replace(config.limits, max_compression_ratio=2000)
    config = dataclasses.replace(config, limits=limits)
    changed = [*rows().values(), row(name, data)]
    assert compared(config, changed, member) == FileList(LIST, altered=(name,))
    assert compared(config, [*rows().values(), row(name, member[0].data)], member) == FITS


@pytest.mark.parametrize("size", [100, 5 * MB])
def test_a_damaged_end_of_a_file_is_noticed(config, size):
    member = ZipMember("demo/core.pyd", b"\x7fELF" + bytes(size), crc=5)
    contents = read_wheel(
        wheel([*rows().values(), row(member.name, member.data)], [member]), config.limits
    )
    (binary, damaged) = contents.findings
    assert (binary.signal_id, damaged.signal_id) == ("archive.binary_file", "archive.invalid")
    assert damaged.evidence[0].excerpt == "the data of an entry does not match its header"
    assert not contents.complete


def test_every_added_file_is_named(config):
    more = [ZipMember("demo/new.py", b"X = 1\n"), ZipMember("demo.pth", b"import demo\n")]
    expected = FileList(LIST, unlisted=("demo/new.py", "demo.pth"))
    assert compared(config, rows().values(), more) == expected


@pytest.mark.parametrize(
    "stated",
    [
        [],
        ["", ""],
        ["md5=1B2M2Y8AsgTpgAmY7PhCfg", "0"],
        ["sha1=2jmj7l5rSw0yVb_vlWAYkK_YBwk", "0"],
        ["SHA256=47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU", "0"],
        ["47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU", "0"],
    ],
)
def test_a_file_without_a_hash_that_counts_is_as_good_as_not_listed(config, stated):
    listed = [*rows().values(), ["demo/empty.py", *stated]]
    found = compared(config, listed, [ZipMember("demo/empty.py")])
    assert found == FileList(LIST, unlisted=("demo/empty.py",))


@pytest.mark.parametrize(
    "value", ["sha256=", "sha256=x", "sha256==", "sha256=e3b0c44298fc1c149afb"]
)
def test_a_hash_that_cannot_be_right_is_a_wrong_one(config, value):
    listed = [*rows().values(), ["demo/empty.py", value, "0"]]
    found = compared(config, listed, [ZipMember("demo/empty.py")])
    assert found == FileList(LIST, altered=("demo/empty.py",))


def test_the_ways_to_write_a_hash(config):
    name, listed = "demo/__init__.py", rows()
    in_hex = f"sha256={hashlib.sha256(FILES[name]).hexdigest()}"
    for right in (in_hex, listed[name][1] + "="):
        listed[name] = (name, right, "")
        assert compared(config, listed.values()) == FITS
    listed[name] = (name, f"sha256={hashlib.sha256(b'other').hexdigest()}", "")
    assert compared(config, listed.values()) == FileList(LIST, altered=(name,))


def test_all_hashes_of_a_file_have_to_be_right(config):
    name = "demo/__init__.py"
    for other in (row(name, b"else"), row(name, b"else", "sha512")):
        for listed in ([*rows().values(), other], [other, *rows().values()]):
            assert compared(config, listed) == FileList(LIST, altered=(name,))
    for same in (row(name, FILES[name]), row(name, FILES[name], "sha512"), (name, "", "")):
        assert compared(config, [*rows().values(), same]) == FITS


def test_every_copy_of_a_repeated_file_is_checked(config):
    name = "demo/__init__.py"
    contents = read_wheel(wheel(rows().values(), [ZipMember(name, b"other")]), config.limits)
    assert contents.file_list == FileList(LIST, altered=(name,))
    assert [f.signal_id for f in contents.findings] == ["archive.duplicate_entry"]


def test_the_last_of_several_lists_counts(config):
    """That is the one that pip reads."""
    fitting, other = record_of(rows().values()), b"six.py,,\n"
    members = [ZipMember(name, data) for name, data in FILES.items()]
    for first, last in ((fitting, other), (other, fitting)):
        data = make_zip([*members, ZipMember(LIST, first), ZipMember(LIST, last)])
        found = read_wheel(data, config.limits).file_list
        assert (found == FITS) == (last == fitting)


def test_a_file_whose_path_only_windows_understands_is_not_missing(config):
    member = ZipMember("demo\\new.py", b"X = 1\n")
    contents = read_wheel(
        wheel([*rows().values(), row("demo/new.py", member.data)], [member]), config.limits
    )
    assert [f.signal_id for f in contents.findings] == ["archive.invalid"]
    assert contents.file_list == FITS


def test_two_folders_with_metadata_have_no_list_that_counts(config):
    other = ZipMember("other-2.dist-info/METADATA", FILES[f"{INFO}/METADATA"])
    contents = read_wheel(wheel(rows().values(), [other]), config.limits)
    assert not contents.complete
    assert contents.file_list is None


def test_the_ways_to_write_a_path(config):
    listed = rows()
    listed["demo/__init__.py"] = (".\\demo\\__init__.py", *listed["demo/__init__.py"][1:])
    listed["demo/data/names.txt"] = ("demo//data/./names.txt", *listed["demo/data/names.txt"][1:])
    assert compared(config, listed.values()) == FITS
    # What needs quotes in the list, and what is no plain letter
    odd = [ZipMember(name, b"1") for name in ('demo/a,"b".txt', "demo/é.txt", "demo/ x.txt")]
    assert compared(config, [*rows().values(), *(row(m.name, b"1") for m in odd)], odd) == FITS


def test_the_list_and_its_signatures_are_not_in_the_list(config):
    signatures = [ZipMember(f"{LIST}.jws", b"{}"), ZipMember(f"{LIST}.p7s", b"x")]
    listed = rows()
    assert compared(config, listed.values(), signatures) == FITS
    del listed[LIST]
    assert compared(config, listed.values(), signatures) == FITS
    listed[f"{LIST}.p7s"] = (f"{LIST}.p7s", "", "")
    assert compared(config, listed.values()) == FileList(LIST, missing=(f"{LIST}.p7s",))
    del listed[f"{LIST}.p7s"]
    # Elsewhere, these names are ordinary.
    found = compared(config, listed.values(), [ZipMember("demo/RECORD"), ZipMember("RECORD.jws")])
    assert found == FileList(LIST, unlisted=("demo/RECORD", "RECORD.jws"))


def test_folders_are_not_listed(config):
    assert compared(config, rows().values(), [ZipMember("demo/empty/")]) == FITS


@pytest.mark.parametrize(
    ("name", "shown"),
    [
        ("demo/gone.py", "demo/gone.py"),
        (f"{INFO}/LICENSE", f"{INFO}/LICENSE"),
        # pip deletes these when it removes the package, whoever they belong to.
        ("other/api.py", "other/api.py"),
        ("other", "other"),
        ("other/", "other"),
        ("requests-2.0.dist-info/METADATA", "requests-2.0.dist-info/METADATA"),
        ("six.py", "six.py"),
        ("../../../notes.txt", "../../../notes.txt"),
        ("..\\..\\Scripts\\pip.exe", "../../Scripts/pip.exe"),
        ("demo/../other/api.py", "demo/../other/api.py"),
        ("/home/user/notes.txt", "/home/user/notes.txt"),
        ("C:\\Users\\user\\notes.txt", "C:/Users/user/notes.txt"),
        # The folder that holds every package
        ("", "."),
        (".", "."),
        ("./", "."),
        ("demo/..", "demo/.."),
    ],
)
def test_what_is_listed_and_not_there(config, name, shown):
    found = compared(config, [*rows().values(), (name, "", "")])
    assert found == FileList(LIST, missing=(shown,))


@pytest.mark.parametrize(
    ("raw", "detail"),
    [
        (b"demo/\xff.py,,\n", "it is not valid UTF-8"),
        (b"\n", "it has an empty line"),
        (record_of(rows().values()) + b"\n", "it has an empty line"),
        (b"a" * 200_000, "field larger than field limit (131072)"),
    ],
)
def test_a_list_that_pip_cannot_read_leaves_the_scan_incomplete(config, raw, detail):
    contents = read_wheel(wheel(raw), config.limits)
    (finding,) = contents.findings
    assert (finding.signal_id, finding.severity) == ("manifest.invalid", Severity.HIGH)
    assert (finding.evidence[0].location, finding.evidence[0].excerpt) == (LIST, detail)
    assert not contents.complete
    assert contents.file_list is None


def test_an_empty_list_names_nothing(config):
    found = compared(config, b"")
    assert found == FileList(LIST, unlisted=tuple(FILES))


def test_a_list_can_be_longer_than_other_files_that_are_read(config):
    """That of a package with 15,000 files has 2 MB."""
    names = [f"demo/{'long' * 30}/{n}.py" for n in range(12_000)]
    more = [ZipMember(name) for name in names]
    listed = [*rows().values(), *(row(name) for name in names)]
    data = wheel(listed, more)
    assert len(record_of(listed)) > config.limits.max_file_mb * MB
    contents = read_wheel(data, config.limits)
    assert contents.complete
    assert contents.file_list == FITS


def test_a_list_has_room_for_repeated_and_missing_files(config):
    limits = dataclasses.replace(config.limits, max_members=10)
    config = dataclasses.replace(config, limits=limits)
    listed = [*rows().values()] * 4
    assert compared(config, listed) == FITS
    contents = read_wheel(wheel([*listed, *listed]), config.limits)
    assert [f.signal_id for f in contents.findings] == ["analysis.truncated"]


@pytest.mark.parametrize(
    "raw",
    [
        pytest.param(b"#" * (record.MAX_BYTES + 1), id="many bytes"),
        pytest.param(b"a\n" * (record.MAX_BYTES // 2), id="the same line many times"),
        pytest.param(b"".join(b"%d\n" % n for n in range(900_000)), id="many lines"),
    ],
)
def test_a_list_that_is_too_long_is_not_read(config, raw):
    data = wheel(raw)
    tracemalloc.start()
    started = time.perf_counter()
    contents = read_wheel(data, config.limits)
    assert time.perf_counter() - started < 20  # a second or two
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert peak < 500 * MB
    (finding,) = contents.findings
    assert (finding.signal_id, finding.severity) == ("analysis.truncated", Severity.INFO)
    assert finding.evidence[0].location == LIST
    assert not contents.complete


def test_the_time_limit_covers_the_comparison(config):
    large = ZipMember("demo/core.pyd", b"\x7fELF" + bytes(5 * MB))
    data = wheel([*rows().values(), row(large.name, large.data)], [large])
    ends = []
    for checks in range(200):
        contents = read_wheel(data, config.limits, ExpiresAfter(checks))
        if contents.complete:
            break
        (problem,) = (f for f in contents.findings if f.signal_id != "archive.binary_file")
        assert problem.signal_id == "analysis.out_of_time"
        assert contents.file_list is None
        ends.append(problem.evidence[0].location)
    assert contents.file_list == FITS
    assert set(ends) == {"archive", LIST}
    # Twice for each entry, to find the list and to compare, and within the large one
    assert ends.count(LIST) > 2 * len(FILES) + 5


def test_the_files_are_compared_even_if_not_all_code_was_read(config):
    limits = dataclasses.replace(config.limits, max_code_files=1)
    more = [ZipMember("demo/a.py", b"A = 1\n"), ZipMember("demo/b.py", b"B = 1\n")]
    contents = read_wheel(wheel(rows().values(), more), limits)
    assert not contents.complete
    assert contents.file_list.unlisted == ("demo/a.py", "demo/b.py")


def test_an_archive_over_the_limits_is_not_unpacked_for_it(config):
    limits = dataclasses.replace(config.limits, max_declared_total_mb=1)
    members = [ZipMember(LIST, record_of(rows().values())), ZipMember("demo/a", bytes(2 * MB))]
    contents = read_wheel(
        make_zip([*(ZipMember(name, data) for name, data in FILES.items()), *members]), limits
    )
    assert [f.signal_id for f in contents.findings] == ["archive.limit_exceeded"]
    assert contents.file_list is None


@pytest.mark.parametrize("name", ["METADATA", "WHEEL", "entry_points.txt"])
def test_metadata_that_pip_refuses_leaves_the_scan_incomplete(config, name):
    path = f"{INFO}/{name}"
    files = FILES | {path: FILES.get(path, b"") + b"X: \xff\n"}
    data = make_wheel_archive(INFO, [ZipMember(name, data) for name, data in files.items()])
    contents = read_wheel(data, config.limits)
    (finding,) = contents.findings
    assert (finding.signal_id, finding.severity) == ("manifest.invalid", Severity.HIGH)
    assert finding.evidence[0].location == path
    assert not contents.complete
    assert contents.file_list == FITS


CHANGED = {
    "manifest.files_altered": lambda: wheel(
        [*rows().values(), row("demo/__init__.py", b"ANSWER = 41\n")]
    ),
    "manifest.files_unlisted": lambda: wheel(
        rows().values(), [ZipMember("demo/new.py", b"X = 1\n")]
    ),
    "manifest.files_missing": lambda: wheel([*rows().values(), row("other/api.py")]),
}


def report_on(config, target, **kwargs):
    policy = load_policy()
    run = run_scan(
        str(target),
        config,
        policy,
        "developer",
        package_manager="pip",
        python=TARGET,
        advisories=StaticAdvisories(),
        now=datetime(2026, 12, 29, tzinfo=UTC),
        **kwargs,
    )
    return build_report(run, config, policy)


@pytest.mark.parametrize("local", [False, True])
@pytest.mark.parametrize("signal", CHANGED)
def test_a_changed_wheel_is_a_warning(config, tmp_path, signal, local):
    data = CHANGED[signal]()
    if local:
        (tmp_path / WHEEL_NAME).write_bytes(data)
        report = report_on(config, tmp_path / WHEEL_NAME)
    else:
        report = report_on(config, "demo", fetcher=serve_pypi("demo", {WHEEL_NAME: data}))
    (finding,) = (f for f in report["findings"] if f["signal_id"].startswith("manifest."))
    assert (finding["signal_id"], finding["severity"]) == (signal, "high")
    assert finding["plugin_id"] == "manifest-integrity"
    assert "one file" in finding["explanation"]
    assert report["risk"]["complete"]
    assert report["decision"]["action"] == "warn"


def test_many_files_are_counted_and_a_few_named(config):
    more = [ZipMember(f"demo/{n}.py") for n in range(20)]
    fetcher = serve_pypi("demo", {WHEEL_NAME: wheel(rows().values(), more)})
    report = report_on(config, "demo", fetcher=fetcher)
    (finding,) = (f for f in report["findings"] if f["signal_id"] == "manifest.files_unlisted")
    assert "20 files" in finding["explanation"]
    assert [e["location"] for e in finding["evidence"]] == [f"demo/{n}.py" for n in range(5)]


def test_what_was_found_is_kept_if_the_metadata_cannot_be_read(config):
    limits = dataclasses.replace(config.limits, max_file_mb=0)
    config = dataclasses.replace(config, limits=limits)
    data = CHANGED["manifest.files_altered"]()
    report = report_on(config, "demo", fetcher=serve_pypi("demo", {WHEEL_NAME: data}))
    assert "manifest.files_altered" in {f["signal_id"] for f in report["findings"]}
    assert not report["risk"]["complete"]


def test_other_files_can_have_any_encoding(config):
    files = FILES | {f"{INFO}/top_level.txt": b"\xff\n", f"{INFO}/LICENSE": b"\xe9\n"}
    data = make_wheel_archive(INFO, [ZipMember(name, data) for name, data in files.items()])
    assert read_wheel(data, config.limits).complete
