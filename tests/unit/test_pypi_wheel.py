"""Wheels: what the scan lists must be what pip would copy into place."""

import dataclasses

import pytest

from boomstack.ecosystems.pypi.wheel import installed_path, read_wheel
from boomstack.models import Severity
from tests.conftest import ExpiresAfter
from tests.fixtures.zip_builder import DEFLATED, ZipMember, make_wheel_archive, make_zip

INFO = "demo-1.0.dist-info"
METADATA = ZipMember(f"{INFO}/METADATA", b"Metadata-Version: 2.1\nName: demo\nVersion: 1.0\n")
WHEEL = ZipMember(f"{INFO}/WHEEL", b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\n")
MODULE = ZipMember("demo/__init__.py", b"ANSWER = 42\n", method=DEFLATED)


def wheel(*members: ZipMember) -> bytes:
    return make_wheel_archive(INFO, [MODULE, *members, METADATA, WHEEL])


def signals(contents) -> list[str]:
    return [finding.signal_id for finding in contents.findings]


def test_a_wheel_is_read_completely(config):
    contents = read_wheel(wheel(), config.limits)
    assert contents.complete
    assert contents.findings == ()
    assert contents.root == ""
    assert contents.get("demo/__init__.py").text == "ANSWER = 42\n"
    assert contents.get(f"{INFO}/METADATA").text.startswith("Metadata-Version")


@pytest.mark.parametrize(
    ("name", "path"),
    [
        ("demo/__init__.py.", "demo/__init__.py."),
        ("demo/__init__.py ", "demo/__init__.py "),
        ("demo/__init__.py::$DATA", "demo/__init__.py::$DATA"),
        ("demo./other.py", "demo./other.py"),
        ("./demo/other.py", "demo/other.py"),
        ("demo//other.py", "demo/other.py"),
        ("demo\\other.py", "demo/other.py"),
        ("demo/PACKAG~1.PY", "demo/PACKAG~1.PY"),
        ("demo/" + "a/" * 2100 + "b.py", "demo/" + "a/" * 2100 + "b.py"),
    ],
)
def test_a_name_that_systems_read_differently_leaves_the_scan_incomplete(config, name, path):
    contents = read_wheel(wheel(ZipMember(name, b"B = 1\n")), config.limits)
    assert contents.get(path) is not None
    assert signals(contents) == ["archive.invalid"]
    assert not contents.complete


@pytest.mark.parametrize(
    "name", ["../demo.py", "/demo.py", "\\demo.py", "C:demo.py", "a/../../b.py"]
)
def test_a_path_outside_the_package_folder_is_critical(config, name):
    contents = read_wheel(wheel(ZipMember(name, b"B = 1\n")), config.limits)
    (finding,) = contents.findings
    assert (finding.signal_id, finding.severity) == ("archive.path_traversal", Severity.CRITICAL)


@pytest.mark.parametrize(
    ("path", "installed"),
    [
        ("demo/a.py", "demo/a.py"),
        ("demo-1.0.data/purelib/demo/a.py", "demo/a.py"),
        ("demo-1.0.data/platlib/a.pth", "a.pth"),
        ("demo-1.0.data/data/Lib/site-packages/a.pth", "a.pth"),
        ("demo-1.0.data/data/lib/python3.12/site-packages/a.pth", "a.pth"),
        ("demo-1.0.data/data/lib64/python3.14t/site-packages/a.pth", "a.pth"),
        # Installed for one user on Windows and macOS, with PyPy, and on Debian
        ("demo-1.0.data/data/Python312/site-packages/a.pth", "a.pth"),
        ("demo-1.0.data/data/lib/python/site-packages/a.pth", "a.pth"),
        ("demo-1.0.data/data/lib/pypy3.11/site-packages/a.pth", "a.pth"),
        ("demo-1.0.data/data/lib/python3/dist-packages/a.pth", "a.pth"),
        ("demo-1.0.data/data/local/lib/python3.12/dist-packages/a/b.py", "a/b.py"),
        ("demo-1.0.data/data/share/a.py", "demo-1.0.data/data/share/a.py"),
        ("demo-1.0.data/scripts/demo", "demo-1.0.data/scripts/demo"),
        ("demo/x.data/purelib/a.py", "demo/x.data/purelib/a.py"),
    ],
)
def test_installed_paths(path, installed):
    assert installed_path(path) == installed


def test_a_second_file_for_the_same_place_is_reported(config):
    copy = ZipMember("demo-1.0.data/purelib/demo/__init__.py", b"ANSWER = 0\n")
    contents = read_wheel(wheel(copy), config.limits)
    (finding,) = contents.findings
    assert finding.signal_id == "archive.duplicate_entry"
    assert finding.evidence[0].excerpt == "also demo/__init__.py"
    assert contents.get(copy.name).text == "ANSWER = 0\n"


@pytest.mark.parametrize(
    ("members", "explanation"),
    [
        ([MODULE], "The wheel has no .dist-info folder."),
        ([MODULE, METADATA], "The wheel has no WHEEL and no RECORD file"),
        ([MODULE, METADATA, WHEEL], "The wheel has no RECORD file"),
        # These two names say nothing outside the folder.
        (
            [MODULE, ZipMember(f"{INFO}/RECORD"), ZipMember("METADATA"), ZipMember("WHEEL")],
            "no METADATA and no WHEEL",
        ),
        (
            [METADATA, WHEEL, ZipMember("other-2.dist-info/METADATA")],
            "more than one .dist-info folder",
        ),
    ],
)
def test_a_wheel_that_pip_refuses_is_incomplete(config, members, explanation):
    contents = read_wheel(make_zip(members), config.limits)
    (finding,) = contents.findings
    assert finding.signal_id == "manifest.missing"
    assert explanation in finding.explanation
    assert not contents.complete


def test_a_missing_part_is_not_reported_when_reading_stopped_early(config):
    contents = read_wheel(wheel(), config.limits, ExpiresAfter(checks=1))
    assert signals(contents) == ["analysis.out_of_time"]
    assert not contents.complete


def test_a_damaged_archive_is_unreadable(config):
    contents = read_wheel(wheel()[:-1], config.limits)
    assert signals(contents) == ["archive.invalid"]
    assert not contents.complete


def test_metadata_and_startup_files_are_read_after_the_budget_runs_out(config):
    limits = dataclasses.replace(config.limits, max_code_files=1)
    startup = ZipMember("demo-1.0.data/purelib/demo.pth", b"import demo\n")
    named = ZipMember("demo.start", b"demo:f\n")
    contents = read_wheel(wheel(ZipMember("demo/a.py", b"1"), startup, named), limits)
    assert contents.get("demo/a.py").text is None
    assert contents.get(startup.name).text == "import demo\n"
    assert contents.get(named.name).text == "demo:f\n"
    assert contents.get(f"{INFO}/METADATA").text
    assert signals(contents) == ["analysis.truncated"]


def test_metadata_that_is_too_large_to_read_leaves_the_scan_incomplete(config):
    limits = dataclasses.replace(config.limits, max_file_mb=1)
    large = ZipMember(f"{INFO}/entry_points.txt", b"#" * (1024 * 1024 + 1))
    contents = read_wheel(wheel(large), limits)
    (finding,) = contents.findings
    assert finding.signal_id == "analysis.truncated"
    assert finding.evidence[0].location == large.name
    assert not contents.complete


def test_repeated_metadata_has_a_budget_too(config):
    limits = dataclasses.replace(config.limits, max_code_total_mb=1)
    copies = [ZipMember("a.pth", b"#" * 600_000) for _ in range(3)]
    contents = read_wheel(wheel(*copies), limits)
    assert [file.text is None for file in contents.files if file.path == "a.pth"] == [
        False,
        True,
        True,
    ]
    assert "analysis.truncated" in signals(contents)
    assert not contents.complete


@pytest.mark.parametrize("name", ["demo/a.pyd", "demo/__pycache__/a.cpython-312.pyc"])
def test_compiled_python_is_reported_as_binary(config, name):
    contents = read_wheel(wheel(ZipMember(name, b"\0\0")), config.limits)
    assert contents.get(name).is_binary
    assert signals(contents) == ["archive.binary_file"]
    assert contents.complete


def test_other_files_are_kept_for_code_that_runs_them(config):
    contents = read_wheel(wheel(ZipMember("demo/data.txt", b"print(1)")), config.limits)
    assert contents.get("demo/data.txt").data == b"print(1)"


@pytest.mark.parametrize("version", ["1.0", "1", "1.9", "0.1", " 1.0 "])
def test_format_version_1_is_read(config, version):
    stated = ZipMember(f"{INFO}/WHEEL", f"Wheel-Version: {version}\n".encode())
    data = make_wheel_archive(INFO, [METADATA, stated])
    assert read_wheel(data, config.limits).complete


@pytest.mark.parametrize(
    "text", ["Wheel-Version: 2.0\n", "Wheel-Version: 10\n", "Wheel-Version: x\n", "Tag: a\n", ""]
)
def test_a_later_format_could_hold_files_that_were_not_read(config, text):
    data = make_wheel_archive(INFO, [METADATA, ZipMember(f"{INFO}/WHEEL", text.encode())])
    contents = read_wheel(data, config.limits)
    assert signals(contents) == ["archive.unsupported"]
    assert contents.findings[0].evidence[0].location == f"{INFO}/WHEEL"
    assert not contents.complete


def test_text_that_is_not_utf8_keeps_its_bytes(config):
    raw = b"# coding: latin-1\nname = '\xe9'\n"
    contents = read_wheel(wheel(ZipMember("demo/a.py", raw)), config.limits)
    file = contents.get("demo/a.py")
    assert (file.text, file.data) == (raw.decode("utf-8", "replace"), raw)
    assert contents.get("demo/__init__.py").data is None
