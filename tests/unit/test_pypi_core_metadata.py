"""What a file from PyPI says about itself must fit what the index says about it."""

import pytest
from packaging.tags import Tag

from boomstack.ecosystems.pypi.core_metadata import metadata_findings, read_core_metadata
from boomstack.ecosystems.pypi.index import IndexFile
from boomstack.ecosystems.pypi.sdist import read_sdist
from boomstack.ecosystems.pypi.select import Resolution
from boomstack.ecosystems.pypi.target import PythonTarget
from boomstack.ecosystems.pypi.wheel import read_wheel
from boomstack.models import Severity
from tests.fixtures.build_fixtures import Member, make_tgz
from tests.fixtures.zip_builder import ZipMember, make_wheel_archive, make_zip

TARGET = PythonTarget.of("CPython 3.12.2 on win-amd64", (3, 12, 2), [Tag("py3", "none", "any")])
PLAIN = "Metadata-Version: 2.1\nName: demo-pkg\nVersion: 1.0\n"
FOLDER = "demo_pkg-1.0.dist-info"


def resolution(kind: str, version: str = "1.0") -> Resolution:
    name = "demo_pkg-1.0-py3-none-any.whl" if kind == "wheel" else "demo_pkg-1.0.tar.gz"
    file = IndexFile(name, f"https://example.test/{name}", None, None, None, None, False, None)
    return Resolution("demo-pkg", version, file, kind)


def check_wheel(config, metadata: str | bytes, folder: str = FOLDER, version: str = "1.0"):
    data = metadata if isinstance(metadata, bytes) else metadata.encode()
    archive = make_wheel_archive(
        folder,
        [
            ZipMember("demo.py", b"A = 1\n"),
            ZipMember(f"{folder}/METADATA", data),
            ZipMember(f"{folder}/WHEEL", b"Wheel-Version: 1.0\n"),
        ],
    )
    contents = read_wheel(archive, config.limits)
    found = read_core_metadata(contents, "wheel")
    return metadata_findings(contents, found, resolution("wheel", version), TARGET)


def check_sdist(config, *members: Member):
    contents = read_sdist(make_tgz(list(members)), ".tar.gz", config.limits)
    return contents, metadata_findings(
        contents, read_core_metadata(contents, "sdist"), resolution("sdist"), TARGET
    )


SETUP = Member("demo_pkg-1.0/setup.py", b"SETUP = 1\n")


@pytest.mark.parametrize(
    ("metadata", "folder", "version"),
    [
        (PLAIN, FOLDER, "1.0"),
        ("Name: Demo.Pkg\nVersion: 1\n", "Demo.Pkg-1.0.0.dist-info", "1.0"),
        ("Name: demo_pkg\r\nVersion: v1.0\r\n", FOLDER, "1.0"),
        ("Name: demo-pkg\nVersion: 1.0+cpu\n", "demo_pkg-1.0+cpu.dist-info", "1.0+cpu"),
        ("Name: demo-pkg\nVersion: 1!1.0\n", "demo_pkg-1!1.0.dist-info", "1!1.0"),
        # The same thing twice, and a description that looks like a header.
        ("Name: demo-pkg\nName: demo_pkg\nVersion: 1.0\n\nName: other\n", FOLDER, "1.0"),
    ],
)
def test_a_wheel_that_is_what_the_index_says(config, metadata, folder, version):
    assert check_wheel(config, metadata, folder, version) == []


@pytest.mark.parametrize(
    ("metadata", "folder"),
    [
        ("Name: other\nVersion: 1.0\n", FOLDER),
        ("Name: demo-pkg\nVersion: 1.1\n", FOLDER),
        ("Name: demo-pkg\nVersion: 1.0+local\n", FOLDER),
        ("Name: demo-pkg\nVersion: latest\n", FOLDER),
        ("Version: 1.0\n", FOLDER),
        ("Name: demo-pkg\n", FOLDER),
        ("", FOLDER),
        # Which of two counts depends on the tool.
        ("Name: demo-pkg\nName: other\nVersion: 1.0\n", FOLDER),
        ("Name: demo-pkg\nVersion: 1.0\nVersion: 2.0\n", FOLDER),
        # Names that pip does not take for "demo-pkg".
        ("Name: demo-pkg\n x\nVersion: 1.0\n", FOLDER),
        ("Name: demo-pkg \nVersion: 1.0\n", FOLDER),
        ("\ufeffName: demo-pkg\nVersion: 1.0\n", FOLDER),
        # The folder is what pip and Python go by once the wheel is installed.
        (PLAIN, "other-1.0.dist-info"),
        (PLAIN, "demo_pkg_extra-1.0.dist-info"),
        (PLAIN, "demo_pkg-1.1.dist-info"),
        (PLAIN, "demo-pkg-1.0.dist-info"),
        (PLAIN, "demo_pkg.dist-info"),
    ],
)
def test_a_wheel_that_claims_to_be_something_else(config, metadata, folder):
    (finding,) = check_wheel(config, metadata, folder)
    assert finding.signal_id == "manifest.identity_mismatch"
    assert finding.severity is Severity.HIGH
    assert finding.evidence[0].location == f"{folder}/METADATA"


def test_the_mismatch_is_shown(config):
    (finding,) = check_wheel(config, "Name: other\nName: demo-pkg\n")
    assert finding.evidence[0].excerpt == "name 'other' and 'demo-pkg', version missing"


@pytest.mark.parametrize(
    ("requirement", "fits"),
    [
        (">=3.9", True),
        (">=3.9,<4", True),
        ("", True),
        ("three", True),  # pip ignores what it cannot read
        (">=3.13", False),
        ("<3", False),
        (">=3.9\nRequires-Python: >=3.13", False),
    ],
)
def test_the_python_a_file_asks_for(config, requirement, fits):
    wheel = check_wheel(config, f"{PLAIN}Requires-Python: {requirement}\n")
    info = Member("demo_pkg-1.0/PKG-INFO", f"{PLAIN}Requires-Python: {requirement}\n".encode())
    _, sdist = check_sdist(config, SETUP, info)
    for findings in (wheel, sdist):
        assert [f.signal_id for f in findings] == ([] if fits else ["manifest.python_unsupported"])
    if not fits:
        assert wheel[0].severity is Severity.INFO
        assert TARGET.label in wheel[0].evidence[0].excerpt


@pytest.mark.parametrize("folder", ["demo_pkg-1.0", "anything"])
def test_a_source_distribution_that_is_what_the_index_says(config, folder):
    # The name of its folder means nothing to pip.
    setup = Member(f"{folder}/setup.py", b"SETUP = 1\n")
    _, findings = check_sdist(config, setup, Member(f"{folder}/PKG-INFO", PLAIN.encode()))
    assert findings == []


def test_a_source_distribution_that_claims_to_be_something_else(config):
    info = Member("demo_pkg-1.0/PKG-INFO", b"Name: other\nVersion: 1.0\n")
    _, (finding,) = check_sdist(config, SETUP, info)
    assert finding.signal_id == "manifest.identity_mismatch"
    assert finding.evidence[0].location == "demo_pkg-1.0/PKG-INFO"


def test_only_the_metadata_at_the_root_counts(config):
    nested = Member("demo_pkg-1.0/demo.egg-info/PKG-INFO", PLAIN.encode())
    contents, (finding,) = check_sdist(config, SETUP, nested)
    assert contents.complete
    assert finding.signal_id == "manifest.missing"
    assert finding.severity is Severity.INFO


def test_the_last_copy_of_the_metadata_counts_as_for_pip(config):
    copies = [
        Member("demo_pkg-1.0/PKG-INFO", PLAIN.encode()),
        Member("demo_pkg-1.0/PKG-INFO", b"Name: other\nVersion: 1.0\n"),
    ]
    _, (finding,) = check_sdist(config, SETUP, *copies)
    assert finding.signal_id == "manifest.identity_mismatch"


def test_nothing_is_added_when_the_archive_was_not_read_to_its_end(config):
    contents, findings = check_sdist(config, Member("demo_pkg-1.0/demo.py", b"A = 1\n"))
    assert not contents.complete  # it has no build file
    assert findings == []


def test_none_of_two_metadata_folders_is_picked(config):
    folders = (FOLDER, "other-1.0.dist-info")
    archive = make_zip([ZipMember(f"{folder}/METADATA", PLAIN.encode()) for folder in folders])
    contents = read_wheel(archive, config.limits)
    assert not contents.complete
    assert read_core_metadata(contents, "wheel") is None


def test_addresses_are_read_from_new_and_old_fields(config):
    text = (
        f"{PLAIN}Project-URL: Source Code , https://example.test/a,b\nProject-URL: broken\n"
        "Home-page: https://example.test\nDownload-URL: UNKNOWN\n"
    )
    archive = make_zip(
        [ZipMember(f"{FOLDER}/METADATA", text.encode()), ZipMember(f"{FOLDER}/WHEEL")]
    )
    metadata = read_core_metadata(read_wheel(archive, config.limits), "wheel")
    assert metadata.project_urls == (
        ("Source Code", "https://example.test/a,b"),
        ("homepage", "https://example.test"),
    )
