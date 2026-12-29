"""Property tests for Python packages: hostile or broken input ends in a handled result.

The archive readers are also held against ``zipfile`` and ``tarfile``, which pip unpacks with: an
archive may only count as completely read if the scan saw the same files as pip would.
"""

import gzip
import io
import json
import tarfile
import zipfile
from collections.abc import Iterator
from datetime import UTC, datetime

from hypothesis import given, settings
from hypothesis import strategies as st
from packaging.version import Version

from boomstack.acquisition.pypi import acquire_local_pypi
from boomstack.config import load_config
from boomstack.ecosystems.errors import PackageNotFound, RegistryError, VersionNotFound
from boomstack.ecosystems.pypi.history import first_wheel, package_history, version_before_this
from boomstack.ecosystems.pypi.index import read_project
from boomstack.ecosystems.pypi.sdist import read_sdist
from boomstack.ecosystems.pypi.select import resolve
from boomstack.ecosystems.pypi.spec import is_exact_version, is_valid_name, parse_spec
from boomstack.ecosystems.pypi.wheel import read_wheel
from boomstack.models import FileList, PackageIdentity, Severity
from boomstack.plugins.base import AnalysisContext
from boomstack.plugins.builtin.metadata_anomaly import MetadataAnomalyPlugin
from boomstack.policy.engine import load_policy
from boomstack.scan import run_scan
from tests.conftest import serve_pypi, simple_index
from tests.fixtures.build_fixtures import Member, make_tgz
from tests.fixtures.python_packages import (
    METADATA,
    SDIST,
    SDIST_NAME,
    TARGET,
    WHEEL,
    WHEEL_NAME,
    wheel,
)
from tests.fixtures.zip_builder import DEFLATED, STORED, ZipMember, make_wheel_archive
from tests.strategies import FUZZ, json_values

CONFIG = load_config()
POLICY = load_policy()
NOW = datetime(2026, 12, 24, 12, 0, tzinfo=UTC)
FOLDER = "demo-1.0.dist-info"
DIST_INFO = [
    ZipMember(f"{FOLDER}/METADATA", METADATA.encode()),
    ZipMember(f"{FOLDER}/WHEEL", b"Wheel-Version: 1.0\n"),
]
INDEX_URL = "https://pypi.org/simple/demo/"

# Few enough names that entries repeat, and some parts that systems or tools read in different ways.
# An archive with any of those is not clean, so they are rare enough to leave many that are.
_PLAIN_PARTS = ["demo", "pkg", "a.py", "b.py", "c.txt", "é", "setup.py", "x.pth"]
_PARTS = st.sampled_from(_PLAIN_PARTS * 3 + ["Demo", "..", ".", "", "a.py "])
_PATHS = st.lists(_PARTS, min_size=1, max_size=3).map("/".join)
_DATA = st.binary(max_size=20)


def changed_bytes(data: bytes, start: int, end: int) -> Iterator[bytes]:
    """``data`` with one byte between ``start`` and ``end`` changed, in a few ways each."""
    for at in range(start, end):
        for value in {0, ord("0"), ord("7"), 0x40, 0xFF, data[at] ^ 1} - {data[at]}:
            yield data[:at] + bytes([value]) + data[at + 1 :]


def is_clean(contents) -> bool:
    """Nothing about the archive itself would stop or warn a user."""
    return contents.complete and all(
        f.severity.rank < Severity.MEDIUM.rank for f in contents.findings
    )


def read_files(contents) -> dict[str, tuple[int, str | bytes | None]]:
    return {
        file.path: (file.size, file.data if file.text is None else file.text)
        for file in contents.files
        if file.kind == "file"
    }


def assert_same_files(contents, expected: dict[str, bytes]) -> None:
    files = read_files(contents)
    assert files.keys() == expected.keys()
    for path, (size, seen) in files.items():
        assert not path.startswith("/")
        assert ".." not in path.split("/")
        data = expected[path]
        assert size == len(data)
        assert seen in (None, data, data.decode("utf-8", "replace"))


def zip_files(data: bytes) -> dict[str, bytes]:
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        return {i.filename: archive.read(i) for i in archive.infolist() if not i.is_dir()}


def tar_files(data: bytes) -> dict[str, bytes]:
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        return {m.name: archive.extractfile(m).read() for m in archive if m.isreg()}


# Archives


@FUZZ
@given(data=st.binary(max_size=2048), extension=st.sampled_from([".tar.gz", ".tar.bz2", ".zip"]))
def test_arbitrary_bytes_are_never_a_complete_package(data, extension):
    assert not read_wheel(data, CONFIG.limits).complete
    assert not read_sdist(data, extension, CONFIG.limits).complete


def test_an_ordinary_wheel_is_clean():
    """Otherwise the tests below would pass without looking at anything."""
    data = make_wheel_archive(FOLDER, [ZipMember("demo/a.py", b"A = 1\n"), *DIST_INFO])
    assert is_clean(read_wheel(data, CONFIG.limits))


@FUZZ
@given(
    st.lists(st.builds(ZipMember, _PATHS, _DATA, st.sampled_from([STORED, DEFLATED])), max_size=4)
)
def test_a_clean_wheel_has_the_files_that_pip_sees(members):
    data = make_wheel_archive(FOLDER, [*members, *DIST_INFO])
    contents = read_wheel(data, CONFIG.limits)
    if is_clean(contents):
        assert_same_files(contents, zip_files(data))
        assert contents.file_list == FileList(f"{FOLDER}/RECORD")


_SDIST_PATHS = _PATHS.map("demo-1.0/{}".format)
_FILES = st.builds(Member, _SDIST_PATHS, _DATA)
_OTHERS = st.builds(
    Member,
    _SDIST_PATHS,
    kind=st.sampled_from(["dir", "symlink", "hardlink", "fifo"]),
    linkname=_PATHS,
)


@FUZZ
@given(files=st.lists(_FILES, max_size=4), others=st.just([]) | st.lists(_OTHERS, max_size=2))
def test_a_clean_source_distribution_has_the_files_that_pip_sees(files, others):
    data = make_tgz([Member("demo-1.0/pyproject.toml", b"[project]\n"), *others, *files])
    contents = read_sdist(data, ".tar.gz", CONFIG.limits)
    if is_clean(contents):
        assert_same_files(contents, tar_files(data))


def test_no_changed_byte_makes_a_clean_wheel_differ_from_what_pip_sees():
    data = make_wheel_archive(FOLDER, [ZipMember("a.py", b"A = 1\n" * 3, DEFLATED), *DIST_INFO])
    clean = 0
    for changed in changed_bytes(data, 0, len(data)):
        contents = read_wheel(changed, CONFIG.limits)
        if is_clean(contents):
            clean += 1
            assert_same_files(contents, zip_files(changed))
    assert clean  # a changed time, for example, does no harm


def test_no_changed_byte_makes_a_clean_source_distribution_differ_from_what_pip_sees():
    members = [Member("demo-1.0/setup.py", b"S = 1\n"), Member("demo-1.0/a.py", b"A = 1\n")]
    data = gzip.decompress(make_tgz(members))
    second = 2 * tarfile.BLOCKSIZE  # where the header of the second file starts
    clean = 0
    for changed in changed_bytes(data, second, second + tarfile.BLOCKSIZE):
        # Compressed again, or the checksum of gzip would give every change away.
        packed = gzip.compress(changed, 1)
        contents = read_sdist(packed, ".tar.gz", CONFIG.limits)
        if is_clean(contents):
            clean += 1
            assert_same_files(contents, tar_files(packed))
    assert clean


# What the package and the index say about it

_FIELDS = st.sampled_from(
    ["Name", "Version", "Requires-Python", "Requires-Dist", "Project-URL", "Home-page", "X"]
)
_VALUES = st.sampled_from(
    ["demo", "Demo", "not a name", "1", "1.0", "^1", ">=3.8", ">=4", "UNKNOWN", "a, https://[b"]
    + ["a>=1; extra == 'x'", "a @ https://[b", "a ; ("]
)
_LINES = st.tuples(_FIELDS, _VALUES | st.text(max_size=20)).map(": ".join) | st.text(max_size=20)
_METADATA = st.builds(
    "{}{}".format, st.sampled_from([METADATA, ""]), st.lists(_LINES, max_size=4).map("\n".join)
).map(lambda text: text.encode("utf-8", "replace").decode())


@settings(FUZZ, max_examples=100)  # each one writes a file
@given(metadata=_METADATA)
def test_the_identity_a_file_claims_is_valid_or_unknown(metadata, tmp_path_factory):
    path = tmp_path_factory.getbasetemp() / WHEEL_NAME
    path.write_bytes(wheel(metadata))
    identity = acquire_local_pypi(path, CONFIG).identity
    assert is_valid_name(identity.name)
    assert identity.version == "unknown" or is_exact_version(identity.version)


_NAMES = st.sampled_from(
    [WHEEL_NAME, SDIST_NAME, "demo-1.0-1-py3-none-any.whl", "demo-2.0rc1.zip", "demo-1!0.tar.gz"]
    + ["demo-2026.1.tar.gz", "demo-9" + "9" * 200 + ".zip", "other-1.0.tar.gz", "demo-x.tar.gz"]
)
_INDEX_FIELDS = st.sampled_from(["meta", "name", "files", "project-status"])
_ENTRIES = st.fixed_dictionaries(
    {},
    optional={
        "upload-time": st.sampled_from(["2026-05-14T19:25:27Z", "0001-01-01T00:00:00+23:59", "x"]),
        "requires-python": st.sampled_from([">=3.8", ">=4", "x"]),
        "yanked": st.booleans() | st.text(max_size=5),
        "core-metadata": st.sampled_from([{"sha256": "0" * 64}, {"sha256": "x"}]) | json_values,
        "provenance": json_values,
    },
)


@FUZZ
@given(
    files=st.dictionaries(_NAMES, _ENTRIES, min_size=1, max_size=5),
    spec=st.sampled_from(["demo", "demo==1"]),
)
def test_the_history_of_any_project_can_be_analysed(files, spec):
    try:
        project = read_project("demo", simple_index("demo", files))
        found = resolve(parse_spec(spec), project, TARGET)
    except RegistryError:
        return
    history = package_history(project, found, None)
    assert history.release.version == found.version
    earlier = version_before_this(history)
    if earlier is not None:
        assert Version(earlier) < Version(found.version)
        wheel_of_it = first_wheel(project, earlier)
        assert wheel_of_it is None or wheel_of_it.metadata_sha256
    contents = read_wheel(WHEEL, CONFIG.limits)
    identity = PackageIdentity("pip", "demo", found.version, "https://pypi.org")
    list(MetadataAnomalyPlugin().analyse(AnalysisContext(identity, contents, None, history, NOW)))


@FUZZ
@given(
    names=st.lists(_NAMES, max_size=3, unique=True),
    data=_METADATA.map(wheel) | st.sampled_from([WHEEL, SDIST]) | _DATA,
    entry=_ENTRIES,
    change=st.just({}) | st.dictionaries(_INDEX_FIELDS, json_values, max_size=1),
)
def test_only_a_file_that_was_verified_and_read_is_allowed(names, data, entry, change):
    fetcher = serve_pypi("demo", dict.fromkeys(names, data), **entry)
    index = json.loads(fetcher.responses[INDEX_URL])
    fetcher.responses[INDEX_URL] = json.dumps({**index, **change}).encode()
    try:
        run = run_scan(
            "demo",
            CONFIG,
            POLICY,
            "developer",
            package_manager="pip",
            python=TARGET,
            fetcher=fetcher,
            now=NOW,
        )
    except (PackageNotFound, VersionNotFound):
        return
    assert run.acquisition.findings or run.acquisition.contents
    if run.evaluation.decision.action == "allow":
        assert run.evaluation.assessment.complete
        assert run.acquisition.artifact.integrity_verified
        assert run.acquisition.contents.complete
        assert run.evaluation.extraction.files_analysed == 1
