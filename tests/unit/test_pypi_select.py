import pytest
from hypothesis import given
from hypothesis import strategies as st
from packaging.tags import compatible_tags, cpython_tags

from boomstack.deadline import OutOfTime
from boomstack.ecosystems.errors import RegistryError, VersionNotFound
from boomstack.ecosystems.pypi.index import read_project
from boomstack.ecosystems.pypi.select import resolve
from boomstack.ecosystems.pypi.spec import parse_spec
from boomstack.ecosystems.pypi.target import PythonTarget
from tests.conftest import ExpiresAfter, simple_index

SYSTEM = ["win_amd64"]
TARGET = PythonTarget.of(
    "CPython 3.12.2 on win-amd64",
    (3, 12, 2),
    [
        *cpython_tags((3, 12), ["cp312"], SYSTEM),
        *compatible_tags((3, 12), "cp312", SYSTEM),
    ],
)
YANKED = {"yanked": "broken"}
NEEDS_313 = {"requires-python": ">=3.13"}


def project(files):
    files = files if isinstance(files, dict) else dict.fromkeys(files, {})
    return read_project("foo", simple_index("foo", files))


def choose(files, spec="foo"):
    return resolve(parse_spec(spec), project(files), TARGET)


def chosen(files, spec="foo"):
    return choose(files, spec).file.name


ANY = "foo-1.0-py3-none-any.whl"
NATIVE = "foo-1.0-cp312-cp312-win_amd64.whl"
STABLE = "foo-1.0-cp38-abi3-win_amd64.whl"
LINUX = "foo-1.0-cp312-cp312-manylinux2014_x86_64.whl"
SDIST = "foo-1.0.tar.gz"


def test_what_a_resolution_says():
    found = choose({SDIST: {}, ANY: {"hashes": {"sha256": "ab" * 32}}})
    assert (found.name, found.version, found.kind) == ("foo", "1.0", "wheel")
    assert (found.file.name, found.file.sha256) == (ANY, "ab" * 32)
    assert choose([SDIST]).kind == "sdist"


@pytest.mark.parametrize(
    ("files", "expected"),
    [
        ([SDIST, ANY, STABLE, NATIVE, LINUX], NATIVE),
        ([SDIST, ANY, STABLE, LINUX], STABLE),
        ([SDIST, ANY, LINUX], ANY),
        ([SDIST, LINUX], SDIST),
    ],
)
def test_the_wheel_that_fits_best_comes_before_a_source_distribution(files, expected):
    assert chosen(files) == chosen(files[::-1]) == expected


def test_a_newer_source_distribution_comes_before_an_older_wheel():
    assert chosen([ANY, "foo-1.1.tar.gz"]) == "foo-1.1.tar.gz"


def test_versions_are_compared_as_versions():
    assert chosen(["foo-1.9.tar.gz", "foo-1.10.tar.gz"]) == "foo-1.10.tar.gz"
    assert chosen(["foo-2026.1.tar.gz", "foo-1!1.0.tar.gz"]) == "foo-1!1.0.tar.gz"


def test_the_fit_counts_before_the_build_number():
    second = "foo-1.0-2-cp312-cp312-win_amd64.whl"
    assert chosen([second, NATIVE, "foo-1.0-10-py3-none-any.whl"]) == second
    assert chosen(["foo-1.0-10-py3-none-any.whl", "foo-1.0-9-py3-none-any.whl"]) == (
        "foo-1.0-10-py3-none-any.whl"
    )


def test_the_last_of_equal_files_is_taken():
    zipped = "foo-1.0.zip"
    assert chosen([SDIST, zipped]) == zipped
    assert chosen([zipped, SDIST]) == SDIST


def test_files_this_python_cannot_use_are_passed_over():
    assert chosen({"foo-2.0-py3-none-any.whl": NEEDS_313, ANY: {}}) == ANY
    assert chosen(["foo-2.0-cp313-cp313-win_amd64.whl", ANY]) == ANY


def test_a_requested_version():
    files = ["foo-2.0.tar.gz", ANY, SDIST]
    assert chosen(files, "foo==1.0") == ANY
    assert chosen(files, "foo==1.0.0") == ANY
    assert choose(files, "foo==1.0.0").version == "1.0"  # as PyPI has it
    # PEP 440: a request without a local part covers versions that have one.
    assert chosen([SDIST, "foo-1.0+cu118.tar.gz"], "foo==1.0") == "foo-1.0+cu118.tar.gz"


def test_pre_releases_need_a_request_or_a_project_without_final_releases():
    files = [SDIST, "foo-2.0rc1.tar.gz", "foo-2.0.dev1.tar.gz"]
    assert chosen(files) == SDIST
    assert chosen(files, "foo==2.0rc1") == "foo-2.0rc1.tar.gz"
    assert chosen(files[1:]) == "foo-2.0rc1.tar.gz"
    assert chosen({SDIST: NEEDS_313, "foo-2.0rc1.tar.gz": {}}) == "foo-2.0rc1.tar.gz"


def test_withdrawn_files_need_a_request():
    files = {"foo-2.0.tar.gz": YANKED, SDIST: {}}
    assert chosen(files) == SDIST
    assert chosen(files, "foo==2.0") == "foo-2.0.tar.gz"
    assert chosen({ANY: YANKED, SDIST: {}}, "foo==1.0") == SDIST


def test_a_withdrawn_final_release_still_keeps_pre_releases_out():
    with pytest.raises(VersionNotFound, match="withdrawn"):
        choose({SDIST: YANKED, "foo-2.0rc1.tar.gz": {}})


@pytest.mark.parametrize(
    ("files", "spec", "reason"),
    [
        ([], "foo", "foo has no files on PyPI that pip can install"),
        (["foo-1.0.win32.exe"], "foo", "foo has no files on PyPI that pip can install"),
        ([SDIST], "foo==1.1", "foo==1.1 is not published on PyPI"),
        ([LINUX], "foo", "foo has no file for CPython 3.12.2 on win-amd64"),
        ([LINUX, "foo-2.0.tar.gz"], "foo==1.0", "foo==1.0 has no file for CPython 3.12.2 on"),
        ({SDIST: NEEDS_313}, "foo", "foo needs Python >=3.13, and this is CPython 3.12.2"),
        ({SDIST: NEEDS_313, LINUX: {}}, "foo", "foo has no file for CPython 3.12.2"),
        ({SDIST: {"requires-python": ">=4" + ",>=4" * 50}}, "foo", "foo has no file for"),
        ({SDIST: YANKED}, "foo", "every version of foo that pip could install was withdrawn"),
    ],
)
def test_the_reason_when_pip_would_find_nothing(files, spec, reason):
    with pytest.raises(VersionNotFound) as caught:
        choose(files, spec)
    assert str(caught.value).startswith(reason)


@pytest.mark.parametrize("name", ["foo-1.0 .tar.gz", "foo- 1.0.tar.gz", "foo-1.0\n.tar.gz"])
def test_an_odd_name_is_refused_when_pip_would_choose_it(name):
    # pip trims such a version, so passing over the file would mean scanning a different one.
    with pytest.raises(RegistryError, match="unusable name"):
        choose([name, "foo-0.9.tar.gz"])
    assert chosen([name, "foo-1.1.tar.gz"]) == "foo-1.1.tar.gz"


def test_a_letter_that_only_lowercases_into_the_name_is_refused():
    kelvin = "\u212a-1.0.tar.gz"
    with pytest.raises(RegistryError, match="unusable name"):
        resolve(
            parse_spec("k"),
            read_project("k", simple_index("k", {kelvin: {}, "k-0.9.tar.gz": {}})),
            TARGET,
        )


def test_the_deadline_stops_a_long_list():
    with pytest.raises(OutOfTime):
        resolve(parse_spec("foo"), project([SDIST, ANY]), TARGET, ExpiresAfter(1))


versions = st.sampled_from(["1.0", "1.0.0", "1.1", "2.0rc1", "2.0.dev1", "1.0+a", "x", "1!0.1"])
wheels = st.builds(
    "foo-{}{}-{}-{}-{}.whl".format,
    versions,
    st.sampled_from(["", "", "-1", "-2b"]),
    st.sampled_from(["py3", "cp312", "cp313", "py2.py3"]),
    st.sampled_from(["none", "abi3", "cp312"]),
    st.sampled_from(["any", "win_amd64", "win32", "any.win_amd64"]),
)
sources = st.builds("foo-{}{}".format, versions, st.sampled_from([".tar.gz", ".zip", ".egg"]))
fields = st.fixed_dictionaries(
    {},
    optional={
        "yanked": st.booleans() | st.text(max_size=5),
        "requires-python": st.sampled_from([">=3.13", "<4", "", "?"]) | st.text(max_size=8),
    },
)


@given(
    files=st.dictionaries(wheels | sources, fields, max_size=8),
    spec=st.sampled_from(["foo", "foo==1.0", "foo==2.0rc1", "foo==1.0+a"]),
)
def test_a_choice_is_always_a_file_this_python_can_use(files, spec):
    try:
        found = choose(files, spec)
    except VersionNotFound:
        return
    entry = files[found.file.name]
    assert entry.get("requires-python") != ">=3.13"
    assert found.kind == ("wheel" if found.file.name.endswith(".whl") else "sdist")
    assert "cp313" not in found.file.name and "-win32.whl" not in found.file.name
    if spec == "foo":
        assert not entry.get("yanked")
