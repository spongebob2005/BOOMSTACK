import pytest
from hypothesis import given
from hypothesis import strategies as st
from packaging.version import Version

from boomstack.ecosystems.pypi.filenames import parse_file_name


@pytest.mark.parametrize(
    ("name", "kind", "version"),
    [
        ("foo_bar-1.0-py3-none-any.whl", "wheel", "1.0"),
        ("Foo.Bar-1.0-2-cp312-cp312-win_amd64.whl", "wheel", "1.0"),
        ("foo_bar-1.0.tar.gz", "sdist", "1.0"),
        ("foo-bar-1.0.tar.gz", "sdist", "1.0"),
        ("Foo--Bar-1.0.zip", "sdist", "1.0"),
        ("foo-bar-1.0-1.tar.gz", "sdist", "1.0.post1"),
        ("foo-bar-1!2.0rc1.tar.bz2", "sdist", "1!2.0rc1"),
        ("foo-bar-1.0.tgz", "sdist", "1.0"),
        ("foo-bar-1.0.tar.xz", "sdist", "1.0"),
    ],
)
def test_files_pip_would_consider(name, kind, version):
    parsed = parse_file_name(name, "foo-bar")
    assert (parsed.kind, parsed.version) == (kind, Version(version))
    assert bool(parsed.tags) is (kind == "wheel")


@pytest.mark.parametrize(
    "name",
    [
        "foo_bar-1.0-py2.7.egg",
        "foo-bar-1.0.win32.exe",
        "foo-bar-1.0.tar.gz.asc",
        "foo-bar-1.0.TAR.gz",
        "foo_bar-1.0-py3-none-any.WHL",
        "foo-bar-1.0-macosx10.9.zip",
        "foo-bar.tar.gz",
        "foo-bar-.tar.gz",
        "foo-bar-latest.tar.gz",
        "foo-bar-1.0.linux-x86_64.tar.gz",
        "foo-bar-1.0-py3.9.tar.gz",
        "foo-1.0.tar.gz",
        "foo-bar-baz-1.0.tar.gz",
        "foo_bar_baz-1.0-py3-none-any.whl",
        "foo_bar-1.0-py3-none.whl",
        "foo__bar-1.0-py3-none-any.whl",
        "foo_bar-x-py3-none-any.whl",
        "foo_bar-1.0-b1-py3-none-any.whl",
        f"foo_bar-{'9' * 5000}-py3-none-any.whl",  # over Python's limit for converting a number
        f"foo_bar-1.0-{'9' * 5000}-py3-none-any.whl",
        f"foo-bar-{'9' * 5000}.tar.gz",
        "",
        "-",
    ],
)
def test_files_pip_ignores(name):
    assert parse_file_name(name, "foo-bar") is None


def test_old_mac_archives_are_ignored_even_when_the_version_can_be_read():
    assert parse_file_name("foo-1.0+macosx10.zip", "foo") is None
    assert parse_file_name("foo-1.0+macosx10.tar.gz", "foo") is not None


def test_each_combination_in_a_wheel_name_is_a_tag():
    parsed = parse_file_name("foo-1.0-7a-py2.py3-none-any.whl", "foo")
    assert sorted(map(str, parsed.tags)) == ["py2-none-any", "py3-none-any"]
    assert parsed.build == (7, "a")


pieces = st.sampled_from(["foo", "bar", "-", "-", "_", ".", "1.0", "py3", "none", "any", "1", " "])
endings = st.sampled_from([".whl", ".tar.gz", ".zip", ".tar", ".exe", ""])


@given(
    st.text(max_size=60)
    | st.tuples(st.lists(pieces, max_size=12).map("".join), endings).map("".join)
)
def test_any_name_is_read_or_ignored(name):
    parsed = parse_file_name(name, "foo-bar")
    assert parsed is None or parsed.kind in ("wheel", "sdist")
