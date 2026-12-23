import pytest

from boomstack.ecosystems.pypi.spec import (
    MAX_NAME_LENGTH,
    MAX_VERSION_LENGTH,
    PypiNameError,
    canonical_name,
    canonical_version,
    is_exact_version,
    is_valid_name,
    normalise,
)


@pytest.mark.parametrize("name", ["requests", "PyYAML", "zope.interface", "a", "typing_extensions"])
def test_valid_names(name):
    assert is_valid_name(name)


@pytest.mark.parametrize(
    "name",
    [
        "",
        "-requests",
        "requests-",
        "requests\n",
        "requests[socks]",
        "requests==2.34.2",
        "../simple",
        "@scope/name",
        "reque\u017fts",  # a long s, which lowercases into a different name
        "a" * (MAX_NAME_LENGTH + 1),
    ],
)
def test_invalid_names(name):
    assert not is_valid_name(name)
    with pytest.raises(PypiNameError):
        normalise(name)


@pytest.mark.parametrize("name", ["Typing_Extensions", "typing.extensions", "typing-_.extensions"])
def test_spellings_of_one_project_share_a_canonical_name(name):
    assert normalise(name) == canonical_name(name) == "typing-extensions"


@pytest.mark.parametrize(
    "version", ["2.34.2", "1.0", "v1.0", "1!2.0", "1.0rc1", "1.0.post1", "1.0.dev3", "1.0+local.1"]
)
def test_exact_versions(version):
    assert is_exact_version(version)


@pytest.mark.parametrize(
    "version",
    [
        "",
        "latest",
        "unknown",
        "1.*",
        ">=1.0",
        "==1.0",
        "1.0,<2",
        " 1.0",
        "1.0\n",
        "\u0661.0",  # an Arabic-Indic digit
        "9" * (MAX_VERSION_LENGTH + 1),
        "9" * 5000,  # over Python's own limit for converting a number
    ],
)
def test_anything_but_one_version_is_refused(version):
    assert not is_exact_version(version)
    assert canonical_version(version) == version


@pytest.mark.parametrize(
    ("first", "second", "same"),
    [
        ("1.0", "1.0.0", True),
        ("v1.0", "1.0", True),
        ("1.0RC1", "1.0rc1", True),
        ("1.0-1", "1.0.post1", True),
        ("1.0", "1.0.1", False),
        ("1.0", "1.0rc1", False),
        ("1.0", "1.0+local", False),
        ("1.0", "10", False),
    ],
)
def test_equal_versions_share_a_canonical_form(first, second, same):
    assert (canonical_version(first) == canonical_version(second)) is same
