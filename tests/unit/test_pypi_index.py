import json

import pytest
from hypothesis import given
from hypothesis import strategies as st

from boomstack.acquisition.fetch import FetchError
from boomstack.ecosystems.errors import PackageNotFound, RegistryError
from boomstack.ecosystems.pypi.index import (
    MAX_FILE_NAME_LENGTH,
    MAX_REQUIREMENT_LENGTH,
    fetch_project,
    project_url,
    read_project,
)
from tests.conftest import FakeFetcher, simple_index
from tests.strategies import json_values

URL = "https://pypi.org/simple/requests/"
SDIST = "requests-2.0.tar.gz"
WHEEL = "requests-2.0-py3-none-any.whl"
LIMITS = {"max_bytes": 10**6, "max_parts": 10**6}


def fetch(body, name="requests"):
    return fetch_project(name, fetcher=FakeFetcher({URL: body}), **LIMITS)


def test_files_are_read_in_the_order_of_the_index():
    doc = simple_index("requests", {WHEEL: {"requires-python": ">=3.10"}, SDIST: {}})
    project = fetch(json.dumps(doc).encode())
    assert project.name == "requests"
    assert [file.name for file in project.files] == [WHEEL, SDIST]
    wheel, sdist = project.files
    assert wheel.url == f"https://files.pythonhosted.org/packages/{WHEEL}"
    assert (wheel.sha256, wheel.size) == ("0" * 64, 1000)
    assert wheel.uploaded == "2026-05-14T19:25:27.735762Z"
    assert (wheel.requires_python, sdist.requires_python) == (">=3.10", None)
    assert not wheel.yanked


def test_the_address_uses_the_canonical_name():
    # PyPI redirects every other spelling, and redirects are refused.
    assert project_url("Typing_Extensions") == "https://pypi.org/simple/typing-extensions/"


def test_an_unknown_project_is_reported():
    with pytest.raises(PackageNotFound, match="not found"):
        fetch_project("requests", fetcher=FakeFetcher(), **LIMITS)


def test_network_errors_pass_through_for_the_caller_to_report():
    with pytest.raises(FetchError):
        fetch(FetchError("network error: ConnectionError"))


@pytest.mark.parametrize("body", [b"<!DOCTYPE html>", b"[1]", b"[" * 100_000, b"", b"\xff"])
def test_anything_but_a_json_object_is_refused(body):
    with pytest.raises(RegistryError):
        fetch(body)


@pytest.mark.parametrize(
    ("yanked", "expected"),
    [
        (False, (False, None)),
        (None, (False, None)),
        ("", (False, None)),  # an empty reason does not count as withdrawn, for pip either
        (True, (True, None)),
        ("broken build", (True, "broken build")),
    ],
)
def test_withdrawn_files(yanked, expected):
    (file,) = read_project("requests", simple_index("requests", {SDIST: {"yanked": yanked}})).files
    assert (file.yanked, file.yanked_reason) == expected


@pytest.mark.parametrize(
    "status",
    [
        {"project-status": {"status": "quarantined", "reason": "malware"}},
        {"meta": {"api-version": "1.4", "project-status": "quarantined"}, "project-status": None},
    ],
)
@pytest.mark.parametrize("files", [{}, {SDIST: {}}])
def test_a_quarantined_project_is_refused_even_if_it_lists_files(status, files):
    with pytest.raises(PackageNotFound, match="quarantined"):
        read_project("requests", {**simple_index("requests", files), **status})


@pytest.mark.parametrize("status", ["active", "archived", "deprecated", "a new one", None, 1])
def test_other_states_do_not_matter(status):
    doc = {**simple_index("requests", {SDIST: {}}), "project-status": {"status": status}}
    assert len(read_project("requests", doc).files) == 1


def test_another_spelling_of_the_name_is_the_same_project():
    doc = simple_index("Typing.Extensions", {})
    assert read_project("typing_extensions", doc).name == "typing-extensions"


@pytest.mark.parametrize(
    "change",
    [
        {"name": "request"},
        {"name": None},
        {"meta": {"api-version": "2.0"}},
        {"meta": {"api-version": "10.0"}},
        {"meta": {"api-version": 1.4}},
        {"meta": None},
        {"files": None},
        {"files": {"a": 1}},
        {"files": ["requests-2.0.tar.gz"]},
    ],
)
def test_a_document_of_another_form_is_refused(change):
    with pytest.raises(RegistryError):
        read_project("requests", {**simple_index("requests", {SDIST: {}}), **change})


@pytest.mark.parametrize(
    "change",
    [
        {"filename": None},
        {"filename": ""},
        {"url": None},
        {"requires-python": 3},
        {"yanked": 1},
        # pip reads the name from the address, and takes a name and a hash from what follows "#".
        {"url": "https://files.pythonhosted.org/packages/other-2.0.tar.gz"},
        {"url": f"https://files.pythonhosted.org/{SDIST}/"},
        {"url": f"https://files.pythonhosted.org/{SDIST}#egg=other"},
        {"url": f"https://files.pythonhosted.org/{SDIST}#sha256={'1' * 64}"},
        {"url": f"https://files.pythonhosted.org/{SDIST}?a=b"},
        {"url": f"https://[bad/{SDIST}"},
    ],
)
def test_one_bad_entry_refuses_the_whole_answer(change):
    # Leaving the entry out could hide the file that pip would install.
    doc = simple_index("requests", {WHEEL: {}, SDIST: change})
    with pytest.raises(RegistryError):
        read_project("requests", doc)


def test_a_file_listed_twice_is_refused():
    doc = simple_index("requests", {SDIST: {}})
    doc["files"].append({**doc["files"][0], "url": f"https://files.pythonhosted.org/b/{SDIST}"})
    with pytest.raises(RegistryError, match="twice"):
        read_project("requests", doc)


def test_the_length_of_a_file_name_is_limited():
    longest = "a" * (MAX_FILE_NAME_LENGTH - len(".tar.gz")) + ".tar.gz"
    assert read_project("a", simple_index("a", {longest: {}})).files
    with pytest.raises(RegistryError, match="file name"):
        read_project("a", simple_index("a", {"a" + longest: {}}))


def test_the_length_of_a_python_requirement_is_limited():
    longest = ">=3.8".ljust(MAX_REQUIREMENT_LENGTH)
    assert read_project("requests", simple_index("requests", {SDIST: {"requires-python": longest}}))
    doc = simple_index("requests", {SDIST: {"requires-python": longest + " "}})
    with pytest.raises(RegistryError, match="too long"):
        read_project("requests", doc)


@pytest.mark.parametrize("value", [None, "x", 1.5, True, [], {}])
def test_details_that_choose_nothing_may_be_missing(value):
    fields = {"hashes": value, "size": value, "upload-time": None}
    (file,) = read_project("requests", simple_index("requests", {SDIST: fields})).files
    assert (file.sha256, file.size, file.uploaded) == (None, None, None)


entry_changes = st.dictionaries(
    st.sampled_from(["filename", "url", "hashes", "requires-python", "yanked", "size"]), json_values
)
document_changes = st.dictionaries(
    st.sampled_from(["meta", "name", "files", "project-status"]), json_values
)


@given(entry=entry_changes, document=document_changes, other=json_values)
def test_arbitrary_answers_are_read_or_refused(entry, document, other):
    doc = simple_index("requests", {WHEEL: {}, SDIST: entry})
    for candidate in ({**doc, **document}, doc, other):
        try:
            project = read_project("requests", candidate)
        except RegistryError:
            continue
        assert project.name == "requests"
