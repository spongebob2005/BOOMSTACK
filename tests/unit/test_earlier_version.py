"""Which version a release is compared with, and what is known about that one."""

import json
from datetime import datetime, timedelta

import pytest
from packaging.version import Version

from boomstack.acquisition.fetch import FetchError
from boomstack.acquisition.pypi import acquire_pypi
from boomstack.deadline import Deadline
from boomstack.ecosystems.earlier import version_before
from boomstack.ecosystems.errors import RegistryError
from boomstack.ecosystems.npm.history import package_history
from boomstack.ecosystems.npm.spec import is_preview, version_order
from boomstack.ecosystems.pypi.core_metadata import required_by
from boomstack.ecosystems.pypi.index import fetch_metadata, read_project
from boomstack.ecosystems.pypi.spec import parse_spec
from boomstack.models import Dependency, EarlierVersion, Release, Timestamp
from tests.conftest import FakeFetcher, serve_pypi, simple_index
from tests.fixtures.python_packages import TARGET, file_url, sdist, wheel

DAY_0 = datetime.fromisoformat("2026-01-01T00:00:00+00:00")


def release(version, day=None):
    at = None if day is None else DAY_0 + timedelta(days=day)
    return Release(version, at and Timestamp(at, at.isoformat()))


def before(scanned, *others, preview=is_preview, order=version_order):
    found = version_before(scanned, [*others, scanned], order, preview)
    return found and found.version


# The order of the versions, from https://semver.org
ORDERED = [
    *("nonsense", "0.0.1", "0.9.0", "1.0.0-0", "1.0.0-2", "1.0.0-10", "1.0.0-alpha"),
    *("1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11"),
    *("1.0.0-rc.1", "1.0.0", "1.0.10", "1.2.0", "1.10.0", "2.0.0", "10.0.0"),
]


def test_versions_are_in_the_order_of_semver():
    assert sorted(reversed(ORDERED), key=version_order) == ORDERED


@pytest.mark.parametrize("version", ["1.0.0", "1.0.0-1", "1.0.0-a"])
def test_build_metadata_does_not_count(version):
    assert version_order(f"{version}+build.5") == version_order(version)
    assert is_preview(f"{version}+build-5") == is_preview(version) == (version != "1.0.0")


def test_a_number_of_any_length_has_a_place():
    # Python refuses to turn a text of this length into a number.
    long = "9" * 5000
    assert version_order(f"1.0.{long}") < version_order("1.1.0")
    assert version_order("1.0.0-5") < version_order(f"1.0.0-{long}") < version_order("1.0.0-a")


@pytest.mark.parametrize(
    ("others", "expected"),
    [
        ([], None),
        ([release("3.0.0", 0)], None),
        ([release("1.0.0", 100)], None),
        ([release("1.0.0", 101)], None),
        ([release("1.0.0", 0), release("1.10.0", 5), release("1.9.0", 6)], "1.10.0"),
        # An older line that is still maintained is not what came before.
        ([release("1.5.0", 95), release("1.9.0", 50)], "1.9.0"),
        # It came later, so nobody could have compared the two.
        ([release("1.0.0", 0), release("1.9.0", 101)], "1.0.0"),
        ([release("1.0.0", 0), release("1.9.0", 100)], "1.0.0"),
        ([release("1.0.0", 0), release("2.0.0-rc.1", 50)], "1.0.0"),
        ([release("2.0.0-rc.1", 50)], "2.0.0-rc.1"),
        ([release("1.0.0", 0), release("1.9.0")], "1.0.0"),
        ([release("1.9.0"), release("1.0.0")], "1.9.0"),
    ],
)
def test_the_version_before(others, expected):
    assert before(release("2.0.0", 100), *others) == expected


def test_two_releases_in_a_row_do_not_hide_what_the_first_one_added():
    old = release("1.0.0", 0)
    assert before(release("1.0.2", 100), old, release("1.0.1", 99.9)) == "1.0.0"
    assert before(release("1.0.2", 100), old, release("1.0.1", 97)) == "1.0.1"
    # With nothing else to compare with, it is better than nothing.
    assert before(release("1.0.2", 100), release("1.0.1", 99.9)) == "1.0.1"


def test_without_a_date_of_its_own_a_version_is_compared_with_the_one_below():
    assert before(release("2.0.0"), release("1.0.0", 5), release("1.1.0", 9)) == "1.1.0"


def test_an_npm_entry_says_what_the_earlier_version_depended_on():
    record = {"provenance": {"predicateType": "https://slsa.dev/provenance/v1"}}
    versions = {
        "1.0.0": {"dependencies": {"a": "^1"}, "dist": {"attestations": record}},
        "1.1.0": {"dependencies": {"a": "^1", "b": "^1"}, "dist": {}},
        "1.2.0": {"dist": {"attestations": {"url": "https://example.test"}}},
        "1.3.0": {},
    }
    history = package_history({"versions": versions}, "1.1.0")
    expected = EarlierVersion("1.0.0", (Dependency("a", "^1"),), "versions.1.0.0")
    assert history.earlier == expected
    assert [r.build_record for r in history.releases] == [True, False, False, None]
    assert history.release.build_record is False
    assert history.source.build_record == "versions.1.1.0.dist.attestations"
    assert package_history({"versions": versions}, "1.0.0").earlier is None


# PyPI: the page of a project does not say what a version depends on.

OLD, NEW = "demo-1.0-py3-none-any.whl", "demo-2.0-py3-none-any.whl"


def metadata(version, *requirements):
    lines = [f"Requires-Dist: {r}" for r in requirements]
    return "\n".join(["Metadata-Version: 2.1", "Name: demo", f"Version: {version}", *lines, ""])


def two_versions(old=OLD, old_data=None, **changes):
    """``changes`` go into the entry of the old file."""
    old_data = wheel(metadata("1.0", "a>=1")) if old_data is None else old_data
    # The helper calls the folder demo-1.0.dist-info, which another version may not have.
    new_data = wheel(metadata("2.0", "a>=1", "b")).replace(b"demo-1.0.dist", b"demo-2.0.dist")
    fetcher = serve_pypi("demo", {old: old_data, NEW: new_data})
    url = "https://pypi.org/simple/demo/"
    page = json.loads(fetcher.responses[url])
    page["files"][0].update({"upload-time": "2025-01-01T00:00:00Z", **changes})
    fetcher.responses[url] = json.dumps(page).encode()
    return fetcher


def scanned(config, fetcher, **kwargs):
    return acquire_pypi(parse_spec("demo"), config, fetcher, TARGET, **kwargs)


def test_only_the_fields_of_the_metadata_count_and_not_its_description():
    text = metadata("1.0", "a>=1") + "requires-dist: b\n\nRequires-Dist: in the description\n"
    assert required_by(text) == ("a>=1", "b")


def test_the_metadata_of_the_earlier_version_is_one_small_request(config):
    fetcher = two_versions()
    result = scanned(config, fetcher)
    assert result.complete
    assert result.history.earlier == EarlierVersion(
        "1.0", (Dependency("a", ">=1"),), f"files[{OLD}].core-metadata"
    )
    # Neither the older wheel, nor anything else.
    assert fetcher.requests[2:] == [f"{file_url(OLD)}.metadata"]


@pytest.mark.parametrize(
    ("answer", "problem"),
    [
        (FetchError("network error"), "network error"),
        (None, "404"),
        (b"Requires-Dist: other\n", "does not match the hash"),
    ],
)
def test_without_that_request_the_scan_is_as_complete_as_before(config, answer, problem):
    fetcher = two_versions()
    del fetcher.responses[f"{file_url(OLD)}.metadata"]
    if answer is not None:
        fetcher.responses[f"{file_url(OLD)}.metadata"] = answer
    result = scanned(config, fetcher)
    assert result.complete
    earlier = result.history.earlier
    assert (earlier.version, earlier.dependencies) == ("1.0", None)
    assert problem in earlier.problem


def test_an_earlier_version_without_a_wheel(config):
    for fetcher in (
        two_versions("demo-1.0.tar.gz", sdist(metadata("1.0", "a>=1"))),
        two_versions(**{"core-metadata": False}),
    ):
        earlier = scanned(config, fetcher).history.earlier
        assert (earlier.version, earlier.dependencies) == ("1.0", None)
        assert "no metadata" in earlier.problem
        assert len(fetcher.requests) == 2


def test_the_wheel_that_was_there_first_speaks_for_the_version(config):
    fetcher = two_versions()
    url = "https://pypi.org/simple/demo/"
    page = json.loads(fetcher.responses[url])
    added = "demo-1.0-cp314-cp314-win_amd64.whl"
    undated = "demo-1.0-cp313-cp313-win_amd64.whl"
    entries = simple_index(
        "demo",
        {
            added: {"upload-time": "2026-05-01T00:00:00Z", "core-metadata": {"sha256": "1" * 64}},
            undated: {"upload-time": None, "core-metadata": {"sha256": "2" * 64}},
        },
    )
    page["files"] = [*entries["files"], *page["files"]]
    fetcher.responses[url] = json.dumps(page).encode()
    assert scanned(config, fetcher).history.earlier.source == f"files[{OLD}].core-metadata"


def test_the_only_version_is_compared_with_nothing(config):
    result = scanned(config, serve_pypi("demo", {OLD: wheel()}))
    assert result.history.earlier is None


def test_the_time_limit_covers_the_earlier_version(config, monkeypatch):
    fetcher = two_versions()
    deadline = Deadline(3600)
    answer = fetcher.get

    def slow(url, **kwargs):
        if url.endswith(".metadata"):
            deadline._end = deadline._clock()
        return answer(url, **kwargs)

    monkeypatch.setattr(fetcher, "get", slow)
    result = scanned(config, fetcher, deadline=deadline)
    assert not result.complete
    assert "analysis.out_of_time" in {f.signal_id for f in result.findings}


def index_file(**fields):
    (file,) = read_project("demo", simple_index("demo", {OLD: fields})).files
    return file


def test_metadata_is_only_accepted_with_the_hash_of_the_index():
    listed = {"sha256": "2CF24DBA5FB0A30E26E83B2AC5B9E29E1B161E5C1FA7425E73043362938B9824"}
    url = f"{file_url(OLD)}.metadata"
    file = index_file(**{"core-metadata": listed})
    assert fetch_metadata(file, fetcher=FakeFetcher({url: b"hello"}), max_bytes=9) == "hello"
    with pytest.raises(RegistryError, match="does not match"):
        fetch_metadata(file, fetcher=FakeFetcher({url: b"other"}), max_bytes=9)
    with pytest.raises(RegistryError, match="lists no metadata"):
        fetch_metadata(index_file(), fetcher=FakeFetcher({url: b"hello"}), max_bytes=9)


@pytest.mark.parametrize(
    ("fields", "expected"),
    [({"provenance": "https://example.test/x"}, True), ({"provenance": None}, False), ({}, None)],
)
def test_whether_the_index_has_a_build_record(fields, expected):
    assert index_file(**fields).build_record is expected


def test_a_version_has_a_build_record_if_any_of_its_files_has(config):
    fetcher = two_versions(provenance="https://example.test/x")
    url = "https://pypi.org/simple/demo/"
    page = json.loads(fetcher.responses[url])
    page["files"] += simple_index("demo", {"demo-1.0.tar.gz": {"provenance": None}})["files"]
    fetcher.responses[url] = json.dumps(page).encode()
    history = scanned(config, fetcher).history
    assert {r.version: r.build_record for r in history.releases} == {"1.0": True, "2.0": None}
    assert history.release.build_record is None
    assert history.source.build_record == f"files[{NEW}].provenance"


def test_the_order_of_pypi_versions():
    found = version_before(
        release("2.0.post1", 100),
        [release("2.0", 50), release("2.0rc1", 40), release("1.10", 45), release("1!0", 1)],
        Version,
        lambda version: Version(version).is_prerelease,
    )
    assert found.version == "2.0"
