from datetime import UTC, datetime

import pytest
from hypothesis import given
from hypothesis import strategies as st

from boomstack.acquisition.acquire import acquire_local, acquire_registry
from boomstack.ecosystems.npm.history import package_history
from boomstack.ecosystems.npm.spec import parse_spec
from boomstack.models import Release, Timestamp
from tests.conftest import serve
from tests.fixtures.build_fixtures import build

FIRST, SECOND = "2025-01-02T03:04:05.000Z", "2026-06-07T08:09:10.000Z"
PACKUMENT = {
    "name": "p",
    "time": {"created": FIRST, "modified": SECOND, "1.0.0": FIRST, "2.0.0": SECOND},
    "maintainers": [{"name": "alice"}, {"name": "bob"}],
    "versions": {
        "1.0.0": {"_npmUser": {"name": "alice"}},
        "2.0.0": {
            "_npmUser": {"name": "bob"},
            "maintainers": [{"name": "alice"}, {"name": "bob"}],
            "repository": {"type": "git", "url": "https://example.test/p"},
        },
    },
}


def test_a_packument_is_translated():
    history = package_history(PACKUMENT, "2.0.0")
    first = Timestamp(datetime(2025, 1, 2, 3, 4, 5, tzinfo=UTC), FIRST)
    second = Timestamp(datetime(2026, 6, 7, 8, 9, 10, tzinfo=UTC), SECOND)
    assert history.release == Release("2.0.0", second, "bob")
    assert history.releases == (Release("1.0.0", first, "alice"), Release("2.0.0", second, "bob"))
    assert history.created == first
    assert history.maintainers == 2
    assert history.publisher_is_maintainer is True
    assert history.has_repository is True


def test_facts_point_at_the_fields_they_came_from():
    source = package_history(PACKUMENT, "2.0.0").source
    assert source.published == "time.2.0.0"
    assert source.publisher == "versions.2.0.0._npmUser"
    assert source.repository == "versions.2.0.0.repository"


def test_a_version_without_these_facts():
    history = package_history(PACKUMENT, "1.0.0")
    assert history.publisher_is_maintainer is None  # no list of maintainers for this version
    assert history.has_repository is False


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("github:x/p", True),
        ({"type": "git", "url": "https://example.test/p"}, True),
        ({"url": "https://example.test/p"}, True),
        # The version was read and names no repository.
        (None, False),
        ("", False),
        ("  ", False),
        ({}, False),
        ({"type": "git", "url": ""}, False),
        # Not a form npm uses, so it says nothing either way.
        (3, None),
        (0, None),
        (True, None),
        (False, None),
        ([], None),
        (["https://example.test/p"], None),
        ({"url": 3}, None),
    ],
)
def test_a_repository_is_named_missing_or_unreadable(value, expected):
    document = {"versions": {"2.0.0": {"repository": value}}}
    assert package_history(document, "2.0.0").has_repository is expected


@pytest.mark.parametrize(
    ("entry", "expected"),
    [
        ({"_npmUser": {"name": "bob"}, "maintainers": [{"name": "alice"}]}, False),
        ({"_npmUser": {"name": "bob"}, "maintainers": []}, False),
        ({"_npmUser": {"name": "bob"}, "maintainers": "bob"}, None),
        ({"_npmUser": {"name": "bob"}}, None),
        ({"_npmUser": 3, "maintainers": [{"name": "alice"}]}, None),
    ],
)
def test_whether_the_publisher_is_a_maintainer_can_be_unknown(entry, expected):
    history = package_history({"versions": {"2.0.0": entry}}, "2.0.0")
    assert history.publisher_is_maintainer is expected


@pytest.mark.parametrize(
    "broken",
    [
        {},
        {"time": "yesterday", "versions": ["2.0.0"], "maintainers": "alice"},
        {"time": {"created": "not a date", "2.0.0": 5}, "versions": {"2.0.0": None}},
        {"time": {"created": "2026-12-01", "2.0.0": "2026-12-01T00:00:00"}},  # no timezone
        {"versions": {"2.0.0": {"_npmUser": "bob", "maintainers": [None, 3]}}},
        {"versions": {"2.0.0": {"_npmUser": {"name": ""}}}},
    ],
)
def test_what_cannot_be_read_is_unknown(broken):
    history = package_history(broken, "2.0.0")
    assert history.release == Release("2.0.0")
    assert (history.created, history.maintainers) == (None, None)
    assert history.publisher_is_maintainer is None


@pytest.mark.parametrize("versions", [None, [], {}, {"2.0.0": None}, {"2.0.0": "x"}])
def test_an_unreadable_version_does_not_count_as_naming_no_repository(versions):
    assert package_history({"versions": versions}, "2.0.0").has_repository is None


_JSON = st.recursive(
    st.none() | st.booleans() | st.integers() | st.text(max_size=8) | st.just(FIRST),
    lambda inner: (
        st.lists(inner, max_size=3)
        | st.dictionaries(
            st.sampled_from(["name", "created", "1.0.0", "_npmUser", "maintainers", "repository"]),
            inner,
            max_size=4,
        )
    ),
    max_leaves=12,
)


@given(st.fixed_dictionaries({}, optional={k: _JSON for k in ("time", "versions", "maintainers")}))
def test_translating_never_raises(document):
    # It runs outside the plugin runner, so an exception here would end the scan.
    package_history(document, "1.0.0")


def test_only_a_registry_package_that_was_read_has_a_history(config, tmp_path):
    data = build("bs-fixture-benign")
    spec = parse_spec("bs-fixture-benign")
    read = acquire_registry(spec, config, serve("bs-fixture-benign", {"1.0.0": data}))
    assert read.history.release.version == "1.0.0"

    tampered = serve("bs-fixture-benign", {"1.0.0": data})
    tampered.responses[next(u for u in tampered.responses if u.endswith(".tgz"))] = b"other"
    assert acquire_registry(spec, config, tampered).history is None

    path = tmp_path / "p.tgz"
    path.write_bytes(data)
    assert acquire_local(path, config).history is None
