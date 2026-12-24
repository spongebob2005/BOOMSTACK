"""The history of a PyPI project, from the files in the index and the metadata in the package."""

from dataclasses import replace
from datetime import timedelta
from types import SimpleNamespace

import pytest

from boomstack.deadline import OutOfTime
from boomstack.ecosystems.pypi.core_metadata import CoreMetadata
from boomstack.ecosystems.pypi.history import package_history
from boomstack.ecosystems.pypi.index import IndexFile, Project
from boomstack.ecosystems.pypi.select import Resolution
from boomstack.models import Timestamp
from boomstack.plugins.builtin.metadata_anomaly import MetadataAnomalyPlugin
from tests.conftest import ExpiresAfter


def file(name: str, uploaded: str | None) -> IndexFile:
    return IndexFile(name, f"https://example.test/{name}", None, None, uploaded, None, False, None)


OLD_EGG = file("demo-0.1-py2.7.egg", "2014-01-01T00:00:00.000000Z")  # pip ignores it
FILES = (
    OLD_EGG,
    file("demo-1.0.tar.gz", "2024-01-01T10:00:05.000000Z"),
    file("demo-1.0-py3-none-any.whl", "2024-01-01T10:00:00.000000Z"),
    file("demo-1.0-cp314-cp314-win_amd64.whl", "2026-12-08T10:00:00.000000Z"),
    file("demo-2.0.0-py3-none-any.whl", "2025-06-01T00:00:00.000000Z"),
)
SOURCE = (("Source", "https://example.test/demo"),)


def history(files=FILES, chosen=4, version="2.0", urls=SOURCE):
    project = Project("demo", tuple(files))
    metadata = CoreMetadata("demo-2.0.dist-info/METADATA", ("demo",), (version,), (), urls)
    return package_history(
        project, Resolution("demo", version, project.files[chosen], "wheel"), metadata
    )


def signals(record, now: str) -> dict:
    context = SimpleNamespace(history=record, now=Timestamp.read(now).at)
    return {f.signal_id: f for f in MetadataAnomalyPlugin().analyse(context)}


def test_files_become_versions_with_the_time_of_their_first_file():
    record = history()
    assert record.created.text == OLD_EGG.uploaded  # the project is as old as its oldest file
    assert [(r.version, r.published.text) for r in record.releases] == [
        ("1.0", "2024-01-01T10:00:00.000000Z"),
        ("2.0", "2025-06-01T00:00:00.000000Z"),
    ]
    assert record.release.version == "2.0"  # written as the scanned version is
    assert record.release.published.text == "2025-06-01T00:00:00.000000Z"
    assert record.source.published == "files[demo-2.0.0-py3-none-any.whl].upload-time"
    assert record.source.repository == "demo-2.0.dist-info/METADATA: Project-URL"


def test_what_the_index_does_not_say_is_unknown():
    record = history()
    assert record.maintainers is None
    assert record.publisher_is_maintainer is None
    assert record.release.publisher is None


@pytest.mark.parametrize("uploaded", [None, "yesterday", "2024-01-01T10:00:00"])
def test_a_missing_time_is_not_replaced_by_a_later_one(uploaded):
    record = history([file("demo-1.0.tar.gz", uploaded), *FILES[1:]])
    assert record.created is None
    assert record.releases[0].published is None
    assert record.releases[1].published is not None


@pytest.mark.parametrize(
    ("urls", "expected"),
    [
        ((), False),
        ((("Homepage", "https://example.test"),), None),
        ((("Homepage", "https://example.test"), ("Source Code", "https://example.test/x")), True),
        ((("repository", "x"),), True),
        ((("homepage", "https://github.com/demo/demo"),), True),
        ((("homepage", "https://www.GitHub.com/demo"),), True),
        ((("homepage", "https://github.com.example.test/demo"),), None),
        ((("homepage", "https://user@example.test/github.com"),), None),
        ((("homepage", "http://[broken"),), None),
    ],
)
def test_a_repository_is_named_missing_or_not_recognised(urls, expected):
    assert history(urls=urls).has_repository is expected


def test_without_metadata_nothing_is_said_about_a_repository():
    project = Project("demo", FILES)
    record = package_history(project, Resolution("demo", "2.0", FILES[4], "wheel"), None)
    assert record.has_repository is None


def test_a_long_list_of_files_does_not_hold_up_the_scan():
    project = Project("demo", FILES)
    with pytest.raises(OutOfTime):
        package_history(
            project, Resolution("demo", "2.0", FILES[4], "wheel"), None, ExpiresAfter(2)
        )


def test_the_plugin_covers_pypi_projects():
    assert "pypi" in MetadataAnomalyPlugin.ecosystems


def test_an_established_project_has_no_findings():
    record = history([*FILES, file("demo-1.5.tar.gz", "2024-06-01T00:00:00Z")])
    assert signals(record, "2026-12-09T12:00:00Z") == {}


def test_a_new_project():
    files = [file("demo-99.0.tar.gz", "2026-12-08T00:00:00Z")]
    found = signals(history(files, 0, "99.0", urls=()), "2026-12-09T12:00:00Z")
    assert set(found) == {
        "meta.new_package",
        "meta.new_version_recent",
        "meta.few_versions",
        "meta.no_repository",
        "meta.version_jump",
    }
    assert "This version was published" in found["meta.new_version_recent"].explanation


def test_a_file_added_to_an_old_version_is_reported_as_such():
    found = signals(history(chosen=3, version="1.0"), "2026-12-09T12:00:00Z")
    finding = found["meta.new_version_recent"]
    assert "added" in finding.explanation
    assert "cp314" in finding.evidence[0].location
    # The other files of a new version take a while to arrive.
    late = [FILES[4], file("demo-2.0.0.tar.gz", "2025-06-02T00:00:00Z")]
    found = signals(history(late, 1), "2025-06-03T00:00:00Z")
    assert "This version was published" in found["meta.new_version_recent"].explanation


def test_versions_that_came_after_the_scanned_one_are_not_its_past():
    # The file of version 1.0 is newer than version 30.0, but the version is not.
    files = [
        file("demo-1.0.tar.gz", "2024-01-01T00:00:00Z"),
        file("demo-30.0.tar.gz", "2025-01-01T00:00:00Z"),
        file("demo-12.0.tar.gz", "2025-02-01T00:00:00Z"),
        file("demo-12.0-py3-none-any.whl", "2026-12-08T00:00:00Z"),
        file("demo-22.5.tar.gz", "2025-03-01T00:00:00Z"),
    ]
    found = signals(history(files, 3, "12.0"), "2026-12-09T12:00:00Z")
    assert "meta.version_jump" not in found
    without_30 = [files[0], *files[2:]]
    found = signals(history(without_30, 2, "12.0"), "2026-12-09T12:00:00Z")
    assert "highest major: 1)" in found["meta.version_jump"].evidence[0].excerpt


def test_times_are_compared_across_timezones():
    record = history([replace(FILES[1], uploaded="2024-01-01T01:00:00+05:30"), *FILES[2:]], 3)
    assert record.releases[0].published.at.utcoffset() == timedelta(hours=5, minutes=30)
