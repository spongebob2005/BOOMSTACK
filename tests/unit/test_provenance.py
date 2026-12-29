"""A release without the signed build record that earlier ones had."""

from datetime import UTC, datetime

import pytest

from boomstack.models import EarlierVersion, HistorySource, PackageHistory, PackageIdentity, Release
from boomstack.plugins.base import AnalysisContext, run_plugins
from boomstack.plugins.builtin.provenance import ProvenancePlugin

NOW = datetime(2026, 12, 24, 12, 0, tzinfo=UTC)


def run(this, others, *, earlier="1.0", whole_version=None):
    """``this`` and ``others`` are whether there is a record; ``others`` by version."""
    scanned = Release("1.1", build_record=this)
    listed = Release("1.1", build_record=this if whole_version is None else whole_version)
    history = PackageHistory(
        release=scanned,
        releases=(*(Release(v, build_record=r) for v, r in others.items()), listed),
        created=None,
        maintainers=None,
        publisher_is_maintainer=None,
        has_repository=None,
        source=HistorySource("", "", "", "", "", "", "where the record is"),
        earlier=EarlierVersion(earlier, None, "") if earlier else None,
    )
    identity = PackageIdentity("pip", "demo", "1.1", "https://pypi.org/simple")
    return run_plugins([ProvenancePlugin()], AnalysisContext(identity, None, None, history, NOW))


@pytest.mark.parametrize(
    ("this", "others", "expected"),
    [
        (False, {"1.0": True}, ["provenance.missing"]),
        (True, {"1.0": True}, []),
        (True, {"1.0": False}, []),
        (False, {"1.0": False}, []),
        (False, {"1.0": None}, []),
        # It was given up earlier.
        (False, {"0.9": True, "1.0": False}, []),
        # Another line has them.
        (False, {"1.0": False, "2.0": True}, []),
    ],
)
def test_only_a_record_that_the_version_before_had_is_missed(this, others, expected):
    result = run(this, others)
    assert [f.signal_id for f in result.findings] == expected
    assert result.outcomes[0].status == "ok"


def test_what_is_said_about_it():
    (finding,) = run(False, {"1.0": True}).findings
    assert finding.severity.value == "medium"
    (evidence,) = finding.evidence
    assert (evidence.kind, evidence.location) == ("metadata", "where the record is")
    assert evidence.excerpt == "none; 1.0 has one"


@pytest.mark.parametrize("others", [{}, {"1.0": True}, {"1.0": False}])
def test_a_file_without_the_record_that_other_files_of_the_version_have(others):
    (finding,) = run(False, others, whole_version=True).findings
    assert finding.signal_id == "provenance.missing_for_file"
    assert "other files of 1.1" in finding.evidence[0].excerpt


def test_the_first_version_has_nothing_before_it():
    assert run(False, {}, earlier=None).findings == ()


def test_a_registry_that_says_nothing_about_records():
    result = run(None, {"1.0": True})
    assert result.outcomes[0].status == "skipped"
    assert result.complete


def test_a_local_file_has_no_history():
    identity = PackageIdentity("npm", "p", "1.0.0", "")
    result = run_plugins([ProvenancePlugin()], AnalysisContext(identity, None, None, None, NOW))
    assert result.outcomes[0].status == "skipped"
    assert result.complete
