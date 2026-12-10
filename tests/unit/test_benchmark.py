"""The fixture benchmark tool: labels, the document it writes, and how it reports disagreements."""

import pytest
from tools import benchmark
from tools.benchmark import BENIGN, HOSTILE, LABELS, MALICIOUS, REGISTRY_TARGET, Row

from tests.fixtures.build_fixtures import FIXTURES


def row(target, label, decisions, bands=None, rules=None):
    runs = len(decisions)
    return Row(
        target=target,
        label=label,
        shows="test",
        network=False,
        decisions=tuple(decisions),
        rules=tuple(rules or ["default"] * runs),
        bands=tuple(bands or ["low"] * runs),
        scores=(0.0,) * runs,
        times_ms=(1.0,) * runs,
    )


def test_every_target_has_a_label_and_no_label_is_orphaned():
    assert set(LABELS) == set(FIXTURES) | {REGISTRY_TARGET}
    assert {label for label, _ in LABELS.values()} <= {BENIGN, MALICIOUS, HOSTILE}


def test_the_offline_document_is_labelled_and_measured(tmp_path, monkeypatch):
    monkeypatch.setattr(benchmark, "_git_commit", lambda output: "abc1234")
    out = tmp_path / "benchmark.md"
    assert benchmark.main(["--offline", "--runs", "1", "--out", str(out)]) == 0
    text = out.read_text(encoding="utf-8")
    assert "A small fixture set, not an evaluation." in text
    assert "commit abc1234" in text
    assert f"{len(FIXTURES)} of the {len(FIXTURES)} targets" in text
    for name in FIXTURES:
        assert f"| `{name}` |" in text
    assert f"| `{REGISTRY_TARGET}` |" not in text
    assert "| `bs-fixture-benign` | benign | plain package, no hooks | allow | default |" in text
    assert "| `bs-fixture-install-remote` | malicious-looking |" in text


def test_drift_between_runs_is_shown_not_hidden():
    assert benchmark._summary(["allow", "warn", "allow"]) == "allow x2, warn x1"
    assert benchmark._summary(["block"] * 3) == "block"


@pytest.mark.parametrize(
    ("item", "expected"),
    [
        (row("a", BENIGN, ["warn"]), "- `a` is labelled benign but got warn."),
        (row("b", MALICIOUS, ["allow"]), "- `b` is labelled malicious-looking but got allow."),
        (row("c", MALICIOUS, ["block", "allow"]), "but got block x1, allow x1."),
    ],
)
def test_every_disagreement_with_a_label_is_listed(item, expected):
    assert any(expected in note for note in benchmark._observations([item]))


def test_agreement_is_counted_per_label():
    notes = benchmark._observations(
        [row("a", BENIGN, ["allow"]), row("b", MALICIOUS, ["warn"]), row("c", MALICIOUS, ["allow"])]
    )
    assert "- benign: 1 of 1 allowed." in notes
    assert "- malicious-looking: 1 of 2 warned or blocked." in notes


def test_an_incomplete_scan_names_the_rule_that_decided():
    notes = benchmark._observations(
        [row("x", HOSTILE, ["warn"], bands=["unknown"], rules=["incomplete-scan"])]
    )
    assert any("band unknown" in n and "rule incomplete-scan decided" in n for n in notes)
