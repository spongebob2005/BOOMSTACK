"""The fixture benchmark tool: labels, the document it writes, and how it reports disagreements."""

from datetime import datetime
from types import SimpleNamespace

import pytest
from tools import benchmark
from tools.benchmark import BENIGN, HOSTILE, LABELS, MALICIOUS, REGISTRY_TARGETS, Row

from tests.fixtures import build_fixtures, python_packages
from tests.fixtures.served_packages import SERVED

FIXTURES = {*build_fixtures.FIXTURES, *python_packages.FIXTURES, *SERVED}


def row(target, label, decisions, bands=None, rules=None):
    runs = len(decisions)
    return Row(
        manager="npm",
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
    names = [*build_fixtures.FIXTURES, *python_packages.FIXTURES, *SERVED]
    assert len(names) == len(FIXTURES)  # one name for one package
    assert set(LABELS) == FIXTURES | set(REGISTRY_TARGETS.values())
    assert set(benchmark.CONTEXT) <= FIXTURES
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
    for name in REGISTRY_TARGETS.values():
        assert f"| `{name}` |" not in text
    assert [line for line in text.splitlines() if line.startswith("## ")] == [
        "## Setup",
        "## npm",
        "## Bun",
        "## pip",
        "## What it does not show",
    ]
    assert text.count("| `bs-fixture-benign` |") == 2
    # Whatever differs from its label is explained.
    for line in text.splitlines():
        if " is labelled " in line:
            assert not line.endswith("but got allow."), line
    assert "| `bs-fixture-benign` | benign | plain package, no hooks | allow | default |" in text
    assert "| `bs-fixture-install-remote` | malicious-looking |" in text


def test_scores_show_the_same_two_decimals_as_the_report(monkeypatch):
    # 0.4950000000000001 formats as 0.50, but the report rounds it to 0.495 first and shows 0.49.
    assessment = SimpleNamespace(band="high", risk_index=0.4950000000000001)
    decision = SimpleNamespace(action="warn", rule_id="warn-high")
    scan = SimpleNamespace(evaluation=SimpleNamespace(assessment=assessment, decision=decision))
    monkeypatch.setattr(benchmark, "run_scan", lambda *args, **kwargs: scan)
    measured = benchmark.scan_target("npm", "expresz", "expresz-1.0.0.tgz", 1)
    text = benchmark.render([measured], 1, offline=True, now=datetime(2026, 1, 1), commit="abc")
    assert "| high | 0.49 |" in text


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
