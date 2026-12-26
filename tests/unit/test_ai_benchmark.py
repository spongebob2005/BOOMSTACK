"""The AI benchmark: the document it writes, and that its gaps are the known ones."""

from tools import ai_benchmark

from tests.unit.test_ai_detect import KNOWN_GAPS


def test_the_document_is_labelled_and_lists_the_known_gaps(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(ai_benchmark, "_git_commit", lambda output: "abc1234")
    monkeypatch.setattr(ai_benchmark, "SIZES_KB", (1,))
    out = tmp_path / "ai-benchmark.md"
    assert ai_benchmark.main(["--runs", "1", "--out", str(out)]) == 0
    text = out.read_text(encoding="utf-8")
    assert "Handmade prompts, not an evaluation." in text
    assert "commit abc1234" in text
    section = text.split("## Sensitive values")[1].split("## False alarms")[0]
    assert {line.split("`")[1] for line in section.splitlines() if line.startswith("- `")} == (
        KNOWN_GAPS
    )
    assert "\n0 of" in text.split("## False alarms")[1]
