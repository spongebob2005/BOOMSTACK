"""The evaluation of the AI checks. Every value here is made up."""

import json

import pytest
from tools import ai_evaluation as evaluation
from tools import ai_evaluation_report as report
from tools.ai_benchmark import _call

from boomstack.shadow_ai.guard import check_call
from tests.fixtures.ai_calls import CARD, EMAIL


def sample(text, *spans, file="nemotron-test"):
    return {"id": "a" * 20, "file": file, "text": text, "spans": [list(span) for span in spans]}


def marked(text, label, value):
    start = text.index(value)
    return sample(text, (label, start, start + len(value)))


def test_a_value_is_removed_partly_sent_or_sent():
    assert report.outcome("a-b", [False, True, False]) == "removed"  # only the hyphen is sent
    assert report.outcome("a-b", [False, False, True]) == "partly"
    assert report.outcome("a-b", [True, False, True]) == "sent"


@pytest.mark.parametrize(
    "text",
    [
        f"Mail {EMAIL} and {EMAIL}, password: hunter2xyz. Again hunter2xyz!",
        "Nothing here, but [EMAIL_1] was in the text",
        "",
    ],
)
def test_the_sent_characters_are_those_outside_placeholders(text):
    policy = report._approving_policy()
    verdict = check_call(_call(text), policy.services[0], policy)
    sent = verdict.body["messages"][0]["content"]
    mask = report.sent_characters(text, sent, verdict.placeholders)
    left = "".join(c if keep else "\0" for c, keep in zip(text, mask, strict=True))
    assert EMAIL not in left and "hunter2xyz" not in left
    if not verdict.placeholders:
        assert left == text


def test_a_text_that_cannot_be_traced_is_an_error():
    policy, text = report._approving_policy(), f"[EMAIL_1] or {EMAIL}"
    verdict = check_call(_call(text), policy.services[0], policy)
    sent = verdict.body["messages"][0]["content"]
    with pytest.raises(ValueError):
        report.sent_characters(text, sent, verdict.placeholders)


def test_the_values_of_a_text_are_counted_by_kind():
    assert report._measured(marked(f"Mail {EMAIL}", "email", EMAIL))["values"] == {
        "Email address": [1, 0, 0]
    }
    assert report._measured(marked("I am Asha", "first_name", "Asha"))["values"] == {
        "first_name": [0, 0, 1]
    }
    assert report._measured(marked("On 2026-12-30", "date", "2026-12-30"))["values"] == {}
    wrong = CARD[:-1] + "2"
    for number, kind in ((CARD, "Payment card"), (wrong, evaluation.BAD_CHECKSUM)):
        row = report._measured(marked(f"Card {number}", "credit_debit_card", number))
        assert list(row["values"]) == [kind]


def test_marks_that_do_not_fit_the_text_are_left_out():
    marks = [
        {"start": 0, "end": 4, "text": "Asha", "label": "first_name"},
        {"start": 1, "end": 4, "text": "Asha", "label": "first_name"},
    ]
    assert evaluation._spans("Asha", marks) == ([["first_name", 0, 4]], 1)
    entities = [{"entity": " Asha", "types": ["name"]}, {"entity": "Ravi", "types": ["name"]}]
    spans = [["name", 0, 4], ["name", 9, 13]]
    assert evaluation._spans("Asha and Asha, not Ashamed", entities) == (spans, 1)


def test_each_text_has_one_vote():
    rows = [
        {"file": "f", "values": {"PIN": [3, 0, 0]}},
        {"file": "f", "values": {"PIN": [0, 1, 0]}},
    ]
    number, share = report.removed(rows, lambda name: name == "PIN")
    assert (number, share.share, share.different) == (4, 0.5, 2)


def test_the_document_shows_the_recorded_results():
    earlier = json.loads(report.EARLIER.read_text("utf-8"))
    judged = json.loads(report.JUDGED.read_text("utf-8"))
    expected = report.render(report._results(), earlier, judged, "abc1234").splitlines()
    written = report.OUTPUT.read_text("utf-8").splitlines()
    changing = ("- Date:", "- Python")
    assert [line for line in written if not line.startswith(changing)] == [
        line for line in expected if not line.startswith(changing)
    ]
