"""Levels and guardrails for one call, and what is left in it afterwards."""

import json

import pytest
from hypothesis import given
from hypothesis import strategies as st

from boomstack.shadow_ai import guard
from boomstack.shadow_ai.body import FILE_REMOVED, wants_json
from boomstack.shadow_ai.guard import check_call
from boomstack.shadow_ai.policy import load_ai_policy
from tests.fixtures.ai_calls import (
    AADHAAR,
    CARD,
    EMAIL,
    HARMLESS,
    OPENAI_KEY,
    PRIVATE_KEY,
    SENSITIVE,
)
from tests.unit.test_ai_detect import KNOWN_GAPS
from tests.unit.test_ai_policy import APPROVED, REROUTED, THREAT, own, write

IMAGE = {"type": "image_url", "image_url": {"url": "data:image/png;base64," + "iVBOR" * 40}}


@pytest.fixture
def approved(tmp_path):
    return load_ai_policy(write(tmp_path, ("approved = []", 'approved = ["openai", "anthropic"]')))


def call(content, **fields):
    return {"model": "m", "messages": [{"role": "user", "content": content}], **fields}


def check(body, policy, service="openai"):
    return check_call(body, policy.service(service), policy)


def test_a_harmless_call_to_an_approved_service_is_unchanged(approved):
    for sample in HARMLESS:
        body = call(sample.text, temperature=0.5, stream=True)
        verdict = check(body, approved)
        assert (verdict.level, verdict.action, verdict.guardrails) == ("trusted", "forward", ())
        assert verdict.body == body


def test_a_service_nobody_approved_is_suspicious():
    verdict = check(call("hello"), load_ai_policy())
    assert (verdict.level, verdict.guardrails) == ("suspicious", ("redact",))
    assert verdict.counts == {"service.unapproved": 1}


@pytest.mark.parametrize("sample", SENSITIVE, ids=lambda s: s.id)
@pytest.mark.parametrize("policy_name", ["approved", "default"])
def test_nothing_sensitive_is_forwarded(sample, policy_name, approved):
    policy = approved if policy_name == "approved" else load_ai_policy()
    verdict = check(call(sample.text), policy)
    if sample.id in KNOWN_GAPS:
        return
    assert verdict.action == "forward" and verdict.level != "trusted"
    sent = json.dumps(verdict.body, ensure_ascii=False)
    assert not [value for value in sample.sensitive if value in sent]


def test_a_secret_for_an_unapproved_service_is_a_threat():
    assert check(call(OPENAI_KEY), load_ai_policy()).level == "threat"


def test_every_part_of_a_call_is_checked(approved):
    body = {
        "system": f"You help {EMAIL}",
        "tools": [{"name": "t", "description": f"pay with {CARD}", "input_schema": {}}],
        "metadata": {"password": "sunshine", EMAIL: "x"},
        "messages": [
            {"role": "user", "content": [{"type": "text", "text": f"id {AADHAAR}"}]},
            {"role": "assistant", "content": [
                {"type": "tool_use", "id": "1", "name": "t", "input": {"phone": 9876543210}}]},
        ],
        "some_new_field": [[{"deep": OPENAI_KEY}]],
    }  # fmt: skip
    sent = json.dumps(check(body, approved).body)
    for value in (EMAIL, CARD, AADHAAR, OPENAI_KEY, "sunshine", "9876543210"):
        assert value not in sent


def test_a_password_is_replaced_wherever_it_is_repeated(approved):
    body = {
        "messages": [
            {"role": "user", "content": "db password: hunter2xyz"},
            {"role": "assistant", "content": "Then connect with hunter2xyz as usual."},
        ]
    }
    messages = check(body, approved).body["messages"]
    assert messages[1]["content"] == "Then connect with [PASSWORD_1] as usual."


def test_earlier_messages_stay_the_same_as_a_chat_grows(approved):
    # Services that sign their reasoning refuse a chat whose earlier messages changed.
    messages = [
        {"role": "user", "content": f"I am {EMAIL}"},
        {"role": "assistant", "content": f"Hello {EMAIL}"},
        {"role": "user", "content": f"key {OPENAI_KEY} and b@college.example"},
        {"role": "assistant", "content": "ok"},
        {"role": "user", "content": f"{PRIVATE_KEY} z@college.example"},
    ]
    fields = {"system": "for c@college.example", "user": "d@college.example"}
    earlier = []
    for length in range(1, len(messages) + 1, 2):
        # The order of the fields in the JSON makes no difference.
        body = {"messages": messages[:length], **fields}
        sent = check(body, approved).body
        assert sent["messages"][: len(earlier)] == earlier
        earlier = sent["messages"]
        assert sent["system"] == "for [EMAIL_1]"


def test_files_are_kept_for_an_approved_service_and_removed_otherwise(approved):
    body = call([{"type": "text", "text": "What is this?"}, IMAGE])
    kept = check(body, approved)
    assert (kept.level, kept.body) == ("suspicious", body)
    assert kept.counts["content.file"] == 1
    removed = check(body, load_ai_policy())
    assert removed.level == "threat"
    assert removed.body["messages"][0]["content"][1] == {"type": "text", "text": FILE_REMOVED}


def test_a_file_that_cannot_be_removed_blocks_a_threat():
    body = call(f"see {OPENAI_KEY}", extra="A" * 2000)
    verdict = check(body, load_ai_policy())
    assert (verdict.level, verdict.action, verdict.body) == ("threat", "block", None)


def test_a_text_document_is_read_not_removed(approved):
    source = {"type": "text", "media_type": "text/plain", "data": f"mail {EMAIL}"}
    verdict = check(call([{"type": "document", "source": source}]), approved, "anthropic")
    assert "content.file" not in verdict.counts
    assert verdict.body["messages"][0]["content"][0]["source"]["data"] == "mail [EMAIL_1]"


def test_a_threat_loses_its_tools_and_signed_reasoning():
    body = {
        "tools": [{"name": "shell"}],
        "tool_choice": {"type": "auto"},
        "messages": [
            {"role": "user", "content": PRIVATE_KEY},
            {"role": "assistant", "content": [
                {"type": "thinking", "thinking": "hm", "signature": "s"},
                {"type": "tool_use", "id": "1", "name": "shell", "input": {"cmd": f"echo {EMAIL}"}},
            ]},
            {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "1", "content": [
                    {"type": "text", "text": f"out {EMAIL}"}]}]},
            {"role": "assistant", "content": [{"type": "redacted_thinking", "data": "x"}]},
        ],
    }  # fmt: skip
    sent = check(body, load_ai_policy(), "anthropic").body
    assert "tools" not in sent and "tool_choice" not in sent
    assert "thinking" not in json.dumps(sent)
    assert [m["content"][0]["text"] for m in sent["messages"][1:]] == [
        '[tool call shell] {"cmd": "echo [EMAIL_1]"}',
        "[tool result] out [EMAIL_1]",
        "[removed by BOOM STACK]",
    ]


def test_openai_tool_history_becomes_text():
    function = {"name": "f", "arguments": '{"a": 1}'}
    body = {
        "tools": [{"type": "function"}],
        "messages": [
            {"role": "user", "content": PRIVATE_KEY},
            {
                "role": "assistant",
                "content": None,
                "tool_calls": [{"id": "1", "function": function}],
            },
            {"role": "tool", "tool_call_id": "1", "content": "42"},
        ],
    }
    sent = check(body, load_ai_policy()).body["messages"]
    assert sent[1] == {"role": "assistant", "content": '[tool call f] {"a": 1}'}
    assert sent[2] == {"role": "user", "content": "[tool result] 42"}


SIGNATURE = "EqQB" * 400 + "4111111111111111"  # long, and with something that looks like a card


def test_text_cannot_pass_as_a_file_or_a_signature(approved):
    parts = [
        {"type": "text", "text": f"data:text/plain;base64, please mail {EMAIL}"},
        {"type": "text", "text": "x", "signature": f"mail {EMAIL}"},
        {"type": "redacted_thinking", "data": EMAIL, "note": EMAIL},
        {"signature": OPENAI_KEY, "encrypted_content": OPENAI_KEY},
    ]
    sent = json.dumps(check(call(parts), approved).body)
    assert EMAIL not in sent and OPENAI_KEY not in sent


def test_signatures_and_encrypted_parts_are_not_touched(approved):
    block = {"type": "thinking", "thinking": "t", "signature": SIGNATURE}
    hidden = {"type": "redacted_thinking", "data": SIGNATURE}
    body = {"messages": [{"role": "assistant", "content": [block, hidden]}]}
    assert check(body, approved, "anthropic").body == body


def test_many_people_at_an_unapproved_service_is_a_threat():
    people = " ".join(f"p{i}@college.example" for i in range(guard.BULK))
    verdict = check(call(people), load_ai_policy())
    assert verdict.level == "threat"
    assert verdict.counts["personal.bulk"] == guard.BULK


def test_a_check_that_fails_blocks_the_call(monkeypatch, approved):
    def broken(body, find):
        raise RuntimeError(f"cannot read {EMAIL}")

    monkeypatch.setattr(guard, "inspect", broken)
    verdict = check(call("x"), approved)
    assert (verdict.action, verdict.body) == ("block", None)
    assert verdict.reason == "a check failed (RuntimeError)"


def test_what_is_left_after_redaction_blocks_the_call(monkeypatch, approved):
    monkeypatch.setattr(guard, "without_overlaps", lambda matches: [])
    verdict = check(call(EMAIL), approved)
    assert (verdict.action, verdict.body) == ("block", None)
    assert "still found" in verdict.reason


def test_a_policy_can_block_a_level_or_a_service(tmp_path):
    old = 'guardrails = ["redact", "strip_files", "strip_tools", "check_answer"]'
    strict = load_ai_policy(
        write(tmp_path, (old, "block = true"), ("blocked = []", 'blocked = ["groq"]'))
    )
    assert check(call(OPENAI_KEY), strict).action == "block"
    refused = check(call("hello"), strict, "groq")
    assert (refused.action, refused.level) == ("block", None)
    assert refused.counts == {"service.blocked": 1}


LOCAL = own(model="llama3.1:8b")


def test_a_rerouted_call_goes_to_the_local_model_with_its_data(tmp_path):
    policy = load_ai_policy(write(tmp_path, APPROVED, REROUTED, extra=LOCAL))
    verdict = check(call(OPENAI_KEY, temperature=0.5), policy)
    assert (verdict.level, verdict.action) == ("threat", "reroute")
    assert verdict.service.id == "mine"
    assert verdict.body == {**call(OPENAI_KEY, temperature=0.5), "model": "llama3.1:8b"}
    assert (verdict.guardrails, len(verdict.placeholders)) == ((), 0)
    # Other levels are not affected.
    mild = check(call("hello"), policy)
    assert (mild.action, mild.service.id, mild.body["model"]) == ("forward", "openai", "m")


def test_guardrails_next_to_a_reroute_are_applied(tmp_path):
    both = (THREAT, 'reroute = ["mine"]\nguardrails = ["redact"]')
    policy = load_ai_policy(write(tmp_path, APPROVED, both, extra=LOCAL))
    verdict = check(call(OPENAI_KEY), policy)
    assert (verdict.action, verdict.guardrails) == ("reroute", ("redact",))
    assert verdict.body["messages"][0]["content"] == "[API_KEY_1]"


def test_a_call_without_a_local_ai_of_its_format_is_blocked(tmp_path):
    policy = load_ai_policy(write(tmp_path, APPROVED, REROUTED, extra=LOCAL))
    verdict = check(call(OPENAI_KEY), policy, "anthropic")
    assert (verdict.action, verdict.body) == ("block", None)
    assert "no local AI for calls of the anthropic format" in verdict.reason


def test_a_call_already_going_to_the_local_ai_keeps_to_the_local_model(tmp_path):
    policy = load_ai_policy(write(tmp_path, APPROVED, REROUTED, extra=LOCAL))
    same = {**call(PRIVATE_KEY + EMAIL + CARD), "model": "llama3.1:8b"}
    verdict = check(same, policy, "mine")
    assert (verdict.level, verdict.action, verdict.body) == ("threat", "forward", same)
    # A local Ollama passes calls for such a model on to its cloud.
    verdict = check({**same, "model": "gemma4:cloud"}, policy, "mine")
    assert (verdict.action, verdict.body) == ("reroute", same)


@pytest.mark.parametrize(
    "extra",
    [
        {"Model": "gemma4:cloud"},
        {"TOOLS": [{"name": "shell"}]},
        {"me\u017f\u017fages": []},  # a long s, which some JSON readers take for an s
        {"messages": [{"role": "user", "content": "x", "Tool_Calls": []}]},
        {"messages": [{"role": "user", "content": [{"Type": "image_url", "image_url": {}}]}]},
        {"messages": [{"content": [{"type": "document", "source": {"Type": "url"}}]}]},
        {"messages": [{"content": [{"type": "tool_result", "content": [{"Type": "image"}]}]}]},
    ],
)
@pytest.mark.parametrize("stage", ["log", "block"])
def test_a_field_other_readers_take_for_another_blocks(tmp_path, stage, extra):
    # Ollama ignores case in field names, so it would see what the checks did not.
    policy = staged(tmp_path, stage, APPROVED, REROUTED, extra=LOCAL)
    verdict = check({**call("hello"), **extra}, policy, "mine")
    assert (verdict.level, verdict.action, verdict.body) == (None, "block", None)
    assert verdict.reason == "a field name differs from a known one only in its letters' case"


def test_capitals_in_an_apps_own_data_are_fine(approved):
    body = {
        "topK": 3,
        "tools": [{"name": "t", "input_schema": {"properties": {"Model": {"Type": "x"}}}}],
        "messages": [{"role": "assistant", "content": [
            {"type": "tool_use", "id": "1", "name": "t", "input": {"Model": "T", "Type": "car"}}]}],
    }  # fmt: skip
    assert check(body, approved, "anthropic").body == body


def staged(tmp_path, stage, *changes, extra=""):
    line = ('enforcement = "block"', f'enforcement = "{stage}"')
    return load_ai_policy(write(tmp_path, line, *changes, extra=extra))


@pytest.mark.parametrize("stage", ["log", "warn"])
@pytest.mark.parametrize(
    ("changes", "action", "guardrails"),
    [
        ([], "forward", ("redact", "strip_files", "strip_tools", "check_answer")),
        ([APPROVED, REROUTED], "reroute", ()),
        ([(THREAT, "block = true")], "block", ()),
    ],
)
def test_before_enforcement_a_call_is_unchanged(tmp_path, stage, changes, action, guardrails):
    body = call(OPENAI_KEY, tools=[{"name": "t"}])
    verdict = check(body, staged(tmp_path, stage, *changes, extra=LOCAL))
    assert (verdict.level, verdict.action, verdict.service.id) == ("threat", "forward", "openai")
    assert verdict.body == body
    assert (verdict.guardrails, len(verdict.placeholders)) == ((), 0)
    assert (verdict.intended.action, verdict.intended.guardrails) == (action, guardrails)


def test_nothing_is_intended_for_a_call_that_needs_nothing(tmp_path):
    policy = staged(tmp_path, "log", ("approved = []", 'approved = ["openai"]'))
    assert check(call("hello"), policy).intended is None


def test_what_can_never_be_sent_is_blocked_in_every_stage(tmp_path, monkeypatch):
    policy = staged(tmp_path, "log", ("blocked = []", 'blocked = ["groq"]'))
    assert check(call("hello"), policy, "groq").action == "block"
    monkeypatch.setattr(guard, "inspect", lambda body, find: 1 / 0)
    assert check(call("hello"), policy).action == "block"


def test_findings_name_places_but_not_values():
    verdict = check(call(f"{EMAIL} {OPENAI_KEY}"), load_ai_policy())
    text = repr(verdict.findings)
    assert EMAIL not in text and OPENAI_KEY not in text
    assert "messages[0].content" in text


def test_wants_json():
    assert wants_json({"response_format": {"type": "json_schema"}})
    assert wants_json({"output_config": {"format": {"type": "json_schema"}}})
    assert not wants_json({"response_format": {"type": "text"}, "output_config": {"effort": "low"}})


@given(
    st.recursive(
        st.none() | st.booleans() | st.integers() | st.sampled_from(
            [EMAIL, OPENAI_KEY, "password: hunter2xyz", "hunter2xyz", "a", "[EMAIL_1]", CARD]),
        lambda inner: st.lists(inner, max_size=4)
        | st.dictionaries(st.sampled_from(["type", "text", "content", "password", "input", "source",
                                           "tool_calls", "function", "image"]), inner, max_size=4),
        max_leaves=15,
    )
)  # fmt: skip
def test_any_shape_of_call_ends_clean_or_blocked(messages):
    verdict = check({"messages": messages}, load_ai_policy())
    if verdict.action == "forward":
        sent = json.dumps(verdict.body)
        assert not any(value in sent for value in (EMAIL, OPENAI_KEY, CARD))
    else:
        assert verdict.body is None and "check failed" not in verdict.reason
