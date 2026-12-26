"""Secrets and personal data in text: what is found, what is left alone."""

import time

import pytest
from hypothesis import given
from hypothesis import strategies as st

from boomstack.config import load_config
from boomstack.shadow_ai.detect import (
    KINDS,
    find_sensitive,
    is_secret_field,
    luhn_ok,
    verhoeff_ok,
    without_overlaps,
)
from tests.fixtures.ai_calls import HARMLESS, PRIVATE_KEY, SENSITIVE

KNOWN_GAPS = {"name-and-address", "spelled-email", "plain-word-password"}


def values(text):
    return [m.value for m in find_sensitive(text)]


@pytest.mark.parametrize("sample", SENSITIVE, ids=lambda s: s.id)
def test_sensitive_samples(sample):
    found = values(sample.text)
    missed = [v for v in sample.sensitive if not any(v in f for f in found)]
    assert bool(missed) == (sample.id in KNOWN_GAPS)


@pytest.mark.parametrize("sample", HARMLESS, ids=lambda s: s.id)
def test_harmless_samples(sample):
    assert values(sample.text) == []


def test_every_kind_alone_lifts_a_call_above_trusted():
    # Otherwise a value could be forwarded in one turn of a chat and redacted in the next.
    risk = load_config().risk
    for kind in KINDS:
        assert risk.weight(kind.severity) * kind.confidence >= risk.thresholds.medium, kind


def test_a_private_key_without_an_end_covers_the_rest():
    cut = PRIVATE_KEY[: PRIVATE_KEY.index("-----END")]
    assert values(f"look: {cut}") == [cut]


def test_checksums():
    assert luhn_ok("4111111111111111") and not luhn_ok("4111111111111112")
    assert verhoeff_ok("234123412346") and not verhoeff_ok("234123412347")


def test_a_confidential_marker_covers_its_code_block_or_the_whole_text():
    text = "Explain:\n```\n# internal use only\nx = 1\n```\nThanks"
    assert values(text) == ["# internal use only\nx = 1\n"]
    assert values("Do not distribute.\n\nThe plan.") == ["Do not distribute.\n\nThe plan."]


@pytest.mark.parametrize(
    ("name", "value", "expected"),
    [
        ("password", "sunshine", True),
        ("dbPassword", "sunshine", False),  # only separated or whole names
        ("db_password", "sunshine", True),
        ("api-key", "abcd1234", True),
        ("token", "[API_KEY_1]", False),
        ("password", "The user's password", False),
        ("max_tokens", "4096", False),
        ("password", "string", False),
    ],
)
def test_secret_fields(name, value, expected):
    assert is_secret_field(name, value) is expected


@given(st.text(alphabet=st.sampled_from("aA1@.-_ :=/+[]\"'\n"), max_size=300))
def test_matches_lie_in_the_text_and_can_be_made_disjoint(text):
    matches = find_sensitive(text)
    for m in matches:
        assert m.value and text[m.start : m.end] == m.value
    kept = without_overlaps(matches)
    assert all(a.end <= b.start for a, b in zip(kept, kept[1:], strict=False))


@pytest.mark.parametrize(
    "unit",
    ["a", "1", "4111 ", "a.", "a@", "password=", "sk-", "eyJa.", "+1 ", "x://a:", "GB82 ", "```\n",
     "-----BEGIN PRIVATE KEY-----", "A_", "9", "password is ", "[EMAIL_1]"],
)  # fmt: skip
def test_hostile_repetition_takes_time_in_proportion(unit):
    text = unit * (200_000 // len(unit))
    started = time.perf_counter()
    without_overlaps(find_sensitive(text))
    assert time.perf_counter() - started < 5
