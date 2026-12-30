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

# An address that lets anybody who has it post messages. Made up.
HOOK = "https://hooks.chat.example/services/T0000/B0000/fakeFAKE1234"
KNOWN_GAPS = {"name-and-address", "spelled-email", "plain-word-password"}


def values(text):
    return [m.value for m in find_sensitive(text)]


@pytest.mark.parametrize("sample", SENSITIVE, ids=lambda s: s.id)
def test_sensitive_samples(sample):
    found = values(sample.text)
    missed = [v for v in sample.sensitive if not any(v in f for f in found)]
    assert bool(missed) == (sample.id in KNOWN_GAPS)


@pytest.mark.parametrize(
    ("text", "value"),
    [
        ("Call me: 415-555-0132.", "415-555-0132"),
        ("The office is at (415) 555-0132 all day", "(415) 555-0132"),
        ("1-415-555-0132", "1-415-555-0132"),
        ("**Phone Number:** 040 765 6864", "040 765 6864"),
        ("| Fax    | 5005 5423 |", "5005 5423"),
        ("reach her by phone at 0918 765 293", "0918 765 293"),
        ("**Password:** Lantern42$", "Lantern42$"),
        ("| Password     | q7#Rt9!xZ |", "q7#Rt9!xZ"),
        ("<Password>q7&Rt9$xZ</Password>", "q7&Rt9$xZ"),
        ("Log in with the password Lantern1987.", "Lantern1987"),
        ("a password such as GreenKite!BlueBoat", "GreenKite!BlueBoat"),
        ("**PIN**: 480217", "480217"),
        ("enter the pin 4802 at the door", "4802"),
        ("Your PIN number is 4802", "4802"),
        ("The API key is d4a6b9c1-3e2f-4f1a-a76d-3a8c.", "d4a6b9c1-3e2f-4f1a-a76d-3a8c"),
        ("use the api key svc_live_6kYWj3DZbWvHvQzT now", "svc_live_6kYWj3DZbWvHvQzT"),
        ("**Access token:** Wn3Kx8ZjPmY5VpLqRt", "Wn3Kx8ZjPmY5VpLqRt"),
        ("with your API key, Wn3Kx8ZjPmY5VpLqRt, you can", "Wn3Kx8ZjPmY5VpLqRt"),
        ("The password for the guest network is Kite#Lantern", "Kite#Lantern"),
        ("**Password for access:** Lantern1987", "Lantern1987"),
        ("a unique PIN, which is 480217", "480217"),
        ("Our front desk can be reached at 021 555 4372.", "021 555 4372"),
        ("contact the support team at 0799 58 2788", "0799 58 2788"),
        ("Verify that the SSN 987-65-4320 is right", "987-65-4320"),
        ("Social Security Number: 536221234", "536221234"),
        ("SSN: 536 221 234", "536 221 234"),
        ("Her social insurance number is 536-221-234", "536-221-234"),
        ("National Insurance number: QQ 12 34 56 C", "QQ 12 34 56 C"),
        ("tax record AB123456C was changed", "AB123456C"),
        ("Phone: 415-555-0132x310", "415-555-0132x310"),
        ("+1-415-555-0132 ext. 31", "+1-415-555-0132 ext. 31"),
        ("Contact: 4155550132", "4155550132"),
        ("Diners Club 3056 930902 5904", "3056 930902 5904"),
        ("paid with 30569309025904", "30569309025904"),
        ("Write to jörg.müller@firma.example today", "jörg.müller@firma.example"),
        ("邮箱asha@college.example", "asha@college.example"),
    ],
)  # fmt: skip
def test_values_named_by_the_words_or_the_layout_around_them(text, value):
    assert values(text) == [value]


@pytest.mark.parametrize(
    "text",
    [
        "The password must have 8-16characters and a password 256-bit hash",
        "Hash the password with bcrypt or password SHA256 and password base64",
        "$password = $_POST['password']; if ($password != $row2['password']) {}",
        "input LoginInput { email: String! password: String! }",
        "Reset your password https://docs.example/Reset1",
        'const apiKey = "[PASSWORD]"; const password = "<PASSWORD>"',
        'password = "<your new password>"',
        "api_key = config.get_api_key_from_settings_v2(name)",
        "My PIN code is 411038, Pune",  # an Indian postal code
        "Connect pin 13 to GND and pin 2 to 5V",
        "The call on 2026-12-30 and phone 15 Pro, tel 1920x1080",
        "Section 212.555.1 and part 100-200-3000",
        "social security was founded in 1935",
        "part no. AB123456X, build 30569309025905, contact: 12 people",
        "def login(password: str, name: abc123)",
        "She was contacted on 2026-12-30 and called to 12 meetings",
        "The password field is required. Room 4802 is free, call 911",
    ],
)
def test_what_only_looks_like_a_named_value(text):
    assert values(text) == []


@pytest.mark.parametrize(
    ("text", "value"),
    [
        (f"WEBHOOK_SECRET={HOOK}", HOOK),
        (f'secret = "{HOOK}"', HOOK),
        (f"token: {HOOK}", HOOK),
        ('password = "[k9#Lantern]"', "[k9#Lantern]"),
        ('password = "<k9Lantern7>"', "<k9Lantern7>"),
    ],
)
def test_a_secret_can_be_an_address_or_stand_in_brackets(text, value):
    assert values(text) == [value]
    assert is_secret_field("secret", value)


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
     "-----BEGIN PRIVATE KEY-----", "A_", "9", "password is ", "[EMAIL_1]",
     "phone ", "phone 1 ", "api key a1", "password |", "pin * ", "ssn 1", "415-", "(415) "],
)  # fmt: skip
def test_hostile_repetition_takes_time_in_proportion(unit):
    text = unit * (200_000 // len(unit))
    started = time.perf_counter()
    without_overlaps(find_sensitive(text))
    assert time.perf_counter() - started < 5
