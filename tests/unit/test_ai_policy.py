"""AI policy files, the service list, and addresses that imitate a service."""

import re
from importlib.resources import files

import pytest

from boomstack.shadow_ai.policy import DEFAULT_RESOURCE, AiPolicyError, load_ai_policy
from boomstack.shadow_ai.services import find_service, imitates, known_services

DEFAULT = files("boomstack").joinpath(DEFAULT_RESOURCE).read_text("utf-8")


def write(tmp_path, *changes, extra=""):
    text = DEFAULT
    for old, new in changes:
        assert old in text
        text = text.replace(old, new, 1)
    path = tmp_path / "ai.toml"
    path.write_text(text + extra, encoding="utf-8")
    return path


def own(api="http://127.0.0.1:9", ident="mine", style="openai"):
    return f'\n[[service]]\nid = "{ident}"\nname = "M"\napi = "{api}"\nformat = "{style}"\n'


def test_the_default_approves_nothing_and_guards_more_at_each_level():
    policy = load_ai_policy()
    assert policy.approved == frozenset()
    assert policy.levels["trusted"].guardrails == ()
    assert policy.levels["suspicious"].guardrails == ("redact",)
    assert len(policy.levels["threat"].guardrails) == 4


@pytest.mark.parametrize(
    ("changes", "extra", "message"),
    [
        ([("approved = []", 'approved = ["opnai"]')], "", "unknown service id 'opnai'"),
        ([("approved = []", "aproved = []")], "", "missing 'approved'"),
        ([("blocked = []", 'blocked = ["nowhere"]')], "", "neither a service id nor a host"),
        ([("approved = []", 'approved = ["groq"]'), ("blocked = []", 'blocked = ["groq"]')], "",
         "both approved and blocked"),
        ([('guardrails = ["redact"]', 'guardrails = ["redcat"]')], "", "unknown guardrail"),
        ([('guardrails = ["redact"]', "")], "", "either guardrails or block"),
        ([('["redact", "strip_files",', '["strip_files",')], "", "weaker than levels.suspicious"),
        ([('guardrails = ["redact"]', "block = true")], "", "weaker than levels.suspicious"),
        ([("max_request_mb = 20", "max_request_mb = 0")], "", "positive integer"),
        ([("max_request_mb = 20", "max_request_mb = true")], "", "positive integer"),
        ([], own(ident="openai"), "used twice"),
        ([], own(style="soap"), "format must be"),
        ([], own(api="ftp://x.example"), "plain https address"),
        ([], own(api="https://user:pw@x.example"), "plain https address"),
        ([], own(api="https://x.example:99999"), "not a valid address"),
        ([], "\n[surprise]\n", "unknown key 'surprise'"),
        ([], "\n[[", "ai.toml"),
    ],
)  # fmt: skip
def test_mistakes_are_errors(tmp_path, changes, extra, message):
    with pytest.raises(AiPolicyError, match=re.escape(message)):
        load_ai_policy(write(tmp_path, *changes, extra=extra))


def test_a_level_can_block(tmp_path):
    old = 'guardrails = ["redact", "strip_files", "strip_tools", "check_answer"]'
    assert load_ai_policy(write(tmp_path, (old, "block = true"))).levels["threat"].block


@pytest.mark.parametrize(
    ("api", "signal"),
    [
        ("http://127.0.0.1:11434", None),
        ("http://localhost:11434", None),
        ("https://llm.college.example", None),
        ("http://llm.college.example", "service.unencrypted"),
        ("https://api.openai.com.evil.example", "service.lookalike"),
        ("https://api.0penai.com", "service.lookalike"),
        ("https://bad.example", "service.blocked"),
        ("https://api.bad.example", "service.blocked"),
    ],
)
def test_services_no_guardrail_can_help(tmp_path, api, signal):
    path = write(tmp_path, ("blocked = []", 'blocked = ["bad.example"]'), extra=own(api))
    policy = load_ai_policy(path)
    refusal = policy.refusal(policy.service("mine"))
    assert (refusal and refusal[0]) == signal


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("api.openai.com", "openai"),
        ("API.OpenAI.com.", "openai"),
        ("notopenai.com", None),
        ("my-team.openai.azure.com", "azure-openai"),
        ("bedrock-runtime.eu-west-1.amazonaws.com", "aws-bedrock"),
        ("s3.eu-west-1.amazonaws.com", None),
        ("us-central1-aiplatform.googleapis.com", "google-gemini"),
        ("maps.googleapis.com", None),
    ],
)
def test_hosts_of_services(host, expected):
    service = find_service(host, known_services())
    assert (service and service.id) == expected


@pytest.mark.parametrize(
    ("host", "real"),
    [
        ("api.openai.com.evil.example", "openai.com"),
        ("0penai.com", "openai"),
        ("openai-login.net", "openai"),
        ("deepseek.co.in", "deepseek"),
        ("api.openai.com", None),
        ("example.com", None),
        ("localhost", None),
        ("openair.org", "openai"),  # a false alarm this rule accepts
    ],
)
def test_imitations(host, real):
    assert imitates(host) == real


def test_services_the_gateway_uses_are_https_and_not_imitations():
    policy = load_ai_policy()
    usable = [s for s in policy.services if s.format]
    assert len(usable) >= 2
    assert all(policy.refusal(s) is None and s.covers(s.api.split("/")[2]) for s in usable)
