"""``boomstack ai``: reading logs, checking a call, and starting the gateway."""

import json
import socket

import pytest
from click.testing import CliRunner

from boomstack.cli import main
from boomstack.shadow_ai.gateway import Gateway
from boomstack.shadow_ai.logs import read_log
from boomstack.shadow_ai.policy import load_ai_policy
from tests.fixtures.ai_calls import EMAIL, OPENAI_KEY
from tests.unit.test_ai_policy import APPROVED, REROUTED, THREAT, own, write

DNSMASQ = """\
Dec 26 10:00:01 dnsmasq[812]: query[A] api.openai.com from 192.168.1.5
Dec 26 10:00:01 dnsmasq[812]: forwarded api.openai.com to 1.1.1.1
Dec 26 10:00:01 dnsmasq[812]: reply api.openai.com is 162.159.140.245
Dec 26 10:00:02 dnsmasq[812]: query[AAAA] api.openai.com from 192.168.1.5
Dec 26 10:00:09 dnsmasq[812]: query[A] example.org from 192.168.1.6
"""
SQUID = (
    "1766728800.123    180 192.168.1.7 TCP_TUNNEL/200 4110 CONNECT claude.ai:443 - "
    "HIER_DIRECT/1.2.3.4 -\n"
)
JSON_LINE = '{"client_ip": "10.0.0.9", "request": {"url": "https://api.0penai.com/v1/x"}}\n'
OTHER = 'GET https://chat.deepseek.com/ 200 "referer"\nnothing here\n'


def rows(text, policy=None):
    report = read_log(text.splitlines(keepends=True), policy or load_ai_policy())
    return [(r.status, r.host, r.client, r.requests) for r in report.sorted_rows()]


def run(*args, **kwargs):
    return CliRunner().invoke(main, ["ai", *args], **kwargs)


def test_log_formats():
    assert rows(DNSMASQ) == [("not approved", "api.openai.com", "192.168.1.5", 2)]
    assert rows(SQUID) == [("not approved", "claude.ai", "192.168.1.7", 1)]
    assert rows(JSON_LINE) == [("look-alike", "api.0penai.com", "10.0.0.9", 1)]
    assert rows(OTHER) == [("not approved", "chat.deepseek.com", "", 1)]


def test_statuses_follow_the_policy(tmp_path):
    policy = load_ai_policy(
        write(tmp_path, ("approved = []", 'approved = ["openai"]'),
              ("blocked = []", 'blocked = ["deepseek", "example.org"]'))
    )  # fmt: skip
    found = {host: status for status, host, _, _ in rows(DNSMASQ + OTHER, policy)}
    assert found == {
        "api.openai.com": "approved", "chat.deepseek.com": "blocked", "example.org": "blocked"
    }  # fmt: skip


@pytest.mark.parametrize(
    ("text", "code"),
    [("nothing\n", 0), (DNSMASQ, 3), (DNSMASQ + JSON_LINE, 4), ("", 0), ("\x00\xff" * 50, 0)],
)
def test_audit_command(tmp_path, audit_log, text, code):
    log = tmp_path / "net.log"
    log.write_text(text, encoding="utf-8")
    assert run("audit", str(log)).exit_code == code
    result = run("audit", str(log), "--json")
    assert result.exit_code == code
    document = json.loads(result.output)
    assert document["schema"] == "boomstack.ai-log-report/v1"
    event = json.loads(audit_log.read_text().splitlines()[-1])
    assert (event["command"], event["exit_code"]) == ("ai audit", code)
    assert "192.168" not in audit_log.read_text()


def test_a_log_cannot_act_on_the_terminal(tmp_path):
    log = tmp_path / "net.log"
    log.write_text('{"client": "\\u001b[2Jx", "host": "api.openai.com"}\n')
    output = run("audit", str(log)).output
    assert "\x1b" not in output and "\\x1b[2Jx" in output


def test_check_command(tmp_path, audit_log):
    call = tmp_path / "call.json"
    call.write_text(json.dumps({"messages": [{"role": "user", "content": f"Hi {EMAIL}"}]}))
    result = run("check", str(call))
    assert result.exit_code == 3
    assert "SUSPICIOUS" in result.output and "Hi [EMAIL_1]" in result.output
    assert EMAIL not in result.output + audit_log.read_text()

    document = json.loads(run("check", "-", "--json", input=f"key {OPENAI_KEY}").output)
    assert (document["level"], document["action"]) == ("threat", "forward")
    assert document["guarded_call"]["messages"][0]["content"] == "key [API_KEY_1]"


def test_check_exit_codes(tmp_path):
    approved = str(write(tmp_path, ("approved = []", 'approved = ["openai"]')))
    assert run("check", "-", "--policy", approved, input="hello").exit_code == 0
    blocked = str(write(tmp_path, ("blocked = []", 'blocked = ["openai"]')))
    assert run("check", "-", "--policy", blocked, input="hello").exit_code == 4
    assert run("check", "-", "--service", "nope", input="hello").exit_code == 2
    assert run("check", "-", "--service", "google-gemini", input="hello").exit_code == 2
    assert run("check", "-", "--policy", str(tmp_path / "none"), input="x").exit_code == 2


def test_check_shows_a_reroute(tmp_path, audit_log):
    policy = str(write(tmp_path, APPROVED, REROUTED, extra=own(model="llama")))
    result = run("check", "-", "--policy", policy, input=f"key {OPENAI_KEY}")
    assert result.exit_code == 3
    assert "REROUTE" in result.output and "What mine would receive" in result.output
    document = json.loads(run("check", "-", "--policy", policy, "--json", input=OPENAI_KEY).output)
    assert (document["action"], document["sent_to"]) == ("reroute", "mine")
    assert (document["enforcement"], document["would"]) == ("block", None)
    assert document["guarded_call"]["model"] == "llama"


def test_check_shows_what_a_policy_would_do_once_enforced(tmp_path):
    changes = [('enforcement = "block"', 'enforcement = "log"'), (THREAT, "block = true")]
    policy = str(write(tmp_path, *changes))
    result = run("check", "-", "--policy", policy, input=OPENAI_KEY)
    assert result.exit_code == 3  # sent, but only because nothing is enforced yet
    assert "would be blocked" in result.output
    document = json.loads(run("check", "-", "--policy", policy, "--json", input=OPENAI_KEY).output)
    assert (document["action"], document["enforcement"]) == ("forward", "log")
    assert document["would"] == {"action": "block", "guardrails": [], "sent_to": None}


@pytest.fixture
def interrupted(monkeypatch):
    def stop(self):
        raise KeyboardInterrupt

    monkeypatch.setattr(Gateway, "serve_forever", stop)


def test_serve_says_how_far_the_policy_is_enforced(tmp_path, interrupted):
    changes = [('enforcement = "block"', 'enforcement = "log"'), APPROVED, REROUTED]
    policy = str(write(tmp_path, *changes, extra=own(model="llama")))
    output = run("serve", "--port", "0", "--policy", policy).output
    assert "Nothing is enforced yet" in output and "always guarded" not in output
    assert "threat calls go to: mine" in output
    assert "Nothing is enforced yet" not in run("serve", "--port", "0").output


def test_serve_lists_the_addresses(interrupted):
    result = run("serve", "--port", "0")
    assert result.exit_code == 0
    assert "/openai/v1 " in result.output and "/anthropic " in result.output


def test_serve_on_a_port_in_use():
    with socket.create_server(("127.0.0.1", 0)) as taken:
        result = run("serve", "--port", str(taken.getsockname()[1]))
    assert result.exit_code == 2 and "cannot listen" in result.output
