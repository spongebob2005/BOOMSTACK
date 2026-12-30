"""Sending audit events to a dashboard: what is sent, how often, and what never is."""

import json

import pytest
from click.testing import CliRunner

from boomstack import audit, cli, share
from tests.fixtures.build_fixtures import build
from tests.fixtures.fake_ai import FakeAi

KEY = "k" * 32


@pytest.fixture
def server():
    with FakeAi() as fake:
        fake.answer = {"stored": 0, "refused": 0}
        yield fake


def ai_event(number, **fields):
    return {
        "schema": share.AI_SCHEMA,
        "event_id": f"{number:032x}",
        "timestamp": "2026-12-30T10:00:00.000Z",
        "command": "ai call",
        "service": "openai",
        "app": "invoice-bot",
        "action": "forward",
        **fields,
    }


def send(server, audit_log):
    return share.send_new(audit_log, audit_log.with_name("sent.json"), server.url, KEY)


def ids(call):
    return [int(event["id"], 16) for event in call["body"]["events"]]


def test_each_event_is_sent_once(server, audit_log):
    for number in range(3):
        audit.append(ai_event(number), audit_log)
    assert send(server, audit_log) == share.Sent(3, 0)
    assert send(server, audit_log) == share.Sent(0, 0)
    audit.append(ai_event(3), audit_log)
    send(server, audit_log)
    assert [ids(call) for call in server.calls] == [[0, 1, 2], [3]]
    assert server.calls[0]["path"] == "/api/events"
    assert server.calls[0]["headers"]["authorization"] == f"Bearer {KEY}"


def test_many_events_go_in_parts(server, audit_log):
    for number in range(450):
        audit.append(ai_event(number), audit_log)
    assert send(server, audit_log).events == 450
    assert [len(call["body"]["events"]) for call in server.calls] == [200, 200, 50]


def test_after_a_failure_nothing_is_lost(server, audit_log):
    audit.append(ai_event(1), audit_log)
    server.status = 503
    with pytest.raises(share.ServerAway):
        send(server, audit_log)
    server.status = 200
    assert send(server, audit_log).events == 1


def test_a_new_log_is_read_from_its_start(server, audit_log):
    for number in range(5):
        audit.append(ai_event(number), audit_log)
    send(server, audit_log)
    audit_log.unlink()
    audit.append(ai_event(9), audit_log)
    send(server, audit_log)
    assert ids(server.calls[-1]) == [9]


def test_lines_that_are_no_events_are_left_out(server, audit_log):
    audit.append(ai_event(1), audit_log)
    with audit_log.open("ab") as stream:
        stream.write(b'{"event": "old"}\n[1]\nnot json\n\xff\n')
    audit.append(ai_event(2), audit_log)
    with audit_log.open("ab") as stream:
        stream.write(b'{"schema": "half')  # another process is still writing it
    send(server, audit_log)
    assert ids(server.calls[0]) == [1, 2]


def test_paths_and_failed_requests_stay_here(server, audit_log, tmp_path):
    path = tmp_path / "secret-project" / "p.tgz"
    path.parent.mkdir()
    path.write_bytes(build("bs-fixture-install-remote"))
    runner = CliRunner()
    assert runner.invoke(cli.main, ["scan", str(path)]).exit_code == 4
    assert runner.invoke(cli.main, ["scan", "token=hunter2xyz@^1"]).exit_code == 2
    send(server, audit_log)
    scanned, failed = server.calls[0]["body"]["events"]
    assert (scanned["kind"], scanned["name"], scanned["action"]) == (
        "package",
        "bs-fixture-install-remote",
        "block",
    )
    assert "hooks.remote_exec" in scanned["signals"]
    assert (failed["error"], failed["name"], failed["action"]) == ("SpecError", None, None)
    text = json.dumps(server.calls)
    assert "secret-project" not in text and "hunter2xyz" not in text and "192.0.2.1" not in text


def test_unknown_fields_of_the_log_are_not_sent(server, audit_log):
    audit.append(ai_event(1, prompt="Write to asha", policy={"sha256": "x"}), audit_log)
    send(server, audit_log)
    event = server.calls[0]["body"]["events"][0]
    assert "prompt" not in event and "policy" not in event


@pytest.mark.parametrize(
    ("status", "answer", "error"),
    [
        (401, {}, share.ServerRefused),
        (404, {}, share.ServerRefused),
        (302, {}, share.ServerRefused),
        (200, {"hello": 1}, share.ServerRefused),
        (200, {"refused": 7}, share.ServerRefused),
        (500, {}, share.ServerAway),
        (429, {}, share.ServerAway),
    ],
)
def test_other_answers(server, audit_log, status, answer, error):
    audit.append(ai_event(1), audit_log)
    server.status, server.answer = status, answer
    with pytest.raises(error):
        send(server, audit_log)


@pytest.mark.parametrize(
    "url",
    ["boomstack.example", "http://boomstack.example", "ftp://a.example", "https://u:p@a.example"],
)
def test_addresses_that_are_refused(url):
    with pytest.raises(ValueError):
        share.server_url(url)


def test_the_command(server, audit_log, monkeypatch):
    audit.append(ai_event(1), audit_log)
    command = ["dashboard", "send", "--server", server.url + "/"]
    runner = CliRunner()
    monkeypatch.delenv("BOOMSTACK_DASHBOARD_KEY", raising=False)
    assert runner.invoke(cli.main, command).exit_code == 2
    monkeypatch.setenv("BOOMSTACK_DASHBOARD_KEY", KEY)
    result = runner.invoke(cli.main, command)
    assert (result.exit_code, result.stdout) == (0, "Sent 1 event.\n")
    server.shutdown()
    server.server_close()
    audit.append(ai_event(2), audit_log)
    assert runner.invoke(cli.main, command).exit_code == 1


def test_follow_goes_on_after_a_failure(server, audit_log, monkeypatch):
    audit.append(ai_event(1), audit_log)
    monkeypatch.setenv("BOOMSTACK_DASHBOARD_KEY", KEY)
    server.status = 503
    waits = []

    def wait(seconds):
        waits.append(seconds)
        server.status = 200
        if len(waits) == 2:
            raise KeyboardInterrupt

    monkeypatch.setattr("boomstack.commands.time.sleep", wait)
    result = CliRunner().invoke(cli.main, ["dashboard", "send", "--server", server.url, "--follow"])
    assert result.exit_code == 0
    assert result.stdout == "Sent 1 event.\n"
    assert "trying again" in result.stderr and "Stopped" in result.stderr
