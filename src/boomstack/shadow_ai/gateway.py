"""The local gateway: apps send their AI calls here, and it forwards them once they are checked.

``http://127.0.0.1:8377/<service id>`` stands for the address of a service, so an app only needs
another base URL. The app's own API key passes through to the service it is meant for; it is not
stored or logged. A call that the policy reroutes to a local AI goes there without the key, and
never to the service it was meant for, not even if the local AI does not answer.

Only programs on this machine can use it. It listens on the loopback address, and it refuses what
a web page could send: a request with an ``Origin`` or ``Sec-Fetch-Site`` header, which browsers
add by themselves, or one for another host name, which is how a page would reach it through DNS.

Calls go only to the services of the policy and only to the chat endpoints listed below, because
those are the ones whose content the checks can read. Redirects are not followed.
"""

from __future__ import annotations

import json
import re
import sys
import time
from collections.abc import Callable, Iterable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

import requests

from .. import __version__
from ..config import RiskSettings, load_config
from ..untrusted import is_this_machine, parse_json, parse_length
from . import events
from .body import wants_json
from .guard import Verdict, check_call
from .policy import AiPolicy
from .replies import BadReply, Reply
from .services import Service

DEFAULT_PORT = 8377
APP_HEADER = "X-Boomstack-App"  # how an app can name itself; not sent on
_MB = 1024 * 1024

# Path of a call -> True if its reply is an answer to restore. By API style.
_CHAT_PATHS: dict[str, dict[str, bool]] = {
    "openai": {"/v1/chat/completions": True},
    "anthropic": {"/v1/messages": True, "/v1/messages/count_tokens": False},
}
_MODELS_RE = re.compile(r"/v1/models(?:/[A-Za-z0-9][A-Za-z0-9._:/-]{0,150})?")
# The Anthropic SDKs add this for beta features. Any other query could carry unchecked text.
_QUERIES = frozenset({"", "beta=true"})

_REQUEST_HEADERS = (
    "authorization",
    "x-api-key",
    "anthropic-version",
    "anthropic-beta",
    "openai-organization",
    "openai-project",
    "openai-beta",
    "idempotency-key",
    "user-agent",
)
# The rest is about the app's account at the service it called.
_REROUTED_HEADERS = ("anthropic-version", "user-agent")
_REPLY_HEADER_RE = re.compile(
    r"retry-after(?:-ms)?|request-id|x-request-id|x-should-retry|(?:anthropic|x)-ratelimit-[a-z-]+"
)


class Refused(Exception):
    """The gateway answers this request itself."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


class UpstreamError(Exception):
    """The service could not be reached or its reply cannot be used."""


def _no_auth(request: requests.PreparedRequest) -> requests.PreparedRequest:
    return request


def _send(
    method: str, service: Service, path: str, headers: dict[str, str], data: bytes | None, limits
) -> requests.Response:
    session = requests.Session()
    # Without this, requests would replace the app's key by one it finds in ~/.netrc.
    session.auth = _no_auth
    if is_this_machine(urlsplit(service.api).hostname or ""):
        session.trust_env = False  # a proxy cannot reach a service on this machine
    try:
        return session.request(
            method,
            service.api + path,
            headers={
                "User-Agent": f"boomstack/{__version__}",
                **headers,
                "Accept-Encoding": "identity",
            },
            data=data,
            stream=True,
            allow_redirects=False,
            timeout=(limits.connect_timeout_s, limits.read_timeout_s),
        )
    except requests.RequestException as exc:
        raise UpstreamError(f"{service.name} cannot be reached ({type(exc).__name__})") from exc


def _read_all(response: requests.Response, max_bytes: int) -> bytes:
    content = bytearray()
    try:
        for chunk in response.iter_content(64 * 1024):
            content += chunk
            if len(content) > max_bytes:
                raise UpstreamError("the service's answer is over the policy's size limit")
    except requests.RequestException as exc:
        raise UpstreamError(f"the answer broke off ({type(exc).__name__})") from exc
    return bytes(content)


def _limited(response: requests.Response, max_bytes: int) -> Iterator[bytes]:
    size = 0
    try:
        for chunk in response.iter_content(None):
            size += len(chunk)
            if size > max_bytes:
                raise UpstreamError("the service's answer is over the policy's size limit")
            yield chunk
    except requests.RequestException as exc:
        raise UpstreamError(f"the answer broke off ({type(exc).__name__})") from exc


class Gateway(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(
        self,
        policy: AiPolicy,
        port: int = DEFAULT_PORT,
        *,
        log: Callable[[str], None] = lambda line: None,
        settings: RiskSettings | None = None,
    ) -> None:
        super().__init__(("127.0.0.1", port), _Handler)
        self.policy = policy
        self.settings = settings or load_config().risk
        self.log = log

    @property
    def port(self) -> int:
        return self.server_address[1]

    def handle_error(self, request, client_address) -> None:
        # An app may hang up; the OpenAI SDK does so at the end of every stream.
        if isinstance(sys.exception(), ConnectionError):
            return
        # The default prints a traceback, which can quote the call.
        self.log("a connection ended with an error")


class _Handler(BaseHTTPRequestHandler):
    server: Gateway
    protocol_version = "HTTP/1.1"
    server_version = "boomstack"
    sys_version = ""
    timeout = 300  # for an app that stops sending or reading

    def log_message(self, format: str, *args: Any) -> None:
        """Nothing: request lines are not logged, only decisions."""

    def do_GET(self) -> None:
        self._answer(self._get)

    def do_POST(self) -> None:
        self._answer(self._post)

    # Request handling

    def _answer(self, handle: Callable[[], None]) -> None:
        self._service: Service | None = None
        self._started = False
        try:
            self._check_sender()
            handle()
        except Refused as exc:
            self._error(exc.status, str(exc))
        except (UpstreamError, BadReply) as exc:
            self.server.log(f"error: {exc}")
            self._error(502, str(exc))
        except ConnectionError:  # the app went away
            self.close_connection = True
        except Exception as exc:
            # Only the type: a message can quote the call.
            self.server.log(f"error: {type(exc).__name__} in the gateway")
            self._error(500, "the gateway failed while handling this call")

    def _check_sender(self) -> None:
        port = self.server.port
        if self.headers.get("Host", "").lower() not in (f"127.0.0.1:{port}", f"localhost:{port}"):
            raise Refused(403, "the gateway only answers to 127.0.0.1 and localhost")
        if "Origin" in self.headers or "Sec-Fetch-Site" in self.headers:
            raise Refused(403, "the gateway does not accept calls from web pages")

    def _route(self) -> tuple[Service, str, str]:
        path, _, query = self.path.partition("?")
        service_id, _, rest = path.removeprefix("/").partition("/")
        service = self.server.policy.service(service_id)
        if service is None or service.format is None:
            usable = ", ".join(s.id for s in self.server.policy.services if s.format)
            raise Refused(404, f"start the path with the id of a service: {usable}")
        self._service = service
        if query not in _QUERIES:
            raise Refused(400, "the gateway does not forward this query string")
        return service, f"/{rest}", f"?{query}" if query else ""

    def _get(self) -> None:
        service, path, query = self._route()
        if not _MODELS_RE.fullmatch(path) or ".." in path:
            raise Refused(404, "the gateway forwards GET requests for /v1/models only")
        if refusal := self.server.policy.refusal(service):
            raise Refused(403, f"blocked by BOOM STACK: {refusal[1]}")
        limits = self.server.policy.limits
        with _send("GET", service, path + query, self._app_headers(), None, limits) as response:
            self._pass_on(response, None, {})

    def _post(self) -> None:
        service, path, query = self._route()
        paths = _CHAT_PATHS[service.format or ""]
        if path not in paths:
            raise Refused(
                404,
                "the gateway cannot check this kind of call, so it is not forwarded. "
                f"It forwards POST {' and '.join(paths)}",
            )
        body, problem = self._read_body()
        if body is None:
            verdict = Verdict(None, "block", problem)
        else:
            verdict = check_call(body, service, self.server.policy, self.server.settings)
        app = events.app_name(self.headers.get(APP_HEADER), self.headers.get("User-Agent"))
        event = events.call_event(
            "ai call",
            self.server.policy,
            service.id,
            verdict,
            app=app,
            size=parse_length(self.headers.get("Content-Length", "")),
        )
        try:
            events.write(event)
        except (OSError, RuntimeError) as exc:
            self.server.log(f"{service.id}: refused, the audit log cannot be written")
            raise Refused(403, "blocked by BOOM STACK: the audit log cannot be written") from exc
        self.server.log(_summary(service, verdict, self.server.policy.enforcement))
        if verdict.action == "block" or verdict.body is None or verdict.service is None:
            raise Refused(403, f"blocked by BOOM STACK: {verdict.reason}")

        rerouted = verdict.action == "reroute"
        reply = None
        if paths[path]:
            reply = Reply(
                service.format or "openai",
                verdict.placeholders,
                json_text=wants_json(verdict.body),
                clean="check_answer" in verdict.guardrails,
            )
        status, outcome = None, "failed"
        data = json.dumps(verdict.body, ensure_ascii=False, allow_nan=False).encode(
            "utf-8", "surrogatepass"
        )
        names = _REROUTED_HEADERS if rerouted else _REQUEST_HEADERS
        headers = {**self._app_headers(names), "Content-Type": "application/json"}
        shown = {
            "X-Boomstack-Level": verdict.level or "",
            "X-Boomstack-Replaced": str(len(verdict.placeholders)),
        }
        if rerouted:
            shown["X-Boomstack-Rerouted"] = verdict.service.id
            query = ""  # it turns on beta features of the service that was called
        if verdict.intended and self.server.policy.enforcement == "warn":
            shown["X-Boomstack-Warning"] = f"would be {verdict.intended.describe()}"
        try:
            with _send(
                "POST", verdict.service, path + query, headers, data, self.server.policy.limits
            ) as response:
                status = response.status_code
                self._pass_on(response, reply, shown)
            outcome = "ok" if status < 400 else "error"
        except UpstreamError as exc:
            if not rerouted:
                raise
            raise UpstreamError(f"{exc}; the policy reroutes this call there") from exc
        finally:
            removed = dict(reply.found) if reply else {}
            tokens = reply.tokens if reply else None
            self._record_answer(event["event_id"], service, status, outcome, removed, tokens)

    def _record_answer(self, call_id, service, status, outcome, removed, tokens) -> None:
        if removed:
            what = ", ".join(f"{name} x{count}" for name, count in sorted(removed.items()))
            self.server.log(f"{service.id}: removed from the answer: {what}")
        try:
            events.write(
                events.answer_event(self.server.policy, call_id, status, outcome, removed, tokens)
            )
        except (OSError, RuntimeError):
            self.server.log(f"{service.id}: the answer could not be recorded in the audit log")

    def _read_body(self) -> tuple[dict[str, Any] | None, str]:
        """The call's JSON object, or None and why it cannot be read."""
        length = parse_length(self.headers.get("Content-Length", ""))
        limit = self.server.policy.limits.max_request_mb
        if length is None or "Transfer-Encoding" in self.headers:
            self.close_connection = True
            return None, "the call does not say how long it is"
        if length > limit * _MB:
            self.close_connection = True
            return None, f"the call is larger than {limit} MB"
        raw = self.rfile.read(length)
        try:
            # Sent on from what was parsed here, so the service cannot read it differently.
            body = parse_json(raw)
            json.dumps(body, allow_nan=False)
        except ValueError:
            return None, "the call is not readable JSON"
        if not isinstance(body, dict):
            return None, "the call is not a JSON object"
        return body, ""

    def _app_headers(self, names: tuple[str, ...] = _REQUEST_HEADERS) -> dict[str, str]:
        return {name: value for name in names if (value := self.headers.get(name)) is not None}

    # Replies

    def _pass_on(
        self, response: requests.Response, reply: Reply | None, shown: dict[str, str]
    ) -> None:
        if 300 <= response.status_code < 400:
            raise UpstreamError("the service answered with a redirect, which is not followed")
        limit = self.server.policy.limits.max_answer_mb * _MB
        headers = {
            **{k: v for k, v in response.headers.items() if _REPLY_HEADER_RE.fullmatch(k.lower())},
            **shown,
        }
        kind = response.headers.get("Content-Type", "").partition(";")[0].strip().lower()
        if kind == "text/event-stream" and response.status_code == 200 and reply:
            self._stream(reply.stream(_limited(response, limit)), headers)
            return
        try:
            answer = parse_json(_read_all(response, limit))
        except ValueError as exc:
            raise UpstreamError(
                f"the service's answer is not JSON (HTTP {response.status_code})"
            ) from exc
        if reply and response.status_code < 400:
            answer = reply.complete(answer)
        self._json(response.status_code, answer, headers)

    def _stream(self, pieces: Iterable[bytes], headers: dict[str, str]) -> None:
        pieces = iter(pieces)
        first = next(pieces, b"")  # a service that fails at once still gets a proper error
        chunked = self.request_version != "HTTP/1.0"
        self._head(200, "text/event-stream; charset=utf-8", headers)
        self.send_header("Cache-Control", "no-cache")
        if chunked:
            self.send_header("Transfer-Encoding", "chunked")
        else:
            self.close_connection = True
        self.end_headers()
        self._write_piece(first, chunked)
        for piece in pieces:
            self._write_piece(piece, chunked)
        if chunked:
            self.wfile.write(b"0\r\n\r\n")

    def _write_piece(self, piece: bytes, chunked: bool) -> None:
        if piece:
            self.wfile.write(b"%x\r\n%s\r\n" % (len(piece), piece) if chunked else piece)
            self.wfile.flush()

    def _head(self, status: int, content_type: str, headers: dict[str, str]) -> None:
        self._started = True
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        for name, value in headers.items():
            self.send_header(name, re.sub(r"[^\x20-\x7e]", "", value))

    def _json(self, status: int, document: Any, headers: dict[str, str]) -> None:
        content = json.dumps(document).encode()
        self._head(status, "application/json", headers)
        self.send_header("Content-Length", str(len(content)))
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(content)

    def _error(self, status: int, message: str) -> None:
        self.close_connection = True  # the rest of the request may not have been read
        if self._started:
            return  # in the middle of a stream; an unfinished one is an error for every client
        kind = "permission_error" if status == 403 else "invalid_request_error"
        kind = "api_error" if status >= 500 else kind
        error: dict[str, Any] = {"type": kind, "message": message}
        document: dict[str, Any] = {"error": error}
        if self._service and self._service.format == "anthropic":
            document = {"type": "error", **document}
        else:
            error |= {"param": None, "code": "boomstack_refused" if status < 500 else None}
        self._json(status, document, {})


def _summary(service: Service, verdict: Verdict, stage: str) -> str:
    """One line for the terminal, with kinds and numbers but no content."""
    found = ", ".join(f"{name} x{count}" for name, count in sorted(verdict.counts.items()))
    outcome = verdict.describe()
    if verdict.action == "block":
        outcome = f"BLOCKED: {verdict.reason}"
    elif verdict.intended:
        outcome += f" unchanged, would be {verdict.intended.describe()}"
    if replaced := len(verdict.placeholders):
        outcome += f" ({replaced} replaced)"
    clock = time.strftime("%H:%M:%S")
    line = f"{clock} {service.id:<12} {(verdict.level or '-'):<10} {outcome}  [{found or 'clean'}]"
    return f"WARNING {line}" if verdict.intended and stage == "warn" else line
