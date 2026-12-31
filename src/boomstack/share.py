"""Send this machine's audit events to a dashboard server, when the user asks for it.

The log stays where it is and the gate and the gateway do not know about the server, so a server
that is slow or down never holds up a decision. What was sent so far is remembered by its place in
the log. The server knows an event by its id, so sending one twice does no harm.

Only the fields named here are sent. Left out are paths on this machine, the text of failed
requests, commands that were run and hashes of the policy; prompts, answers and matched values are
not in the log to begin with.
"""

from __future__ import annotations

import json
import os
import tempfile
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import requests

from . import __version__
from .audit import SCHEMA as PACKAGE_SCHEMA
from .untrusted import is_this_machine, parse_json

AI_SCHEMA = "boomstack.ai-audit/v1"
PATH = "/api/events"
_MOST_EVENTS = 200
_MOST_BYTES = 512 * 1024
_MOST_ANSWER_BYTES = 64 * 1024
_MOST_LISTED = 50
_TIMEOUT_S = (5, 30)


class ServerRefused(Exception):
    """The server will not take events until something is changed; the message says what."""


class ServerAway(Exception):
    """The server cannot be reached or failed; trying again later can help."""


@dataclass(frozen=True, slots=True)
class Sent:
    events: int  # that the server now has
    refused: int  # that it could not read


def server_url(text: str) -> str:
    """The address without a trailing slash. Raises ``ValueError`` if events cannot go there."""
    parts = urlsplit(text)
    host = parts.hostname or ""
    if parts.scheme not in ("http", "https") or not host:
        raise ValueError("the server needs an address such as https://boomstack.example.org")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise ValueError("the address of the server must not have a user, a query or a fragment")
    if parts.scheme != "https" and not is_this_machine(host):
        raise ValueError("the server needs https, because anybody on the way could read the events")
    return text.rstrip("/")


def shared(event: Mapping[str, Any]) -> dict[str, Any] | None:
    """What the server gets of one line of the log, or None if it is not for it."""
    base = {"id": event["event_id"], "at": event["timestamp"], "command": event["command"]}
    if event.get("schema") == PACKAGE_SCHEMA:
        return {**base, "kind": "package", **_package(event)}
    if event.get("schema") != AI_SCHEMA:
        return None
    if event["command"] == "ai answer":
        names = ("call", "http_status", "outcome", "removed", "tokens")
        return {**base, "kind": "ai-answer", **{n: event.get(n) for n in names}}
    if event["command"] == "ai audit":
        names = ("totals", "exit_code")
        return {**base, "kind": "ai-log", **{n: event.get(n) for n in names}}
    names = (
        "service",
        "app",
        "bytes",
        "level",
        "action",
        "sent_to",
        "enforcement",
        "would",
        "reason",
        "findings",
        "guardrails",
        "replaced",
    )
    return {**base, "kind": "ai-call", **{n: event.get(n) for n in names}}


def _package(event: Mapping[str, Any]) -> dict[str, Any]:
    package = event.get("package") or {}
    risk = event.get("risk") or {}
    dependencies = event.get("dependencies")
    stopped = [d for d in dependencies or [] if d["action"] != "allow"]
    return {
        "package_manager": event["package_manager"],
        "ecosystem": package.get("ecosystem"),
        "name": package.get("name"),
        "version": package.get("version"),
        "action": (event.get("decision") or {}).get("action"),
        "score": risk.get("score"),
        "band": risk.get("band"),
        "complete": risk.get("complete"),
        "signals": sorted({f["signal_id"] for f in event.get("findings") or []}),
        "dependencies": None if dependencies is None else len(dependencies),
        "stopped_by": [
            {"name": d["name"], "version": d["version"], "action": d["action"]}
            for d in stopped[:_MOST_LISTED]
        ],
        "installed": bool((event.get("install") or {}).get("attempted")),
        "error": event.get("error"),
        "exit_code": event["exit_code"],
    }


def _batches(log: Path, start: int) -> Iterator[tuple[list[dict[str, Any]], int]]:
    """Events and the place in the log behind the last of them."""
    batch: list[dict[str, Any]] = []
    size = 0
    with log.open("rb") as stream:
        if start and (start > log.stat().st_size or not _follows_a_line(stream, start)):
            start = 0  # another log than the one that was read last time
        stream.seek(start)
        place = start
        for line in stream:
            if not line.endswith(b"\n"):
                break  # still being written
            place += len(line)
            try:
                event = shared(parse_json(line))
            except (ValueError, KeyError, TypeError, AttributeError):
                continue  # not an event, or one of an older version
            if event is None:
                continue
            batch.append(event)
            size += len(json.dumps(event))
            if len(batch) == _MOST_EVENTS or size > _MOST_BYTES:
                yield batch, place
                batch, size = [], 0
    yield batch, place


def _follows_a_line(stream: Any, place: int) -> bool:
    stream.seek(place - 1)
    return stream.read(1) == b"\n"


def send_new(log: Path, state: Path, server: str, key: str) -> Sent:
    """Send what was added to ``log`` since the last time. Raises ``ServerRefused`` or
    ``ServerAway``; what was sent before that is remembered."""
    places = _read_places(state)
    total = refused = 0
    if not log.exists():
        return Sent(0, 0)
    for batch, place in _batches(log, places.get(server, 0)):
        if batch:
            answer = _post(server, key, batch)
            refused += answer
            total += len(batch) - answer
        if places.get(server) != place:
            places[server] = place
            _write_places(state, places)
    return Sent(total, refused)


def _no_auth(request: requests.PreparedRequest) -> requests.PreparedRequest:
    return request  # otherwise requests may put a password from ~/.netrc in place of the key


def _post(server: str, key: str, batch: list[dict[str, Any]]) -> int:
    """Returns how many events the server could not read."""
    headers = {"Authorization": f"Bearer {key}", "User-Agent": f"boomstack/{__version__}"}
    try:
        with requests.post(
            server + PATH,
            json={"events": batch},
            headers=headers,
            auth=_no_auth,
            timeout=_TIMEOUT_S,
            allow_redirects=False,
            stream=True,
        ) as response:
            status = response.status_code
            content = response.raw.read(_MOST_ANSWER_BYTES, decode_content=True)
    except (requests.RequestException, OSError) as exc:
        raise ServerAway(f"the server cannot be reached ({type(exc).__name__})") from exc
    except Exception as exc:  # urllib3 has errors of its own for a broken answer
        raise ServerAway(f"the server's answer broke off ({type(exc).__name__})") from exc
    if status in (401, 403):
        raise ServerRefused("the server does not know this key")
    if status == 429 or status >= 500:
        raise ServerAway(f"the server failed (HTTP {status})")
    try:
        refused = parse_json(content)["refused"]
        if status != 200 or type(refused) is not int or not 0 <= refused <= len(batch):
            raise ValueError
    except (ValueError, KeyError, TypeError) as exc:
        raise ServerRefused(f"this is not a BoomStack dashboard (HTTP {status})") from exc
    return refused


def _read_places(state: Path) -> dict[str, int]:
    try:
        places = parse_json(state.read_bytes())
    except (OSError, ValueError):
        return {}  # everything is sent again, which does no harm
    if not isinstance(places, dict):
        return {}
    return {k: v for k, v in places.items() if type(v) is int and v >= 0}


def _write_places(state: Path, places: dict[str, int]) -> None:
    state.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    descriptor, name = tempfile.mkstemp(dir=state.parent, prefix=".sent-")
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(places, stream)
        os.replace(name, state)
    except BaseException:
        os.unlink(name)
        raise
