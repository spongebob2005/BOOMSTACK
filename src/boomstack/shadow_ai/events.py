"""Audit events of the AI commands, in the same log as the package gate's.

An event says what was decided and why, never about what: kinds of findings and how many, the
level and the action. Prompts, answers, API keys, matched values and the places they were found
are not written. A field name can be a secret too, so places are left out as well.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any

from .. import __version__, audit
from .detect import find_sensitive
from .guard import Verdict
from .policy import AiPolicy

SCHEMA = "boomstack.ai-audit/v1"


def _event(command: str, policy: AiPolicy) -> dict[str, Any]:
    return {
        "schema": SCHEMA,
        "event_id": audit.new_event_id(),
        "timestamp": datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "tool": {"name": "boomstack", "version": __version__},
        "command": command,
        "policy": {"version": policy.version[:100], "sha256": policy.sha256},
    }


def would(verdict: Verdict) -> dict[str, Any] | None:
    """What an enforced policy would have done with a call that was sent on unchanged."""
    if verdict.intended is None:
        return None
    return {
        "action": verdict.intended.action,
        "guardrails": list(verdict.intended.guardrails),
        "sent_to": sent_to(verdict.intended),
    }


def sent_to(verdict: Verdict) -> str | None:
    return verdict.service.id if verdict.service else None


# "OpenAI/Python 2.8.1" is the app "OpenAI/Python", and "curl/8.17.0" is "curl".
_PRODUCT_RE = re.compile(r"[A-Za-z][\w.-]{0,39}(?:/[A-Za-z][A-Za-z.]{0,19})?", re.ASCII)
_APP_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._/-]{0,59}")


def app_name(given: str | None, user_agent: str | None) -> str | None:
    """The app as it calls itself, or None. A name that looks like a secret is not kept."""
    match = _APP_RE.fullmatch(given.strip()) if given else _PRODUCT_RE.match(user_agent or "")
    return None if match is None or find_sensitive(match[0]) else match[0]


def call_event(
    command: str,
    policy: AiPolicy,
    service_id: str,
    verdict: Verdict,
    *,
    app: str | None = None,
    size: int | None = None,
) -> dict[str, Any]:
    return {
        **_event(command, policy),
        "service": service_id,
        "app": app,
        "bytes": size,
        "level": verdict.level,
        "action": verdict.action,
        "sent_to": sent_to(verdict),
        "enforcement": policy.enforcement,
        "would": would(verdict),
        "reason": verdict.reason,
        "risk_index": None if verdict.risk_index is None else round(verdict.risk_index, 4),
        "findings": dict(sorted(verdict.counts.items())),
        "guardrails": list(verdict.guardrails),
        "replaced": len(verdict.placeholders),
    }


def answer_event(
    policy: AiPolicy,
    call_id: str,
    status: int | None,
    outcome: str,
    removed: dict[str, int],
    tokens: dict[str, int] | None = None,
) -> dict[str, Any]:
    return {
        **_event("ai answer", policy),
        "call": call_id,
        "http_status": status,
        "outcome": outcome,
        "removed": dict(sorted(removed.items())),
        "tokens": tokens,  # as the service counted them; None if it did not say
    }


def log_event(policy: AiPolicy, totals: dict[str, int], exit_code: int) -> dict[str, Any]:
    return {**_event("ai audit", policy), "totals": totals, "exit_code": exit_code}


def write(event: dict[str, Any]) -> None:
    """Raises ``OSError`` or ``RuntimeError`` when the event cannot be written."""
    audit.append(event, audit.default_log_path())
