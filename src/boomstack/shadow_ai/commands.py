"""The ``boomstack ai`` commands: ``serve``, ``check`` and ``audit``."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import click

from ..report import (
    EXIT_ALLOWED,
    EXIT_BLOCKED,
    EXIT_INTERNAL_ERROR,
    EXIT_USAGE_ERROR,
    terminal_safe,
)
from ..report import EXIT_WARN_NOT_CONFIRMED as EXIT_ATTENTION
from ..untrusted import parse_json
from . import events
from .gateway import DEFAULT_PORT, Gateway
from .guard import Verdict, check_call
from .logs import LogReport, read_log
from .policy import AiPolicy, AiPolicyError, load_ai_policy
from .services import Service

CHECK_SCHEMA = "boomstack.ai-check/v1"
LOG_SCHEMA = "boomstack.ai-log-report/v1"
_LIMITS = (
    "Patterns miss personal data without a fixed shape, such as names. The thresholds are "
    "placeholders that have not been calibrated."
)
_SHOWN_ROWS = 40


def _fail(code: int, message: str) -> None:
    click.echo(f"boomstack: {terminal_safe(message)}", err=True)
    raise SystemExit(code)


def _policy(path: Path | None) -> AiPolicy:
    try:
        return load_ai_policy(path)
    except AiPolicyError as exc:
        _fail(EXIT_USAGE_ERROR, str(exc))
        raise  # not reached


def _record(event: dict[str, Any]) -> bool:
    try:
        events.write(event)
    except (OSError, RuntimeError) as exc:
        click.echo(f"boomstack: could not write the audit event ({type(exc).__name__})", err=True)
        return False
    return True


def _policy_option(command):
    return click.option(
        "--policy",
        "policy_path",
        type=click.Path(dir_okay=False, path_type=Path),
        help="AI policy file to use instead of the built-in one.",
    )(command)


@click.group()
def ai():
    """Guard calls to AI services, and find those nobody approved."""


@ai.command("serve")
@click.option("--port", type=click.IntRange(0, 65535), default=DEFAULT_PORT, show_default=True)
@_policy_option
def serve(port, policy_path):
    """Run the local gateway that checks AI calls before they leave this machine."""
    policy = _policy(policy_path)
    try:
        gateway = Gateway(policy, port, log=lambda line: click.echo(terminal_safe(line)))
    except OSError as exc:
        _fail(EXIT_USAGE_ERROR, f"cannot listen on port {port}: {exc.strerror}")
    base = f"http://127.0.0.1:{gateway.port}"
    click.echo(f"BOOM STACK AI gateway on {base} (policy {terminal_safe(policy.version)})")
    click.echo("Set the base URL of your app to:")
    for service in policy.services:
        if service.format is None:
            continue
        # The OpenAI SDKs expect /v1 in the base URL, the Anthropic SDKs add it themselves.
        address = f"{base}/{service.id}" + ("/v1" if service.format == "openai" else "")
        if refusal := policy.refusal(service):
            state = f"refused: {refusal[1]}"
        elif service.id in policy.approved:
            state = "approved"
        else:
            state = "not approved" + (", always guarded" if policy.enforcement == "block" else "")
        click.echo(f"  {terminal_safe(service.name):<28} {address:<44} {state}")
    enforced = policy.enforcement == "block"
    for name, level in policy.levels.items():
        if level.reroute:
            line = f"{name} calls go to: {', '.join(level.reroute)}"
            click.echo(line if enforced else f"Once enforced, {line}")
    if not enforced:
        how = " with a warning" if policy.enforcement == "warn" else ""
        click.echo(
            f"Nothing is enforced yet (stage {policy.enforcement}): calls are sent on "
            f"unchanged{how}, and the audit log says what would be done to them."
        )
    click.echo("Only apps that use these addresses are covered. Press Ctrl+C to stop.")
    try:
        gateway.serve_forever()
    except KeyboardInterrupt:
        click.echo("Stopped.")
    finally:
        gateway.server_close()


@ai.command("check")
@click.argument("request_file", type=click.File("rb"))
@click.option("--service", "service_id", default="openai", show_default=True)
@click.option("--json", "as_json", is_flag=True, help="Print the result as JSON.")
@_policy_option
def check(request_file, service_id, as_json, policy_path):
    """Show what the gateway would do with a call, without sending it.

    REQUEST_FILE holds the JSON body of a call, or just the text of a prompt; "-" reads it from
    the standard input. Exit codes: 0 forwarded as it is, 3 guarded or rerouted (or would be, once
    the policy is enforced), 4 blocked.
    """
    policy = _policy(policy_path)
    service = policy.service(service_id)
    if service is None or service.format is None:
        usable = ", ".join(s.id for s in policy.services if s.format)
        _fail(EXIT_USAGE_ERROR, f"no service {service_id!r}; the gateway knows: {usable}")
    limit = policy.limits.max_request_mb * 1024 * 1024
    raw = request_file.read(limit + 1)
    if len(raw) > limit:
        _fail(EXIT_USAGE_ERROR, f"the call is larger than {policy.limits.max_request_mb} MB")
    try:
        body = parse_json(raw)
    except ValueError:
        body = None
    if not isinstance(body, dict):
        text = raw.decode("utf-8", "replace")
        body = {"messages": [{"role": "user", "content": text}]}
    verdict = check_call(body, service, policy)
    recorded = _record(events.call_event("ai check", policy, service.id, verdict))
    if as_json:
        click.echo(json.dumps(_check_document(service, policy, verdict), indent=2))
    else:
        _print_check(service, policy, verdict)
    if not recorded:
        raise SystemExit(EXIT_INTERNAL_ERROR)
    if verdict.action == "block":
        raise SystemExit(EXIT_BLOCKED)
    changed = verdict.guardrails or verdict.intended or verdict.action == "reroute"
    raise SystemExit(EXIT_ATTENTION if changed else EXIT_ALLOWED)


def _check_document(service: Service, policy: AiPolicy, verdict: Verdict) -> dict[str, Any]:
    return {
        "schema": CHECK_SCHEMA,
        "service": service.id,
        "policy": {"version": policy.version, "sha256": policy.sha256},
        "level": verdict.level,
        "action": verdict.action,
        "sent_to": events.sent_to(verdict),
        "enforcement": policy.enforcement,
        "would": events.would(verdict),
        "reason": verdict.reason,
        "risk_index": verdict.risk_index,
        "findings": [
            {
                "signal_id": f.signal_id,
                "severity": f.severity,
                "confidence": f.confidence,
                "count": verdict.counts.get(f.signal_id or "", 0),
                "explanation": f.explanation,
                "locations": [e.location for e in f.evidence],
            }
            for f in verdict.findings
        ],
        "guardrails": list(verdict.guardrails),
        "replaced": len(verdict.placeholders),
        "guarded_call": verdict.body,
        "limitations": [_LIMITS],
    }


def _print_check(service: Service, policy: AiPolicy, verdict: Verdict) -> None:
    safe = terminal_safe
    state = "approved" if service.id in policy.approved else "not approved"
    version = safe(policy.version)
    click.echo(f"BOOM STACK ai check: {safe(service.name)} ({state}, policy {version})")
    index = "" if verdict.risk_index is None else f"   risk {verdict.risk_index:.2f} of 1"
    click.echo(f"Level:      {(verdict.level or 'not rated').upper()}{index}")
    click.echo(f"Action:     {verdict.action.upper()}: {safe(verdict.reason)}")
    if verdict.guardrails:
        click.echo(f"Guardrails: {', '.join(verdict.guardrails)}")
    if verdict.intended:
        click.echo(f"Enforced:   would be {safe(verdict.intended.describe())}")
    click.echo(f"\nFindings: {len(verdict.findings)}")
    for item in verdict.findings:
        count = verdict.counts.get(item.signal_id or "", 0)
        click.echo(f"  {(item.severity or '').upper():<8} {item.signal_id} x{count}")
        click.echo(f"           {safe(item.explanation)}")
    if verdict.body is not None:
        rerouted = verdict.action == "reroute" and verdict.service
        click.echo(f"\nWhat {rerouted.id if rerouted else 'the service'} would receive:")
        for line in json.dumps(verdict.body, indent=2, ensure_ascii=False).splitlines():
            click.echo(f"  {safe(line)}")
    click.echo(f"\n{_LIMITS}")


@ai.command("audit")
@click.argument("logfile", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--json", "as_json", is_flag=True, help="Print the result as JSON.")
@_policy_option
def audit_log(logfile, as_json, policy_path):
    """List the AI services in a proxy, DNS or web server log.

    Exit codes: 0 only approved services or none, 3 services that are not approved, 4 services
    the policy blocks or addresses that imitate an AI service.
    """
    policy = _policy(policy_path)
    try:
        with logfile.open(encoding="utf-8", errors="replace") as lines:
            report = read_log(lines, policy)
    except OSError as exc:
        _fail(EXIT_USAGE_ERROR, f"cannot read {logfile}: {exc.strerror}")
    totals = report.totals()
    code = EXIT_ALLOWED
    if totals["not approved"]:
        code = EXIT_ATTENTION
    if totals["blocked"] or totals["look-alike"]:
        code = EXIT_BLOCKED
    recorded = _record(events.log_event(policy, totals, code))
    if as_json:
        document = {
            "schema": LOG_SCHEMA,
            "policy": {"version": policy.version, "sha256": policy.sha256},
            "totals": totals,
            "more_rows": report.more_rows,
            "rows": [
                {
                    "status": r.status,
                    "service": r.service,
                    "host": r.host,
                    "client": r.client or None,
                    "requests": r.requests,
                }
                for r in report.sorted_rows()
            ],
        }
        click.echo(json.dumps(document, indent=2))
    else:
        _print_log(logfile, policy, report, totals)
    raise SystemExit(code if recorded else EXIT_INTERNAL_ERROR)


def _print_log(logfile: Path, policy: AiPolicy, report: LogReport, totals: dict[str, int]) -> None:
    safe = terminal_safe
    click.echo(
        f"BOOM STACK ai audit: {safe(str(logfile))} "
        f"({report.lines} lines, policy {safe(policy.version)})"
    )
    rows = report.sorted_rows()
    if not rows:
        click.echo("No AI service from the built-in list or the policy appears in this log.")
    else:
        click.echo(f"\n{'STATUS':<13} {'REQUESTS':>8}  {'CLIENT':<16} {'HOST':<38} SERVICE")
    for row in rows[:_SHOWN_ROWS]:
        click.echo(
            f"{row.status:<13} {row.requests:>8}  {safe(row.client or '-'):<16} "
            f"{safe(row.host):<38} {safe(row.service)}"
        )
    if len(rows) > _SHOWN_ROWS:
        click.echo(f"... and {len(rows) - _SHOWN_ROWS} more; --json lists them all")
    if report.more_rows:
        click.echo("The log names more hosts and clients than are counted here.")
    if totals["not approved"]:
        click.echo("\nTo guard these calls, point the apps at the gateway: boomstack ai serve")
    click.echo("\nOnly services on the list are recognised, and only what this log recorded.")
