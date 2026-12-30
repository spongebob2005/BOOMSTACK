"""Check one AI call, decide its level and do what the policy says about that level.

The level comes from the same severity weights and cut-offs as the package gate: findings of one
family count once, families combine as independent evidence. A low index is "trusted", medium and
high are "suspicious" and critical is a "threat".

After the guardrails are applied, the call is checked again. If something sensitive is still in
it, or if any check fails, the call is blocked: what could not be checked is never passed on as
clean.

Until the policy is enforced, a call that was rated is sent on as it came, and the verdict also
carries the one it would have got. That a call is refused for another reason than its level does
not depend on the stage.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

from ..config import RiskSettings, load_config
from ..models import Evidence, PluginFinding, Severity
from ..risk.engine import band_for, contribution
from . import body as bodies
from .detect import PASSWORD, Kind, Match, find_sensitive, is_secret_field, without_overlaps
from .policy import AiPolicy, Level
from .services import Service

LevelName = Literal["trusted", "suspicious", "threat"]
_LEVEL_OF_BAND: Mapping[str, LevelName] = {
    "low": "trusted",
    "medium": "suspicious",
    "high": "suspicious",
    "critical": "threat",
}
PLUGIN_ID = "shadow-ai"
PLUGIN_VERSION = "0.1.0"
BULK = 20  # different personal values in one call; more looks like a list of people
_MAX_LOCATIONS = 5
# Removing one match can bring another to light, for example a second one that overlapped it.
_MAX_PASSES = 4


class CannotGuard(Exception):
    """Guardrails cannot make this call safe; the message says why."""


class Placeholders:
    """The values taken out of one call and the placeholder each one got.

    It lives as long as the call. The same value always gets the same placeholder, so the service
    can still tell that two mentions are the same person.
    """

    def __init__(self) -> None:
        self._token: dict[tuple[str, str], str] = {}
        self._value: dict[str, tuple[Kind, str]] = {}
        self._count: dict[str, int] = {}

    def __len__(self) -> int:
        return len(self._value)

    def issue(self, kind: Kind, value: str) -> str:
        key = (kind.label, value)
        if key not in self._token:
            number = self._count.get(kind.label, 0) + 1
            self._count[kind.label] = number
            token = f"[{kind.label}_{number}]"
            self._token[key] = token
            self._value[token] = (kind, value)
        return self._token[key]

    def lookup(self, token: str) -> tuple[Kind, str] | None:
        return self._value.get(token)


@dataclass(frozen=True, slots=True)
class Verdict:
    level: LevelName | None  # None if the call was refused before it could be rated
    action: Literal["forward", "reroute", "block"]
    reason: str
    findings: tuple[PluginFinding, ...] = ()
    counts: Mapping[str, int] = field(default_factory=dict)  # signal -> number of matches
    risk_index: float | None = None
    guardrails: tuple[str, ...] = ()
    body: dict[str, Any] | None = None  # what may be sent; None when blocked
    placeholders: Placeholders = field(default_factory=Placeholders)
    service: Service | None = None  # who gets the call; None when blocked
    # What an enforced policy would have done, if that is more than sending the call on.
    intended: Verdict | None = None

    def describe(self) -> str:
        """What is done with the call, in words that quote nothing from it."""
        if self.action == "block" or self.service is None:
            return f"blocked: {self.reason}"
        done = f"rerouted to {self.service.id}" if self.action == "reroute" else "forwarded"
        return f"{done} with {', '.join(self.guardrails)}" if self.guardrails else done


def finding(
    signal: str, severity: Severity, confidence: float, explanation: str, paths: list[str]
) -> PluginFinding:
    # Evidence names the place only. An excerpt would copy the secret into the report.
    evidence = tuple(Evidence("metadata", path) for path in paths[:_MAX_LOCATIONS])
    return PluginFinding(
        PLUGIN_ID,
        PLUGIN_VERSION,
        "finding",
        signal,
        severity,
        confidence,
        evidence,
        explanation,
    )


class Finder:
    """Finds what is sensitive in the texts of one call, reading each different text once."""

    def __init__(self) -> None:
        self._known: dict[str, list[Match]] = {}

    def __call__(self, text: str, name: str) -> list[Match]:
        """Matches in ``text``, which is the value of the field ``name``."""
        if text not in self._known:
            self._known[text] = find_sensitive(text)
        matches = self._known[text]
        if name and is_secret_field(name, text):
            return [*matches, Match(PASSWORD, 0, len(text), text, by_context=True)]
        return matches


def inspect(
    body: dict[str, Any], find: Finder
) -> tuple[list[PluginFinding], dict[str, int], dict[str, Kind]]:
    """Findings about a body, the number of matches by signal, and values known by context."""
    paths: dict[Kind, list[str]] = {}
    counts: dict[str, int] = {}
    personal: set[str] = set()
    by_context: dict[str, Kind] = {}

    def visit(text: str, name: str, path: str) -> str:
        for match in find(text, name):
            where = paths.setdefault(match.kind, [])
            if path not in where:
                where.append(path)
            counts[match.kind.signal] = counts.get(match.kind.signal, 0) + 1
            if match.kind.signal.startswith("personal."):
                personal.add(match.value)
            if match.by_context:
                by_context.setdefault(match.value, match.kind)
        return text

    bodies.rewrite(body, visit)
    findings = [
        finding(k.signal, k.severity, k.confidence, f"The call contains: {k.title}.", paths[k])
        for k in paths
    ]
    if len(personal) >= BULK:
        counts["personal.bulk"] = len(personal)
        findings.append(
            finding(
                "personal.bulk",
                Severity.HIGH,
                0.9,
                f"The call contains personal data in bulk: {len(personal)} different values.",
                [],
            )
        )
    if files := bodies.find_files(body):
        counts["content.file"] = len(files)
        findings.append(
            finding(
                "content.file",
                Severity.HIGH,
                0.9,
                "The call carries a file, image or recording, which cannot be checked.",
                files,
            )
        )
    return findings, counts, by_context


def redact(body: dict[str, Any], placeholders: Placeholders, find: Finder) -> dict[str, Any]:
    """Replace everything sensitive by placeholders. Raises ``CannotGuard`` if some remains."""
    for _ in range(_MAX_PASSES):
        _, counts, by_context = inspect(body, find)
        if not _sensitive(counts):
            return body
        # A password is recognised by the words next to it. In the rest of the chat, such as an
        # earlier answer that repeats it, only the value itself can be looked for.
        repeated = [
            (
                by_context[value],
                re.compile(
                    (r"(?<!\w)" if value[0].isalnum() else "")
                    + re.escape(value)
                    + (r"(?!\w)" if value[-1].isalnum() else "")
                ),
            )
            for value in sorted(by_context, key=lambda v: (-len(v), v))
        ]

        def visit(text: str, name: str, path: str, repeated=repeated) -> str:
            matches = [*find(text, name)]
            for kind, pattern in repeated:
                matches += [Match(kind, m.start(), m.end(), m[0]) for m in pattern.finditer(text)]
            pieces, position = [], 0
            for match in without_overlaps(matches):
                pieces += [
                    text[position : match.start],
                    placeholders.issue(match.kind, match.value),
                ]
                position = match.end
            return "".join([*pieces, text[position:]])

        body = bodies.rewrite(body, visit)
    if _sensitive(inspect(body, find)[1]):
        raise CannotGuard("sensitive data was still found after redaction")
    return body


def _sensitive(counts: Mapping[str, int]) -> bool:
    return any(signal.split(".")[0] in ("secret", "personal", "confidential") for signal in counts)


def rate(findings: list[PluginFinding], settings: RiskSettings) -> tuple[LevelName, float]:
    families: dict[str, float] = {}
    for item in findings:
        name = item.family or ""
        families[name] = max(families.get(name, 0.0), contribution(item, settings))
    remaining = 1.0
    for score in families.values():
        remaining *= 1.0 - score
    index = min(1.0, max(0.0, 1.0 - remaining))
    return _LEVEL_OF_BAND[band_for(index, settings, True)], index


def check_call(
    body: dict[str, Any], service: Service, policy: AiPolicy, settings: RiskSettings | None = None
) -> Verdict:
    """Decide about one call. Never raises: a check that fails blocks the call."""
    try:
        return _check(body, service, policy, settings or load_config().risk)
    except Exception as exc:
        # Only the type: a message can quote the call.
        return Verdict(None, "block", f"a check failed ({type(exc).__name__})")


def _check(
    body: dict[str, Any], service: Service, policy: AiPolicy, settings: RiskSettings
) -> Verdict:
    if refusal := policy.refusal(service):
        signal, reason = refusal
        refused = finding(signal, Severity.CRITICAL, 1.0, f"{service.name}: {reason}.", [])
        return Verdict(None, "block", reason, (refused,), {signal: 1})

    if bodies.has_disguised_field(body):
        reason = "a field name differs from a known one only in its letters' case"
        return Verdict(None, "block", reason)

    find = Finder()
    findings, counts, _ = inspect(body, find)
    if service.id not in policy.approved:
        counts["service.unapproved"] = 1
        findings.append(
            finding(
                "service.unapproved",
                Severity.HIGH,
                1.0,
                f"{service.name} is not on the policy's list of approved services.",
                [],
            )
        )
    level, index = rate(findings, settings)
    findings.sort(key=lambda f: (-contribution(f, settings), f.signal_id or ""))
    details = (tuple(findings), counts, index)
    verdict = _enforced(body, service, policy, level, details, find)
    if policy.enforcement == "block" or (verdict.action == "forward" and not verdict.guardrails):
        return verdict
    reason = f"the policy is not enforced yet (stage {policy.enforcement})"
    return Verdict(level, "forward", reason, *details, body=body, service=service, intended=verdict)


def _enforced(
    body: dict[str, Any],
    service: Service,
    policy: AiPolicy,
    level: LevelName,
    details: tuple[tuple[PluginFinding, ...], dict[str, int], float],
    find: Finder,
) -> Verdict:
    rules = policy.levels[level]
    if rules.block:
        return Verdict(level, "block", f"the policy blocks calls of level {level}", *details)
    target, asked = service, body.get("model")
    if rules.reroute:
        local = [
            s for i in rules.reroute if (s := policy.service(i)) and s.format == service.format
        ]
        if not local:
            reason = f"the policy names no local AI for calls of the {service.format} format"
            return Verdict(level, "block", reason, *details)
        target = local[0]
    placeholders = Placeholders()
    try:
        guarded, applied = _apply(body, rules, placeholders, find)
    except CannotGuard as exc:
        return Verdict(level, "block", str(exc), *details)
    if rules.reroute:
        # Also for a call that was going there anyway: a local server can offer cloud models.
        guarded = {**guarded, "model": target.model}
        if target.id != service.id or asked != target.model:
            reason = f"{target.name} answers instead of {service.name}"
            return Verdict(
                level, "reroute", reason, *details, applied, guarded, placeholders, target
            )
    if applied:
        reason = "guardrails were applied"
    else:
        reason = "nothing sensitive was found" if level == "trusted" else "the policy allows it"
    return Verdict(level, "forward", reason, *details, applied, guarded, placeholders, target)


def _apply(
    body: dict[str, Any], rules: Level, placeholders: Placeholders, find: Finder
) -> tuple[dict[str, Any], tuple[str, ...]]:
    # Files and tools first: what they are turned into is text that must be redacted as well.
    if "strip_files" in rules.guardrails:
        body = bodies.strip_files(body)
        if bodies.find_files(body):
            raise CannotGuard("a file is in a place it cannot be removed from")
    if "strip_tools" in rules.guardrails:
        body = bodies.strip_tools(body)
    if "redact" in rules.guardrails:
        body = redact(body, placeholders, find)
    return body, rules.guardrails
