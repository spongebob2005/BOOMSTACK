"""Load the AI policy: which services are approved, and what happens at each risk level.

Validation is strict, as for the package policy: an unknown key, a misspelt guardrail or an
unknown service is an error that says where it is. A policy that silently protects less because
of a typo would be a security hole. For the same reason a higher level can never be weaker than
a lower one: rerouting to a local AI is stronger than guardrails, and blocking is stronger still.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .services import Service, find_service, imitates, known_services

LEVELS = ("trusted", "suspicious", "threat")
GUARDRAILS = ("redact", "strip_files", "strip_tools", "check_answer")
FORMATS = ("openai", "anthropic")
STAGES = ("log", "warn", "block")
DEFAULT_RESOURCE = "shadow_ai/ai_policy.toml"

_ID_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,40}")
_HOST_RE = re.compile(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)*")
_API_PATH_RE = re.compile(r"[A-Za-z0-9._~/-]*")
_REQUIRED = ("version", "approved", "blocked", "levels", "limits")
_LIMITS = ("max_request_mb", "max_answer_mb", "connect_timeout_s", "read_timeout_s")


class AiPolicyError(ValueError):
    """The AI policy is invalid; the message says where."""


@dataclass(frozen=True, slots=True)
class Level:
    guardrails: tuple[str, ...]
    block: bool = False
    reroute: tuple[str, ...] = ()  # local services that get the call instead, one per format


@dataclass(frozen=True, slots=True)
class AiLimits:
    max_request_mb: int
    max_answer_mb: int
    connect_timeout_s: int
    read_timeout_s: int


@dataclass(frozen=True, slots=True)
class AiPolicy:
    version: str
    approved: frozenset[str]
    blocked: frozenset[str]
    levels: Mapping[str, Level]
    limits: AiLimits
    services: tuple[Service, ...]  # the policy's own first, so they win over the built-in list
    sha256: str
    source: str
    enforcement: str = "block"  # one of STAGES: how far the levels are put into effect

    def service(self, service_id: str) -> Service | None:
        return next((s for s in self.services if s.id == service_id), None)

    def blocks_host(self, host: str) -> bool:
        host = host.lower().rstrip(".")
        service = find_service(host, self.services)
        return (service is not None and service.id in self.blocked) or any(
            host == b or host.endswith(f".{b}") for b in self.blocked if "." in b
        )

    def refusal(self, service: Service) -> tuple[str, str] | None:
        """(signal, reason) if no guardrail can make this service acceptable, else None."""
        parts = urlsplit(service.api)
        host = parts.hostname or ""
        if service.id in self.blocked or self.blocks_host(host):
            return "service.blocked", "the policy blocks this service"
        if is_this_machine(host):
            return None
        if parts.scheme != "https":
            return "service.unencrypted", "its address does not use HTTPS"
        if real := imitates(host, known_services()):
            return "service.lookalike", f"its address imitates {real}"
        return None


def is_this_machine(host: str) -> bool:
    """True for a loopback address, which no other machine can be behind."""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def load_ai_policy(path: Path | None = None) -> AiPolicy:
    if path is None:
        raw = resources.files("boomstack").joinpath(DEFAULT_RESOURCE).read_bytes()
        source = f"<package>/{DEFAULT_RESOURCE}"
    else:
        try:
            raw = path.read_bytes()
        except OSError as exc:
            raise AiPolicyError(f"cannot read AI policy {path}: {exc.strerror}") from exc
        source = path.as_posix()
    try:
        data = tomllib.loads(raw.decode("utf-8"))
        return _build(data, hashlib.sha256(raw).hexdigest(), source)
    except (UnicodeDecodeError, tomllib.TOMLDecodeError, AiPolicyError) as exc:
        raise AiPolicyError(f"{source}: {exc}") from exc


def _keys(table: Any, where: str, required: tuple[str, ...], optional: tuple[str, ...] = ()):
    if not isinstance(table, dict):
        raise AiPolicyError(f"{where} must be a table")
    for key in required:
        if key not in table:
            raise AiPolicyError(f"{where} is missing {key!r}")
    for key in table:
        if key not in required and key not in optional:
            raise AiPolicyError(f"unknown key {key!r} in {where}")
    return table


def _strings(value: Any, where: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise AiPolicyError(f"{where} must be a list of strings")
    return tuple(value)


def _build(data: dict[str, Any], sha256: str, source: str) -> AiPolicy:
    _keys(data, "the policy", _REQUIRED, ("service", "enforcement"))
    if not isinstance(data["version"], str) or not data["version"]:
        raise AiPolicyError("version must be a non-empty string")
    # A policy without the key is from before there were stages, when everything was enforced.
    enforcement = data.get("enforcement", "block")
    if enforcement not in STAGES:
        raise AiPolicyError(f"enforcement must be one of {', '.join(STAGES)}")

    own = data.get("service", [])
    if not isinstance(own, list):
        raise AiPolicyError("service must be a list of [[service]] tables")
    added = tuple(_service(table, f"service {i + 1}") for i, table in enumerate(own))
    ids = [s.id for s in (*added, *known_services())]
    for service in added:
        if ids.count(service.id) > 1:
            raise AiPolicyError(f"service id {service.id!r} is used twice")

    approved = _strings(data["approved"], "approved")
    for item in approved:
        if item not in ids:
            raise AiPolicyError(f"approved: unknown service id {item!r}")
    blocked = tuple(item.lower() for item in _strings(data["blocked"], "blocked"))
    for item in blocked:
        if item not in ids and not ("." in item and _HOST_RE.fullmatch(item)):
            raise AiPolicyError(f"blocked: {item!r} is neither a service id nor a host name")
        if item in approved:
            raise AiPolicyError(f"{item!r} is both approved and blocked")

    levels = {
        name: _level(table, f"levels.{name}")
        for name, table in _keys(data["levels"], "levels", LEVELS).items()
    }
    for lower, higher in zip(LEVELS, LEVELS[1:], strict=False):
        if levels[higher].block:
            continue
        if what := _missing(levels[lower], levels[higher]):
            raise AiPolicyError(f"levels.{higher} is weaker than levels.{lower}: no {what}")

    limits = _keys(data["limits"], "limits", _LIMITS)
    for key, value in limits.items():
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise AiPolicyError(f"limits.{key} must be a positive integer")
    policy = AiPolicy(
        version=data["version"],
        approved=frozenset(approved),
        blocked=frozenset(blocked),
        levels=levels,
        limits=AiLimits(**limits),
        services=(*added, *known_services()),
        sha256=sha256,
        source=source,
        enforcement=enforcement,
    )
    for name, level in levels.items():
        _check_reroute(level, policy, f"levels.{name}.reroute")
    return policy


def _missing(lower: Level, higher: Level) -> str:
    """What the lower of two levels does and the higher does not; empty if nothing."""
    if lower.block:
        return "block"
    if higher.reroute and not lower.reroute:
        return ""
    if lower.reroute and not higher.reroute:
        return "reroute"
    return ", ".join(sorted(set(lower.guardrails) - set(higher.guardrails)))


def _check_reroute(level: Level, policy: AiPolicy, where: str) -> None:
    """A rerouted call can be sent on unredacted, so its destination has to be beyond doubt."""
    formats = set()
    for service_id in level.reroute:
        service = policy.service(service_id)
        if service is None:
            raise AiPolicyError(f"{where}: unknown service id {service_id!r}")
        if service_id not in policy.approved:
            raise AiPolicyError(f"{where}: {service_id!r} is not approved")
        host = urlsplit(service.api).hostname or ""
        if find_service(host, known_services()):
            raise AiPolicyError(f"{where}: {service_id!r} is not a local AI")
        if refusal := policy.refusal(service):
            raise AiPolicyError(f"{where}: {service_id!r} cannot be used: {refusal[1]}")
        if not service.model:
            raise AiPolicyError(f"{where}: {service_id!r} needs a model")
        # A local Ollama passes calls for these models on to ollama.com.
        if re.search(r":(?:.*-)?cloud$", service.model, re.IGNORECASE):
            raise AiPolicyError(f"{where}: the model {service.model!r} runs in the cloud")
        if service.format in formats:
            raise AiPolicyError(f"{where} names two services of the {service.format} format")
        formats.add(service.format)


def _level(table: Any, where: str) -> Level:
    _keys(table, where, (), ("guardrails", "block", "reroute"))
    if not table or ("block" in table and len(table) != 1):
        raise AiPolicyError(f"{where} needs either guardrails or block = true, or reroute")
    if "block" in table:
        if table["block"] is not True:
            raise AiPolicyError(f"{where}.block can only be true")
        return Level(guardrails=(), block=True)
    reroute = _strings(table.get("reroute", []), f"{where}.reroute")
    if "reroute" in table and not reroute:
        raise AiPolicyError(f"{where}.reroute names no service")
    guardrails = _strings(table.get("guardrails", []), f"{where}.guardrails")
    for name in guardrails:
        if name not in GUARDRAILS:
            raise AiPolicyError(f"{where}: unknown guardrail {name!r}")
    return Level(guardrails, reroute=reroute)


def _service(table: Any, where: str) -> Service:
    _keys(table, where, ("id", "name", "api", "format"), ("model",))
    if not all(isinstance(value, str) for value in table.values()):
        raise AiPolicyError(f"{where}: every value must be a string")
    if not _ID_RE.fullmatch(table["id"]):
        raise AiPolicyError(f"{where}: id must be lowercase letters, digits and hyphens")
    if table["format"] not in FORMATS:
        raise AiPolicyError(f"{where}: format must be one of {', '.join(FORMATS)}")
    model = table.get("model", "")
    if "model" in table and not re.fullmatch(r"[^\s\x00-\x1f\x7f]{1,200}", model):
        raise AiPolicyError(f"{where}: model must be the name of a model, without spaces")
    api = table["api"].rstrip("/")
    try:
        parts = urlsplit(api)
        host = parts.hostname or ""
        parts.port  # noqa: B018 - raises ValueError for an invalid port
    except ValueError as exc:
        raise AiPolicyError(f"{where}: api is not a valid address") from exc
    if (
        parts.scheme not in ("https", "http")
        or not (_HOST_RE.fullmatch(host) or is_this_machine(host))
        or parts.username is not None
        or parts.query
        or parts.fragment
        or not _API_PATH_RE.fullmatch(parts.path)
    ):
        raise AiPolicyError(f"{where}: api must be a plain https address, got {api!r}")
    return Service(table["id"], table["name"], (host,), api, table["format"], model)
