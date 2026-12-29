"""Which AI service a host belongs to, and names that only imitate one."""

from __future__ import annotations

import re
import tomllib
from collections.abc import Iterable
from dataclasses import dataclass
from functools import cache
from importlib import resources
from typing import Literal

from ..plugins.builtin.typosquat import osa_distance

Format = Literal["openai", "anthropic"]

# Names distinctive enough that a site called almost the same is worth a warning. Common words
# and first names (claude, gemini, mistral) are left out.
_BRANDS = ("openai", "chatgpt", "anthropic", "deepseek", "openrouter", "huggingface", "perplexity")
_SECOND_LEVEL = frozenset({"ac", "co", "com", "edu", "gov", "net", "org"})


@dataclass(frozen=True, slots=True)
class Service:
    id: str
    name: str
    hosts: tuple[str, ...]
    api: str = ""  # base address calls are forwarded to; empty if the gateway cannot
    format: Format | None = None
    model: str = ""  # what a rerouted call asks for, whose app named a model of another service

    def covers(self, host: str) -> bool:
        return any(_host_re(pattern).fullmatch(host) for pattern in self.hosts)


@cache
def _host_re(pattern: str) -> re.Pattern[str]:
    text = re.escape(pattern.lower()).replace(r"\*", "[a-z0-9.-]*")
    return re.compile(rf"(?:[a-z0-9_-]+\.)*{text}")


@cache
def known_services() -> tuple[Service, ...]:
    text = resources.files("boomstack").joinpath("shadow_ai/services.toml").read_text("utf-8")
    return tuple(
        Service(s["id"], s["name"], tuple(s["hosts"]), s.get("api", ""), s.get("format"))
        for s in tomllib.loads(text)["service"]
    )


def find_service(host: str, services: Iterable[Service]) -> Service | None:
    host = host.lower().rstrip(".")
    return next((s for s in services if s.covers(host)), None)


def imitates(host: str, services: Iterable[Service] | None = None) -> str | None:
    """The AI service name that ``host`` can be mistaken for, or None.

    Two disguises are recognised: a real address with more after it (api.openai.com.example.net),
    and a site name one edit away from a well-known one, or with words added to it (0penai.com,
    openai-login.com). It is a reason to look, not proof.
    """
    services = tuple(services or known_services())
    host = host.lower().rstrip(".")
    if find_service(host, services):
        return None
    for service in services:
        for real in service.hosts:
            if "*" not in real and (f".{real}." in f".{host}"):
                return real
    labels = host.split(".")
    if len(labels) < 2:
        return None
    index = -3 if len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL else -2
    site = labels[index]
    for brand in _BRANDS:
        if site == brand or brand in site.split("-") or osa_distance(site, brand, 1) == 1:
            return brand
    return None
