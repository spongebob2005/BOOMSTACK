"""Find AI services in network logs, to see use that does not go through the gateway.

Any text log with host names works. For dnsmasq and Squid's own format the client is read too; in
a log of JSON objects it is taken from the usual fields. Elsewhere only the host is reported,
because guessing which address is the client could accuse the wrong person.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any

from ..untrusted import parse_json
from .policy import AiPolicy
from .services import find_service, imitates

_MAX_LINE = 64 * 1024
_MAX_ROWS = 10_000
_HOST_RE = re.compile(
    r"(?<![A-Za-z0-9_.@-])(?:[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.){1,10}"
    r"[A-Za-z][A-Za-z0-9-]{1,30}(?![A-Za-z0-9_-])"
)
_DNSMASQ_RE = re.compile(r"\bdnsmasq(?:\[\d+\])?: (?:\d+ \S+ )?(\S+) (\S+)(?: from (\S+))?")
_SQUID_RE = re.compile(
    r"^\s*\d+\.\d+\s+\d+\s+(\S+)\s+[A-Z_]+/\d+\s+\d+\s+[A-Z]+\s+(?:[a-z]+://)?([^\s/:]+)"
)
_CLIENT_FIELDS = ("client_ip", "client", "clientip", "src_ip", "source_ip", "src", "remote_addr")
STATUSES = ("blocked", "look-alike", "not approved", "approved")


@dataclass(slots=True)
class Row:
    host: str
    client: str  # empty if the log does not say
    service: str
    status: str
    requests: int = 0


@dataclass(slots=True)
class LogReport:
    lines: int = 0
    too_long: int = 0
    rows: dict[tuple[str, str], Row] = field(default_factory=dict)
    more_rows: bool = False  # the log names more pairs of host and client than are listed

    def sorted_rows(self) -> list[Row]:
        return sorted(
            self.rows.values(),
            key=lambda r: (STATUSES.index(r.status), -r.requests, r.host, r.client),
        )

    def totals(self) -> dict[str, int]:
        counts = dict.fromkeys(STATUSES, 0)
        for row in self.rows.values():
            counts[row.status] += row.requests
        return {"lines": self.lines, "lines_too_long": self.too_long, **counts}


def read_log(lines: Iterable[str], policy: AiPolicy) -> LogReport:
    report = LogReport()

    @lru_cache(maxsize=50_000)
    def classify(host: str) -> tuple[str, str] | None:
        service = find_service(host, policy.services)
        name = service.name if service else "-"
        if policy.blocks_host(host):
            return name, "blocked"
        if service:
            return name, "approved" if service.id in policy.approved else "not approved"
        real = imitates(host)
        return (f"imitates {real}", "look-alike") if real else None

    for line in lines:
        report.lines += 1
        if len(line) > _MAX_LINE:
            report.too_long += 1
            line = line[:_MAX_LINE]
        client, hosts = _read_line(line)
        for host in dict.fromkeys(h.lower().rstrip(".") for h in hosts):
            if (known := classify(host)) is None:
                continue
            key = (host, client)
            if key not in report.rows:
                if len(report.rows) >= _MAX_ROWS:
                    report.more_rows = True
                    continue
                report.rows[key] = Row(host, client, *known)
            report.rows[key].requests += 1
    return report


def _read_line(line: str) -> tuple[str, list[str]]:
    if found := _DNSMASQ_RE.search(line):
        # The lines after a query repeat its name for each step of the answer.
        kind, host, client = found.groups()
        return (client or "", [host]) if kind.startswith("query") else ("", [])
    if found := _SQUID_RE.match(line):
        return found[1], [found[2]]
    if line.lstrip().startswith("{"):
        try:
            document = parse_json(line)
        except ValueError:
            document = None
        if isinstance(document, dict):
            client = next(
                (document[f] for f in _CLIENT_FIELDS if isinstance(document.get(f), str)), ""
            )
            return client[:100], [h for text in _strings(document) for h in _HOST_RE.findall(text)]
    return "", _HOST_RE.findall(line)


def _strings(node: Any) -> list[str]:
    if isinstance(node, str):
        return [node]
    if isinstance(node, dict):
        node = list(node.values())
    return [text for item in node for text in _strings(item)] if isinstance(node, list) else []
