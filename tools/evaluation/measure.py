"""Rates, error margins and thresholds, from the scores of the scanned packages.

The rules for choosing thresholds were written down before anything was scanned: warn about at most
5 % of the harmless calibration packages and block at most 1 %, and within that catch the most.
"""

from __future__ import annotations

import math
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from typing import Any

from .likeness import groups

MAX_WARNED = 0.05  # of the harmless packages, blocked ones included
MAX_BLOCKED = 0.01
_Z = 1.96  # 95 %

Row = dict[str, Any]


@dataclass(frozen=True, slots=True)
class Thresholds:
    t1: float
    t2: float

    def action(self, row: Row) -> str:
        """The decision of the default policy, for a developer, with these thresholds."""
        if row["score"] >= self.t2:
            return "block"
        return "warn" if row["score"] >= self.t1 or not row["complete"] else "allow"


@dataclass(frozen=True, slots=True)
class Rate:
    """A share of packages, in which copies of one package count as one."""

    share: float
    different: int  # packages that are not copies of each other
    packages: int

    @property
    def interval(self) -> tuple[float, float]:
        """Wilson's 95 % interval."""
        n, p = self.different, self.share
        if n == 0:
            return 0.0, 1.0
        middle = p + _Z**2 / (2 * n)
        spread = _Z * math.sqrt(p * (1 - p) / n + _Z**2 / (4 * n**2))
        scale = 1 + _Z**2 / n
        return max(0.0, (middle - spread) / scale), min(1.0, (middle + spread) / scale)

    def __str__(self) -> str:
        low, high = self.interval
        return f"{self.share:.1%} ({low:.0%}-{high:.0%})" if self.different else "-"


def rate(rows: Sequence[Row], hit: Callable[[Row], bool]) -> Rate:
    """The share of ``rows`` for which ``hit`` is true. Each group of copies has one vote."""
    votes: dict[int, list[bool]] = {}
    for row in rows:
        votes.setdefault(row["group"], []).append(hit(row))
    shares = [sum(v) / len(v) for v in votes.values()]
    return Rate(sum(shares) / len(shares) if shares else 0.0, len(shares), len(rows))


def with_groups(rows: Iterable[Row]) -> list[Row]:
    """Number the groups of copies in each half, and drop the fingerprints they were found with."""
    rows = list(rows)
    done = [row for row in rows if "unusable" in row]
    for split in sorted({row["split"] for row in rows}):
        part = [row for row in rows if row["split"] == split and "unusable" not in row]
        for row, group in zip(part, groups(part), strict=True):
            kept = {k: v for k, v in row.items() if k not in ("sketch", "large")}
            done.append(kept | {"group": group})
    return done


def calibrate(harmless: Sequence[Row]) -> Thresholds:
    """The lowest thresholds, in steps of 0.01, that keep to the limits on ``harmless``.

    Lower thresholds always catch at least as much, so the lowest ones catch the most. Packages
    that could not be scanned completely get a warning whatever the threshold is, and count.
    """

    def lowest(limit: float, start: int, wrong: Callable[[Thresholds, Row], bool]) -> float:
        for step in range(start, 101):
            candidate = Thresholds(step / 100, step / 100)
            if rate(harmless, lambda row, c=candidate: wrong(c, row)).share <= limit:
                return step / 100
        return 1.0

    t1 = lowest(MAX_WARNED, 1, lambda t, row: t.action(row) != "allow")
    t2 = lowest(MAX_BLOCKED, round(t1 * 100), lambda t, row: t.action(row) == "block")
    return Thresholds(t1, t2)
