"""Findings for package names that imitate a popular package.

The name is compared with a dated list of popular names in the same ecosystem (the
``data/popular_*.txt`` files) using the optimal string alignment form of Damerau-Levenshtein
distance, which counts swapped neighbours as one edit. Short names have too many legitimate
one-edit neighbours, so distance 1 is only reported against names of 4+ characters and distance 2
against names of 7+. A name on the list itself is never reported. A similar name is a reason to
look, not proof: real, unrelated packages also have similar names.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from functools import cache
from importlib import resources

from ...ecosystems.pypi.spec import canonical_name
from ...models import Ecosystem, Evidence, PluginFinding, Severity
from ..base import AnalysisContext, SkipPlugin, make_finding

# A name imitates one that is popular in its own ecosystem, so each has its own list. The plugin
# covers exactly the ecosystems that have one.
_POPULAR_LISTS: Mapping[Ecosystem, str] = {
    "npm": "data/popular_npm.txt",
    "pypi": "data/popular_pypi.txt",
}
_SEPARATORS_RE = re.compile(r"[-_.]")
_MIN_LENGTH_DISTANCE_1 = 4
_MIN_LENGTH_DISTANCE_2 = 7


@cache
def popular_names(ecosystem: Ecosystem) -> tuple[str, ...]:
    text = resources.files("boomstack").joinpath(_POPULAR_LISTS[ecosystem]).read_text("utf-8")
    return tuple(
        line.strip() for line in text.splitlines() if line.strip() and not line.startswith("#")
    )


def osa_distance(a: str, b: str, limit: int) -> int:
    """Optimal string alignment distance, or ``limit + 1`` once it is certain to exceed limit."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    previous2: list[int] = []
    previous = list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        current = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            current[j] = min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                current[j] = min(current[j], previous2[j - 2] + 1)
        if min(current) > limit:
            return limit + 1
        previous2, previous = previous, current
    return previous[len(b)]


def find_lookalike(name: str, names: Iterable[str]) -> tuple[int, str] | None:
    """The popular name that ``name`` can be mistaken for, and how many edits they are apart.

    No edits means that they differ only in separators. ``names`` starts with the most popular, so
    ties go to the better-known name.
    """
    names = tuple(names)
    if name in names:
        return None
    squashed = _SEPARATORS_RE.sub("", name)
    for popular in names:
        if _SEPARATORS_RE.sub("", popular) == squashed:
            return 0, popular
    best: tuple[int, str] | None = None
    for popular in names:
        distance = osa_distance(name, popular, 2)
        if distance == 1 and len(popular) >= _MIN_LENGTH_DISTANCE_1:
            return 1, popular
        if distance == 2 and len(popular) >= _MIN_LENGTH_DISTANCE_2 and best is None:
            best = (2, popular)
    return best


class TyposquatPlugin:
    id = "typosquat"
    version = "0.1.0"
    mandatory = False
    ecosystems = frozenset(_POPULAR_LISTS)
    summary = "Package names one or two edits away from a popular package"

    def __init__(self, names: Sequence[str] | None = None) -> None:
        self._names = tuple(names) if names is not None else None

    def analyse(self, context: AnalysisContext) -> Iterable[PluginFinding]:
        name = context.identity.name.lower()
        if context.identity.ecosystem == "pypi":
            name = canonical_name(name)
        if name == "unknown":
            raise SkipPlugin("the package has no valid name to compare")
        names = self._names
        if names is None:
            names = popular_names(context.identity.ecosystem)
        found = find_lookalike(name, names)
        if found is None:
            return
        distance, popular = found
        if distance == 0:
            yield make_finding(
                self,
                "name.separator_swap",
                Severity.HIGH,
                0.8,
                [Evidence("metadata", "name", f"{context.identity.name} vs {popular}")],
                f"The name differs from the popular package {popular!r} only in separators.",
            )
            return
        severity, confidence = (Severity.HIGH, 0.9) if distance == 1 else (Severity.MEDIUM, 0.7)
        edits = "one edit" if distance == 1 else "two edits"
        yield make_finding(
            self,
            "name.edit_distance",
            severity,
            confidence,
            [
                Evidence(
                    "metadata",
                    "name",
                    f"{context.identity.name} vs {popular} (distance {distance})",
                )
            ],
            f"The name is {edits} away from the popular package {popular!r}.",
        )
