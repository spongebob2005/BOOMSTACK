"""PyPI project names and versions, and when two spellings mean the same one.

PyPI treats ``Typing_Extensions`` and ``typing-extensions`` as one project, and PEP 440 treats
``1.0``, ``1.0.0`` and ``v1.0`` as one version. Anything that compares names or versions must
compare the canonical forms, or a rule about one spelling would miss the others.

A spec is written as for pip: ``requests`` or ``requests==2.34.2``. Version ranges are refused, as
for npm: the user names an exact version or gets the one pip would pick on its own.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_version
from packaging.version import Version

from ..errors import SpecError

MAX_NAME_LENGTH = 200
# Far longer than any real version. The number parts have no limit of their own, and Python
# refuses to convert very long ones.
MAX_VERSION_LENGTH = 128

# \Z rather than $, which would also accept a trailing newline.
_NAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?\Z")
# PEP 440 parsing ignores surrounding spaces; a version in a report or a policy has none.
_VERSION_CHARS_RE = re.compile(r"^[A-Za-z0-9.!+_-]+\Z")


class PypiNameError(ValueError):
    """The name is not a valid PyPI project name."""


@dataclass(frozen=True, slots=True)
class ProjectSpec:
    name: str  # canonical
    version: str | None  # None: the version pip would pick

    def __str__(self) -> str:
        return self.name if self.version is None else f"{self.name}=={self.version}"


def is_valid_name(name: str) -> bool:
    return len(name) <= MAX_NAME_LENGTH and bool(_NAME_RE.match(name))


def is_exact_version(version: str) -> bool:
    """True for one PEP 440 version; False for a range, a wildcard or a word such as "latest"."""
    if len(version) > MAX_VERSION_LENGTH or not _VERSION_CHARS_RE.match(version):
        return False
    try:
        Version(version)
    except ValueError:
        return False
    return True


def canonical_name(name: str) -> str:
    """The PEP 503 form. Never raises, so it can also be used on names nobody has checked."""
    return re.sub(r"[-_.]+", "-", name).lower()


def canonical_version(version: str) -> str:
    """One spelling for equal versions; anything that is not a version is returned unchanged."""
    return canonicalize_version(Version(version)) if is_exact_version(version) else version


def normalise(name: str) -> str:
    """The form PyPI serves without a redirect; raises ``PypiNameError`` for an invalid name."""
    if not is_valid_name(name):
        raise PypiNameError(f"not a valid PyPI project name: {name!r}")
    return canonical_name(name)


def parse_spec(text: str) -> ProjectSpec:
    """Parse ``name`` or ``name==version``; raises ``SpecError`` for anything else pip accepts."""
    # Only spaces are trimmed, so a line break is refused wherever it stands.
    spec = text.strip(" ")
    if not spec:
        raise SpecError("empty package spec", "invalid")
    if not spec.isprintable():
        raise SpecError(f"line break or control character in package spec: {spec!r}", "invalid")
    try:
        requirement = Requirement(spec)
    except InvalidRequirement as exc:
        raise SpecError(
            f"not a PyPI project name, with or without ==version: {spec!r}", "invalid"
        ) from exc

    name = requirement.name
    if not is_valid_name(name):
        raise SpecError(f"not a valid PyPI project name: {name!r}", "invalid")
    if requirement.url is not None:
        if is_exact_version(requirement.url):  # npm's way to write it
            raise SpecError(
                f"write the version of a PyPI project as {name}=={requirement.url}", "invalid"
            )
        raise SpecError(f"only projects on PyPI can be scanned by name: {spec!r}", "unsupported")
    if requirement.extras:
        raise SpecError(
            f"extras only add other packages, which are not scanned: give {name} without them",
            "unsupported",
        )
    if requirement.marker is not None:
        raise SpecError(f"environment markers are not supported: {spec!r}", "unsupported")

    clauses = list(requirement.specifier)
    if not clauses:
        return ProjectSpec(canonical_name(name), None)
    if len(clauses) == 1 and clauses[0].operator == "==" and is_exact_version(clauses[0].version):
        return ProjectSpec(canonical_name(name), clauses[0].version)
    raise SpecError(
        f"version ranges are not resolved: {spec!r}. Give an exact version (for example "
        f"{name}==1.2.3) or only the name",
        "range",
    )
