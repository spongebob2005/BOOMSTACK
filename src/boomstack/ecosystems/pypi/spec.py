"""PyPI project names and versions, and when two spellings mean the same one.

PyPI treats ``Typing_Extensions`` and ``typing-extensions`` as one project, and PEP 440 treats
``1.0``, ``1.0.0`` and ``v1.0`` as one version. Anything that compares names or versions must
compare the canonical forms, or a rule about one spelling would miss the others.
"""

from __future__ import annotations

import re

from packaging.utils import canonicalize_version
from packaging.version import Version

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
