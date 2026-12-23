"""How a policy names a package: ``[ecosystem:]name[@version]``.

The same name can belong to unrelated packages in two ecosystems: ``requests`` exists on npm and
on PyPI. A reference therefore always means one ecosystem. Without a prefix it is npm, which is
what policies written before the prefix existed meant; a PyPI project is ``pypi:requests``.

Two package managers that share an ecosystem share its references: ``express`` covers the package
whether npm or Bun would install it.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass

from ..models import Ecosystem, PackageIdentity
from .npm import spec as npm
from .pypi import spec as pypi

DEFAULT_ECOSYSTEM: Ecosystem = "npm"


@dataclass(frozen=True, slots=True)
class _Naming:
    is_valid_name: Callable[[str], bool]
    is_exact_version: Callable[[str], bool]
    canonical_name: Callable[[str], str]
    canonical_version: Callable[[str], str]


_NAMING: Mapping[Ecosystem, _Naming] = {
    # npm names are case-sensitive and a published version has one spelling.
    "npm": _Naming(npm.is_valid_name, npm.is_exact_version, str, str),
    "pypi": _Naming(
        pypi.is_valid_name, pypi.is_exact_version, pypi.canonical_name, pypi.canonical_version
    ),
}


@dataclass(frozen=True, slots=True)
class PackageReference:
    ecosystem: Ecosystem
    name: str
    version: str | None = None  # None means every version

    def matches(self, identity: PackageIdentity) -> bool:
        if identity.ecosystem != self.ecosystem:
            return False
        naming = _NAMING[self.ecosystem]
        if naming.canonical_name(identity.name) != naming.canonical_name(self.name):
            return False
        return self.version is None or (
            naming.canonical_version(identity.version) == naming.canonical_version(self.version)
        )


def parse_reference(text: str) -> PackageReference:
    """Parse a reference; raises ``ValueError`` saying which part is wrong."""
    prefix, separator, rest = text.partition(":")
    if not separator:
        ecosystem, rest = DEFAULT_ECOSYSTEM, text
    elif prefix in _NAMING:
        ecosystem = prefix
    else:
        known = " or ".join(f"'{name}:'" for name in _NAMING)
        raise ValueError(f"unknown ecosystem {prefix!r}, expected {known}")

    # A leading "@" belongs to an npm scope, not to a version.
    at = rest.rfind("@")
    name, version = (rest[:at], rest[at + 1 :]) if at > 0 else (rest, None)
    naming = _NAMING[ecosystem]
    note = "" if separator else " (a name without a prefix is an npm package)"
    if not naming.is_valid_name(name):
        raise ValueError(f"{name!r} is not a valid {ecosystem} name{note}")
    if version is not None and not naming.is_exact_version(version):
        raise ValueError(f"{version!r} is not an exact {ecosystem} version{note}")
    return PackageReference(ecosystem, name, version)
