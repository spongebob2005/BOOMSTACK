"""What an install would put in place, worked out by the package manager before anything is."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

_MAX_NAMED = 3


@dataclass(frozen=True, slots=True)
class PlannedPackage:
    """One file that would be installed. Only a file with this integrity may be."""

    name: str  # canonical
    version: str
    file_name: str
    url: str
    integrity: str  # SRI form
    requested: bool  # named by the person, not only needed by another package


@dataclass(frozen=True, slots=True)
class InstallPlan:
    packages: tuple[PlannedPackage, ...]
    # Installed before, and used as they are: the install does not change them, and nobody scanned
    # them now. What they need in turn is not listed.
    kept: tuple[str, ...]
    installer: str  # "pip 26.3"
    # Packages of npm for other systems: they are in the lockfile, but not installed on this one.
    elsewhere: tuple[str, ...] = ()  # "name@version"
    # Folders of the project that take the place of a package: a workspace, or one that a manifest
    # or the lockfile names.
    own: tuple[str, ...] = ()

    @property
    def requested(self) -> PlannedPackage | None:
        """None if the package itself was installed before."""
        return next((package for package in self.packages if package.requested), None)


def named(names: Sequence[str]) -> str:
    """The first few of them, for a sentence."""
    rest = len(names) - _MAX_NAMED
    return ", ".join(names[:_MAX_NAMED]) + (f" and {rest} more" if rest > 0 else "")
