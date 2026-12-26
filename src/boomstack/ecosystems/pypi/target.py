"""The Python installation that a file is chosen for.

One version of a project usually has many files, built for different systems and Python versions.
Which one gets installed, and so which one must be scanned, depends on the Python that runs pip.
"""

from __future__ import annotations

import platform
import sys
import sysconfig
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from types import MappingProxyType

from packaging.specifiers import SpecifierSet
from packaging.tags import Tag, sys_tags
from packaging.version import Version


@dataclass(frozen=True, slots=True)
class PythonTarget:
    label: str  # "CPython 3.12.2 on win-amd64"
    version: Version  # without a pre-release part, which pip leaves out as well
    ranks: Mapping[Tag, int]  # the wheel tags it supports; 0 is the best match

    @classmethod
    def of(
        cls, label: str, version: tuple[int, int, int], supported: Iterable[Tag]
    ) -> PythonTarget:
        """``supported`` lists the tags in order of preference, the best first."""
        ranks = {tag: rank for rank, tag in enumerate(supported)}
        return cls(label, Version(".".join(map(str, version))), MappingProxyType(ranks))

    @staticmethod
    def describe(implementation: str, version: str, platform: str) -> str:
        return f"{implementation} {version} on {platform}"

    @classmethod
    def running(cls) -> PythonTarget:
        """The Python that runs BoomStack."""
        label = cls.describe(
            platform.python_implementation(), platform.python_version(), sysconfig.get_platform()
        )
        return cls.of(label, sys.version_info[:3], sys_tags())

    def rank(self, tags: Iterable[Tag]) -> int | None:
        """How well a wheel fits, lower is better; None if it does not run here."""
        return min((self.ranks[tag] for tag in tags if tag in self.ranks), default=None)

    def satisfies(self, requires_python: str | None) -> bool:
        if requires_python is None:
            return True
        try:
            return self.version in SpecifierSet(requires_python)
        except ValueError:
            return True  # pip installs the file when it cannot read the requirement
