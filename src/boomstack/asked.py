"""What a person asks a package manager to install, and what depends on which one that is.

The scans of a plan, the report about them and the decision are the same for every package manager.
What differs is here: how packages are named, where their files come from and where they go.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import ClassVar, Protocol

from .acquisition import acquire as npm_packages
from .acquisition import pypi as pypi_projects
from .acquisition.fetch import Fetcher
from .acquisition.pipeline import Acquisition
from .advisories import AdvisoryLookup
from .config import Config
from .deadline import Deadline
from .ecosystems.npm.spec import PackageSpec
from .ecosystems.pypi.index import PYPI
from .ecosystems.pypi.spec import ProjectSpec
from .ecosystems.pypi.target import PythonTarget
from .installers import bun_files
from .installers.conflicts import Files, files_of
from .installers.plan import PlannedPackage
from .models import ArchiveContents, PackageManager


class Asked(Protocol):
    """``str()`` gives it as the person would write it. It is sent to other processes."""

    package_manager: ClassVar[PackageManager]

    @property
    def name(self) -> str: ...

    @property
    def registry(self) -> str: ...

    def spec_of(self, package: PlannedPackage) -> str:
        """How to ask for exactly this package."""
        ...

    def acquire(
        self,
        package: PlannedPackage,
        installer: str,
        config: Config,
        fetcher: Fetcher,
        advisories: AdvisoryLookup | None,
        deadline: Deadline,
    ) -> Acquisition:
        """Download and read the file that ``installer`` put in its plan."""
        ...

    def files_of(self, contents: ArchiveContents) -> Files:
        """Where the files of a package go, if packages share the folder they are put in, or if
        only the files can tell which package is in a folder."""
        ...


@dataclass(frozen=True, slots=True)
class AskedPip:
    package_manager: ClassVar[PackageManager] = "pip"

    spec: ProjectSpec
    python: PythonTarget  # the one to install into

    def __str__(self) -> str:
        return str(self.spec)

    @property
    def name(self) -> str:
        return self.spec.name

    @property
    def registry(self) -> str:
        return PYPI

    def spec_of(self, package: PlannedPackage) -> str:
        return f"{package.name}=={package.version}"

    def acquire(
        self,
        package: PlannedPackage,
        installer: str,
        config: Config,
        fetcher: Fetcher,
        advisories: AdvisoryLookup | None,
        deadline: Deadline,
    ) -> Acquisition:
        asked = self.spec if package.requested else None
        return pypi_projects.acquire_planned(
            package, installer, asked, config, fetcher, self.python, advisories, deadline
        )

    def files_of(self, contents: ArchiveContents) -> Files:
        return files_of(contents)


@dataclass(frozen=True, slots=True)
class AskedNpm:
    package_manager: ClassVar[PackageManager] = "npm"

    spec: PackageSpec
    registry: str

    def __str__(self) -> str:
        return str(self.spec)

    @property
    def name(self) -> str:
        return self.spec.name

    def spec_of(self, package: PlannedPackage) -> str:
        return f"{package.name}@{package.version}"

    def acquire(
        self,
        package: PlannedPackage,
        installer: str,
        config: Config,
        fetcher: Fetcher,
        advisories: AdvisoryLookup | None,
        deadline: Deadline,
    ) -> Acquisition:
        return npm_packages.acquire_planned(
            package, installer, config, fetcher, advisories, deadline, self.package_manager
        )

    def files_of(self, contents: ArchiveContents) -> Files:
        return {}  # every package has a folder of its own, and npm knows which one is in it


@dataclass(frozen=True, slots=True)
class AskedBun(AskedNpm):
    package_manager: ClassVar[PackageManager] = "bun"

    def files_of(self, contents: ArchiveContents) -> Files:
        return bun_files.files_of(contents)
