"""What npm writes down about a tree of packages, made by hand: no npm and no network."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from boomstack.acquisition.integrity import compute_sri
from boomstack.ecosystems.npm.spec import parse_spec
from boomstack.installers.node_project import Platform
from boomstack.installers.npm import Npm
from boomstack.installers.npm_plan import NpmPlan, read_plan
from boomstack.installers.npm_resolve import ResolvedTree
from boomstack.installers.plan import PlannedPackage
from boomstack.tree import PackageScan

from .npm_registry import write_project

REGISTRY = "https://registry.example"
RECORD = Path("node_modules", ".package-lock.json")


def entry(name: str, version: str = "1.0.0", /, **fields: Any) -> dict[str, Any]:
    """As npm writes it for a package from the registry."""
    return {
        "version": version,
        "resolved": f"{REGISTRY}/{name}/-/{name.rpartition('/')[2]}-{version}.tgz",
        "integrity": compute_sri(f"{name}@{version}".encode()),
        **fields,
    }


def read(
    packages: dict[str, Any],
    project: Path = Path("nowhere"),
    spec: str = "app-lib",
    platform: Platform | None = Platform("win32", "x64"),  # noqa: B008 - it cannot be changed
) -> NpmPlan:
    """The plan if npm answers with ``app-lib`` and ``packages``."""
    packages = {"": {}, "node_modules/app-lib": entry("app-lib"), **packages}
    npm = Npm(Path("npm"), "11.0.0", "prefix", "cache", platform)
    tree = ResolvedTree({}, b"{}", "package-lock.json", b"{}", packages, npm)
    return read_plan(tree, parse_spec(spec), project, registry=REGISTRY)


def scanned(package: PlannedPackage, files: Mapping[str, str], **changes: Any) -> PackageScan:
    """What a scan says that read the planned file."""
    found = {
        "name": package.name,
        "version": package.version,
        "integrity": package.integrity,
        "integrity_verified": True,
    }
    return PackageScan(package, {"package": found | changes}, files)


def scans_of(plan: NpmPlan) -> list[PackageScan]:
    """What scans say that read the files which ``install_as_npm`` puts in place."""
    found = []
    for package in plan.install.packages:
        places = [place for place in plan.places if plan.places[place] == package]
        names = {place.rpartition("node_modules/")[2] for place in places}
        [content] = {json.dumps({"name": name, "version": package.version}) for name in names}
        files = {"package.json": hashlib.sha256(content.encode()).hexdigest()}
        found.append(scanned(package, files))
    return found


def labels(plan: NpmPlan) -> list[str]:
    return [f"{package.name}@{package.version}" for package in plan.install.packages]


def put(project: Path, packages: dict[str, Any]) -> None:
    """Make a project in which npm installed ``packages``."""
    for place, found in packages.items():
        name = found.get("name", place.rpartition("node_modules/")[2])
        write_project(project / place, {"name": name, "version": found.get("version")})
    recorded = {"lockfileVersion": 3, "packages": packages}
    (project / RECORD).write_text(json.dumps(recorded))


def replace(project: Path, place: str, version: str) -> None:
    """Put a new folder there as npm does it: the old one is only deleted after that."""
    folder = project / place
    if folder.exists():
        folder.rename(project.parent / f"old-{len(list(project.parent.iterdir()))}")
    write_project(folder, {"name": place.rpartition("node_modules/")[2], "version": version})


def install_as_npm(
    project: Path,
    plan: NpmPlan,
    change: Callable[[Path, dict[str, Any]], object] = lambda project, record: None,
) -> None:
    """Do what npm would do for ``plan``, but ``change`` has a part in it."""
    for place, package in plan.places.items():
        replace(project, place, package.version)
    record = {place: found for place, found in plan.tree.packages.items() if place}
    change(project, record)
    (project / RECORD).write_text(json.dumps({"packages": record}))
