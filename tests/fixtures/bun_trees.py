"""What Bun would put into a project, made by hand: no Bun and no network."""

from __future__ import annotations

import json
import shutil
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from boomstack.acquisition.unpack import read_archive
from boomstack.config import load_config
from boomstack.ecosystems.npm.spec import parse_spec
from boomstack.installers.bun import Bun
from boomstack.installers.bun_files import files_of
from boomstack.installers.bun_lock import parse_bun_lock
from boomstack.installers.bun_plan import BunPlan, read_plan
from boomstack.installers.bun_resolve import ResolvedTree
from boomstack.installers.node_project import Platform
from boomstack.installers.plan import PlannedPackage
from boomstack.tree import PackageScan

from .build_fixtures import Member, make_tgz
from .bun import REGISTRY, write_lock

LIMITS = load_config(None).limits
Content = Mapping[str, bytes]  # by path


def planned_tree(
    packages: Mapping[str, Any],
    *,
    before: Mapping[str, bytes] | None = None,
    manifest: bytes = b"{}",
    version: str = "1.5.0",
    **fields: Any,
) -> ResolvedTree:
    raw = write_lock(packages, **fields)
    bun = Bun(Path("bun"), version, Platform("linux", "x64"))
    return ResolvedTree(before or {}, manifest, raw, parse_bun_lock(raw), bun)


def plan_for(
    project: Path, packages: Mapping[str, Any], spec: str = "app-lib", **fields: Any
) -> BunPlan:
    tree = planned_tree(packages, **fields)
    return read_plan(tree, parse_spec(spec), project, registry=REGISTRY)


def content_of(name: str, version: str = "1.0.0", more: Content | None = None) -> dict[str, bytes]:
    """The files of a package. No other one has the same."""
    manifest = json.dumps({"name": name, "version": version}).encode()
    main = f"module.exports = '{name} {version}'".encode()
    return {"package.json": manifest, "index.js": main, "logo.png": b"\x89PNG\0", **(more or {})}


def put(folder: Path, content: Content) -> Path:
    for path, data in content.items():
        file = folder / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(data)
    return folder


def put_package(project: Path, place: str, version: str = "1.0.0", name: str = "") -> Path:
    name = name or place.rpartition("node_modules/")[2]
    return put(project / place, content_of(name, version))


def scanned(package: PlannedPackage, content: Content | None = None, **changes: Any) -> PackageScan:
    """What a scan says that read the planned file."""
    content = content_of(package.name, package.version) if content is None else content
    archive = make_tgz([Member(f"package/{path}", data) for path, data in content.items()])
    found = {
        "name": package.name,
        "version": package.version,
        "integrity": package.integrity,
        "integrity_verified": True,
    }
    files = files_of(read_archive(archive, LIMITS))
    return PackageScan(package, {"package": found | changes}, files)


def scans_of(plan: BunPlan, contents: Mapping[str, Content] | None = None) -> list[PackageScan]:
    """``contents`` has the files of packages that are not the usual ones, by name."""
    return [scanned(found, (contents or {}).get(found.name)) for found in plan.install.packages]


def install_as_bun(
    project: Path, plan: BunPlan, contents: Mapping[str, Content] | None = None
) -> None:
    """Do what Bun would do for ``plan``."""
    for place in sorted(plan.places, key=len):
        package = plan.places[place]
        folder = project / place
        if folder.exists():
            shutil.rmtree(folder)
        put(folder, (contents or {}).get(package.name) or content_of(package.name, package.version))
