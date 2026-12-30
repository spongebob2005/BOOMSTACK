"""Read an npm tarball in memory: its inventory, its root folder and its package.json."""

from __future__ import annotations

from ..config import Limits
from ..deadline import NO_DEADLINE, Deadline
from ..models import ArchiveContents, PluginFinding, Severity
from ..untrusted import parse_json
from .archive import TEXT_EXTENSIONS, Layout, finding, take_inventory
from .tar_entries import TarEntries


def normalise_name(name: str) -> str:
    """The path of an entry, with the parts dropped that change nothing about where it lands.

    "package//a.js" and "package/./a.js" are installed as "package/a.js". The first part always
    stays: npm drops it whatever it is, so "./package.json" is installed as "package.json" and
    "./package/a.js" as "package/a.js" inside the package folder. A backslash separates folders on
    Windows.
    """
    first, *rest = name.replace("\\", "/").split("/")
    return "/".join([first, *(part for part in rest if part not in ("", "."))])


def _is_root_manifest(name: str) -> bool:
    return name.count("/") == 1 and name.endswith("/package.json")


_NPM_TARBALL = Layout(
    installer="npm",
    archive="tarball",
    format="gzipped tar archive",
    normalise=normalise_name,
    is_manifest=_is_root_manifest,
    text=TEXT_EXTENSIONS | {".gyp", ".gypi"},  # node-gyp runs the commands in these
    kept=frozenset({".ts", ".tsx", ".mts", ".cts", ".jsx"}),  # Bun runs them, and Node does not
)


def read_archive(data: bytes, limits: Limits, deadline: Deadline = NO_DEADLINE) -> ArchiveContents:
    """Inventory a gzipped tarball and decode the text the analysers need.

    An archive without a readable package.json at its root is incomplete, like one that could not
    be read to its end.
    """
    inventory = take_inventory(TarEntries(data, limits, deadline), _NPM_TARBALL, len(data), limits)
    findings, roots = inventory.findings, inventory.roots
    root = roots.most_common(1)[0][0] if roots else ""
    if len(roots) > 1:
        findings.append(
            finding(
                "archive.multiple_roots",
                Severity.LOW,
                "archive",
                "Entries sit under more than one top-level folder.",
                ", ".join(sorted(roots)[:5]),
            )
        )

    files = tuple(inventory.files)
    contents = ArchiveContents(root, files)
    manifest_findings = _check_manifest(contents)
    if inventory.out_of_time and contents.get(f"{root}/package.json") is None:
        manifest_findings = []  # it may be in the part that was not read
    findings.extend(manifest_findings)
    complete = inventory.complete and not manifest_findings
    return ArchiveContents(root, files, tuple(findings), complete)


def _check_manifest(contents: ArchiveContents) -> list[PluginFinding]:
    path = f"{contents.root}/package.json"
    manifest = contents.get(path)
    if manifest is None:
        return [
            finding(
                "manifest.missing",
                Severity.HIGH,
                path,
                "The archive has no package.json at its root.",
            )
        ]
    try:
        parsed = parse_json(manifest.text or "")
    except ValueError:
        parsed = None
    if not isinstance(parsed, dict):
        return [
            finding(
                "manifest.invalid",
                Severity.HIGH,
                path,
                "package.json is not a readable JSON object.",
            )
        ]
    return []
