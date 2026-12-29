"""Take the inventory of a package archive in memory, the same way for every archive format.

Nothing from the package touches the filesystem, so path traversal, Windows reserved names, long
paths and permission bits cannot affect the host. A format has a reader that hands over one entry
after the other; each is checked against the caps (entry count, declared total size, compression
ratio) before its data is read, so an archive that only claims to be huge is rejected without
decompressing it.

Hostile or unusual entries become findings rather than errors. A gap in what was read (a cap or
the deadline reached, an unreadable archive) makes the inventory incomplete: an unread part of a
package must never look like a clean one.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, field, replace
from pathlib import PurePosixPath
from typing import Protocol

from ..config import Limits
from ..deadline import OutOfTime
from ..models import ArchiveEntryKind, ArchiveFile, Evidence, PluginFinding, Severity
from .integrity import ACQUISITION_PLUGIN_ID, ACQUISITION_VERSION

MB = 1024 * 1024

JS_EXTENSIONS = frozenset({".js", ".cjs", ".mjs"})
# Other text the analysers read: manifests and the shell or batch files install hooks may run.
TEXT_EXTENSIONS = JS_EXTENSIONS | {".json", ".sh", ".bash", ".ps1", ".cmd", ".bat", ".py"}
BINARY_EXTENSIONS = frozenset({".node", ".exe", ".dll", ".so", ".dylib"})
_BINARY_MAGIC = (
    b"\x7fELF",  # Linux and most Unix executables
    b"MZ",  # Windows PE
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",  # Mach-O variants and fat binaries
)

# No JavaScript source can start like this. "MZ" is not here, because it is a valid name.
_NEVER_CODE_MAGIC = (*(m for m in _BINARY_MAGIC if m != b"MZ"), b"\0asm")

# Highly compressible text packages are common, so the ratio cap only applies once the declared
# size is large enough to matter for memory.
_RATIO_CHECK_FLOOR_BYTES = 10 * MB
_DRIVE_RE = re.compile(r"^[A-Za-z]:")
# The alias Windows gives a long name: PACKAG~1.JSO can open package.json.
_SHORT_NAME_RE = re.compile(r"[^.]{1,6}~[0-9]{1,6}(?:\.[^.]{0,3})?")
# Windows drops dots and spaces at the end of a name, and takes "a.py::$DATA" for "a.py".
_DROPPED_END_RE = re.compile(r"[. ](?:/|\Z)")
# The longest path Linux takes; Windows and macOS allow less.
_MAX_PATH = 4096
_MAX_EVIDENCE = 5


class UnreadableArchive(Exception):
    """The data is not an archive of the expected format, or it is damaged or cut short."""


class ArchiveTooLarge(Exception):
    """The archive expands to more than its entries account for."""


@dataclass(frozen=True, slots=True)
class ArchiveEntry:
    name: str  # as the archive has it
    kind: ArchiveEntryKind
    size: int  # as declared
    read: Callable[[int], bytes]  # the first bytes of its data; only until the next entry
    link_target: str = ""


class ArchiveReader(Protocol):
    """The entries of an archive, in order.

    Iterating raises ``UnreadableArchive``, ``ArchiveTooLarge`` or ``OutOfTime``. After that, or
    after the last entry, ``doubts`` says why an installer could read the archive differently.
    """

    doubts: list[str]

    def __iter__(self) -> Iterator[ArchiveEntry]: ...


@dataclass(frozen=True, slots=True)
class Layout:
    """What an installer expects of an archive, and what the findings call the two."""

    installer: str
    archive: str  # "tarball"
    format: str  # "gzipped tar archive"
    normalise: Callable[[str], str]  # the path of an entry, from its name
    is_manifest: Callable[[str], bool]  # whether a path decides what the installer does
    code: frozenset[str] = JS_EXTENSIONS  # read at any size, and counted
    text: frozenset[str] = TEXT_EXTENSIONS  # read up to the size limit for a file; includes code
    binary: frozenset[str] = BINARY_EXTENSIONS
    # Kept undecoded at any size: code, but not for everything that runs the package.
    kept: frozenset[str] = frozenset()
    # Where a path ends up once installed, if not under its own name.
    destination: Callable[[str], str] = str
    # npm creates no links, and it writes the names in an archive the same way on every system.
    # pip creates links, and leaves it to the system what a name means.
    creates_links: bool = False
    literal_names: bool = True


@dataclass(slots=True)
class Inventory:
    files: list[ArchiveFile] = field(default_factory=list)
    findings: list[PluginFinding] = field(default_factory=list)
    # The first part of every path, an entry whose data could not be read included.
    roots: Counter[str] = field(default_factory=Counter)
    complete: bool = True
    out_of_time: bool = False
    ended: bool = False  # every entry was seen, and all of them together are within the limits


@dataclass(slots=True)
class _Budget:
    """How much text may still be read; analysis caps apply across the whole archive."""

    max_code_files: int
    max_text_bytes: int
    code_files: int = 0
    text_bytes: int = 0
    manifest_bytes: int = 0
    kept_bytes: int = 0  # of files kept undecoded
    exhausted: bool = False


def finding(
    signal: str, severity: Severity, location: str, explanation: str, excerpt: str = ""
) -> PluginFinding:
    return PluginFinding(
        plugin_id=ACQUISITION_PLUGIN_ID,
        plugin_version=ACQUISITION_VERSION,
        status="finding",
        signal_id=signal,
        severity=severity,
        confidence=1.0,
        evidence=(Evidence("file", location, excerpt),),
        explanation=explanation,
    )


def not_well_formed(layout: Layout, doubts: Iterable[str]) -> PluginFinding:
    return finding(
        "archive.invalid",
        Severity.HIGH,
        "archive",
        f"The archive is not well formed, so what {layout.installer} would install may "
        "differ from what was read.",
        "; ".join(doubts),
    )


def is_unsafe_path(name: str) -> bool:
    # npm drops a drive that follows the first folder, so "package/C:/a.js" would replace "a.js".
    inside = name.partition("/")[2]
    return (
        not name
        or "\x00" in name
        or name.startswith("/")
        or bool(_DRIVE_RE.match(name) or _DRIVE_RE.match(inside))
        or ".." in name.split("/")
    )


def _path_doubt(raw: str, name: str, layout: Layout) -> str:
    """Why the entry could end up as another file than ``name`` says, or ""."""
    if name != raw.replace("\\", "/"):
        return "an entry has a path with empty or '.' parts"
    aliased = "~" in name and any(_SHORT_NAME_RE.fullmatch(part) for part in name.split("/"))
    if not layout.literal_names:
        if len(name) > _MAX_PATH:
            return "an entry has a path that is too long to install"
        if "\\" in raw:
            return "an entry has a backslash in its path, which only Windows takes for '/'"
        aliased = aliased or bool(_DROPPED_END_RE.search(name)) or (":" in name and "$" in name)
    return "an entry has a name that Windows can take for another file" if aliased else ""


class _Links:
    """The links an installer has created so far, as later entries can change files through them."""

    def __init__(self, layout: Layout) -> None:
        self._layout = layout
        self._paths: set[str] = set()

    def doubt(self, entry: ArchiveEntry, name: str, repeated: bool) -> str:
        """Why the entry could change or stand for another file than ``name`` says, or ""."""
        if not self._layout.creates_links or len(name) > _MAX_PATH:
            return ""
        path = name.casefold()
        above = path if self._paths else ""
        while above and above not in self._paths:
            above = above.rpartition("/")[0]
        if above:
            return "an entry is written through a link"
        if entry.kind in ("symlink", "hardlink"):
            self._paths.add(path)
            if repeated:
                return "a link takes the place of another entry"
            if self._layout.is_manifest(name):
                return "a link stands in for a file that controls the installation"
        return ""


def _looks_binary(head: bytes, suffix: str, layout: Layout) -> bool:
    return suffix in layout.binary or head.startswith(_BINARY_MAGIC)


def take_inventory(
    reader: ArchiveReader, layout: Layout, compressed_size: int, limits: Limits
) -> Inventory:
    """List what the archive holds and decode the text the analysers need."""
    inventory = Inventory()
    problem: PluginFinding | None = None
    budget = _Budget(limits.max_code_files, limits.max_code_total_mb * MB)
    doubts: dict[str, None] = {}
    try:
        _read_entries(reader, layout, compressed_size, limits, inventory, budget, doubts)
    except OutOfTime:
        inventory.out_of_time = True
        problem = finding(
            "analysis.out_of_time",
            Severity.INFO,  # as for analysis.truncated below
            "archive",
            "The time limit for the scan was reached before the whole archive was read.",
        )
    except ArchiveTooLarge as exc:
        problem = finding(
            "archive.limit_exceeded", Severity.HIGH, "archive", f"Reading stopped: {exc}."
        )
    except UnreadableArchive as exc:
        problem = finding(
            "archive.invalid",
            Severity.HIGH,
            "archive",
            f"The file is not a readable {layout.format}, or it ends early.",
            str(exc),
        )
    if problem:
        inventory.findings.append(problem)
        inventory.complete = False

    binaries = [f.path for f in inventory.files if f.is_binary and not _is_text(f, layout)]
    if binaries:
        inventory.findings.append(_binaries(binaries))

    if reader.doubts or doubts:
        inventory.findings.append(not_well_formed(layout, [*reader.doubts, *doubts]))
        inventory.complete = False

    if budget.exhausted:
        inventory.findings.append(
            finding(
                "analysis.truncated",
                # Not read is not the same as risky: the incomplete scan is what the policy
                # acts on (an unknown band), so this signal itself adds no risk.
                Severity.INFO,
                "archive",
                "Not every file was read: the analysis size or file-count limit was reached.",
            )
        )
        inventory.complete = False
    return inventory


def _read_entries(
    reader: ArchiveReader,
    layout: Layout,
    compressed_size: int,
    limits: Limits,
    inventory: Inventory,
    budget: _Budget,
    doubts: dict[str, None],
) -> None:
    findings = inventory.findings
    max_file = limits.max_file_mb * MB
    declared_total = 0
    seen: dict[str, str] = {}
    links = _Links(layout)

    for count, entry in enumerate(reader, start=1):
        name = layout.normalise(entry.name)
        declared_total += max(entry.size, 0)
        cap = _cap_exceeded(count, declared_total, compressed_size, limits)
        if cap:
            findings.append(
                finding("archive.limit_exceeded", Severity.HIGH, name, f"Reading stopped: {cap}.")
            )
            inventory.complete = False
            return

        if is_unsafe_path(name):
            findings.append(
                finding(
                    "archive.path_traversal",
                    Severity.CRITICAL,
                    "archive",
                    "An entry would be written outside the package folder.",
                    repr(entry.name),
                )
            )
            continue  # never read its content

        inventory.roots[name.partition("/")[0]] += 1
        destination = layout.destination(name).casefold()
        repeated = destination in seen
        earlier = seen.setdefault(destination, name)
        if entry.kind == "dir":
            inventory.files.append(ArchiveFile(name, 0, "dir"))
            continue
        for doubt in (_path_doubt(entry.name, name, layout), links.doubt(entry, name, repeated)):
            if doubt:
                doubts[doubt] = None
        if repeated:
            findings.append(_duplicate(name, earlier))

        if entry.kind == "file":
            file = _read_file(entry, name, max_file, budget, layout)
        else:
            file = ArchiveFile(name, 0, entry.kind, link_target=entry.link_target)
        inventory.files.append(file)
        if remark := _remark(entry, file, layout):
            findings.append(remark)
    inventory.ended = True


def _remark(entry: ArchiveEntry, file: ArchiveFile, layout: Layout) -> PluginFinding | None:
    """The finding for an entry that is unusual for what it is."""
    if entry.kind in ("symlink", "hardlink"):
        severity = Severity.MEDIUM
        explanation = (
            f"The package contains a {entry.kind}; {layout.installer} does not need links in a "
            f"{layout.archive}."
        )
        if layout.creates_links:
            severity = Severity.INFO  # common where the archive is made from a source folder
            explanation = f"The package contains a {entry.kind}, which {layout.installer} creates."
        return finding("archive.link", severity, file.path, explanation, f"-> {entry.link_target}")
    if entry.kind == "special":
        return finding(
            "archive.special_file",
            Severity.HIGH,
            file.path,
            "The package contains a device or pipe entry.",
        )
    if file.is_binary and _is_text(file, layout):
        return finding(
            "archive.disguised_binary",
            Severity.MEDIUM,
            file.path,
            "A file with a script or text extension starts with the bytes of a compiled "
            "executable.",
        )
    return None


def _is_text(file: ArchiveFile, layout: Layout) -> bool:
    return PurePosixPath(file.path).suffix.lower() in layout.text


def _binaries(paths: Sequence[str]) -> PluginFinding:
    """One finding for all of them: a package can ship hundreds, which would bury the others."""
    explanation = "The package ships a compiled binary, which cannot be analysed."
    if len(paths) > 1:
        explanation = f"The package ships {len(paths)} compiled binaries, which cannot be analysed."
    first = finding("archive.binary_file", Severity.INFO, paths[0], explanation)
    evidence = tuple(Evidence("file", path) for path in paths[:_MAX_EVIDENCE])
    return replace(first, evidence=evidence)


def _duplicate(name: str, earlier: str) -> PluginFinding:
    # Tar extraction normally lets a later copy overwrite an earlier one, so a reviewer and the
    # installer could see different files. Both are kept.
    explanation = (
        "The same path appears twice; the copy installed may differ from the one a reviewer "
        "reads first."
    )
    if name.casefold() != earlier.casefold():
        explanation = "Two entries are installed as the same file, so only one of them is kept."
    elif name != earlier:
        explanation = (
            "Two paths differ only in upper and lower case, so Windows and macOS keep only one "
            "of the files."
        )
    return finding(
        "archive.duplicate_entry",
        Severity.MEDIUM,
        name,
        explanation,
        "" if name == earlier else f"also {earlier}",
    )


def _cap_exceeded(members: int, declared: int, compressed: int, limits: Limits) -> str:
    if members > limits.max_members:
        return f"more than {limits.max_members} entries"
    if declared > limits.max_declared_total_mb * MB:
        return f"declared size over {limits.max_declared_total_mb} MB"
    if declared > _RATIO_CHECK_FLOOR_BYTES and declared > limits.max_compression_ratio * max(
        compressed, 1
    ):
        return f"compression ratio over {limits.max_compression_ratio}x"
    return ""


def _decode(raw: bytes) -> tuple[str, bool]:
    """The text of a file, and whether it still shows every byte."""
    try:
        return raw.decode("utf-8"), True
    except UnicodeDecodeError:
        return raw.decode("utf-8", "replace"), False


def _read_file(
    entry: ArchiveEntry, name: str, max_file: int, budget: _Budget, layout: Layout
) -> ArchiveFile:
    suffix = PurePosixPath(name).suffix.lower()
    is_code = suffix in layout.code
    # Files without an extension are read too when small: package bins ("bin/setup") and
    # require('./payload') run them, so they are code as much as any .js file.
    wanted = (suffix in layout.text or suffix == "") and (is_code or entry.size <= max_file)
    # A manifest decides what runs at install time, so it is always read (up to the per-file
    # cap), however much of the analysis budget large packages have used up. An archive can still
    # repeat it, so all copies together have a budget of their own.
    if layout.is_manifest(name) and entry.size <= max_file:
        budget.manifest_bytes += entry.size
        if budget.manifest_bytes > budget.max_text_bytes:
            budget.exhausted = True
            return ArchiveFile(name, entry.size, "file")
        raw = entry.read(entry.size)
        text, exact = _decode(raw)
        return ArchiveFile(
            name,
            entry.size,
            "file",
            is_binary=_looks_binary(raw[:4], suffix, layout),
            text=text,
            data=None if exact else raw,
        )
    if wanted and not budget.exhausted:
        code_files = budget.code_files + (1 if is_code else 0)
        if (
            code_files > budget.max_code_files
            or budget.text_bytes + entry.size > budget.max_text_bytes
        ):
            budget.exhausted = True
        else:
            raw = entry.read(entry.size)
            budget.code_files = code_files
            budget.text_bytes += len(raw)
            # Oversized code keeps its text: the analysers fall back to a regex pass for it. A file
            # with a text extension and executable magic bytes keeps its text too, because node or
            # a shell would still run it as text; dropping it would let a payload hide behind two
            # bytes. An extensionless executable is a real binary and has no text.
            is_binary = _looks_binary(raw[:4], suffix, layout)
            keep_text = not is_binary or suffix in layout.text
            may_be_code = not raw.startswith(_NEVER_CODE_MAGIC)
            text, exact = _decode(raw) if keep_text else (None, False)
            return ArchiveFile(
                name,
                entry.size,
                "file",
                is_binary=is_binary,
                text=text,
                data=raw if not exact and (keep_text or may_be_code) else None,
                may_be_code=may_be_code,
            )

    keep = not wanted and (entry.size <= max_file or suffix in layout.kept)
    keep = keep and budget.kept_bytes + entry.size <= budget.max_text_bytes
    raw = entry.read(entry.size if keep else 4)
    # Node loads ".node" files, in this spelling only, as native libraries.
    may_be_code = not (raw.startswith(_NEVER_CODE_MAGIC) or name.endswith(".node"))
    keep = keep and may_be_code
    budget.kept_bytes += len(raw) if keep else 0
    return ArchiveFile(
        name,
        entry.size,
        "file",
        is_binary=_looks_binary(raw[:4], suffix, layout),
        data=raw if keep else None,
        may_be_code=may_be_code,
    )
