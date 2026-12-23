"""Read an npm tarball in memory, without extracting anything to disk.

Nothing from the package touches the filesystem, so path traversal, Windows reserved names, long
paths and permission bits cannot affect the host. The archive is read as a stream; for each member
the header is checked against the caps (member count, declared total size, compression ratio)
before its data is read, so an archive that only claims to be huge is rejected without
decompressing it. ``tar_entries`` finds the entries and limits what their headers can expand to.

Hostile or unusual entries become findings rather than errors. A gap in what was read (a cap or
the deadline reached, an unreadable archive, a missing manifest) sets ``complete = False``: an
unread part of a package must never look like a clean one.
"""

from __future__ import annotations

import re
import tarfile
from collections import Counter
from dataclasses import dataclass
from pathlib import PurePosixPath

from ..config import Limits
from ..deadline import NO_DEADLINE, Deadline, OutOfTime
from ..models import ArchiveContents, ArchiveFile, Evidence, PluginFinding, Severity
from ..untrusted import parse_json
from .integrity import ACQUISITION_PLUGIN_ID, ACQUISITION_VERSION
from .tar_entries import MB, ArchiveTooLarge, TarEntries, UnreadableArchive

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

# Highly compressible text packages are common, so the ratio cap only applies once the declared
# size is large enough to matter for memory.
_RATIO_CHECK_FLOOR_BYTES = 10 * MB
_DRIVE_RE = re.compile(r"^[A-Za-z]:")


@dataclass(slots=True)
class _Budget:
    """How much text may still be read; analysis caps apply across the whole archive."""

    max_js_files: int
    max_text_bytes: int
    js_files: int = 0
    text_bytes: int = 0
    exhausted: bool = False


def _finding(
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


def normalise_name(name: str) -> str:
    """Use forward slashes and drop leading "./", as npm does when it extracts on Windows."""
    normalised = name.replace("\\", "/")
    while normalised.startswith("./"):
        normalised = normalised[2:]
    return normalised


def is_unsafe_path(name: str) -> bool:
    return (
        not name
        or "\x00" in name
        or name.startswith("/")
        or bool(_DRIVE_RE.match(name))
        or ".." in name.split("/")
    )


def _looks_binary(head: bytes, suffix: str) -> bool:
    return suffix in BINARY_EXTENSIONS or head.startswith(_BINARY_MAGIC)


def read_archive(data: bytes, limits: Limits, deadline: Deadline = NO_DEADLINE) -> ArchiveContents:
    """Inventory a gzipped tarball and decode the text the analysers need."""
    findings: list[PluginFinding] = []
    files: list[ArchiveFile] = []
    complete = True
    out_of_time = False
    budget = _Budget(limits.max_js_files, limits.max_js_total_mb * MB)
    declared_total = 0
    members = 0
    roots: Counter[str] = Counter()
    seen: set[str] = set()

    max_file = limits.max_file_mb * MB

    entries = TarEntries(data, limits, deadline)
    try:
        for member in entries:
            members += 1
            declared_total += max(member.size, 0)
            cap = _cap_exceeded(members, declared_total, len(data), limits)
            if cap:
                findings.append(
                    _finding(
                        "archive.limit_exceeded",
                        Severity.HIGH,
                        normalise_name(member.name),
                        f"Reading stopped: {cap}.",
                    )
                )
                complete = False
                break

            name = normalise_name(member.name)
            if is_unsafe_path(name):
                findings.append(
                    _finding(
                        "archive.path_traversal",
                        Severity.CRITICAL,
                        "archive",
                        "An entry would be written outside the package folder.",
                        repr(member.name),
                    )
                )
                continue  # never read its content

            root = name.split("/", 1)[0] if "/" in name else name
            roots[root] += 1
            if name in seen and not member.isdir():
                # Tar extraction normally lets a later copy overwrite an earlier one, so a
                # reviewer and the installer could see different files. Both are kept.
                findings.append(
                    _finding(
                        "archive.duplicate_entry",
                        Severity.MEDIUM,
                        name,
                        "The same path appears twice; the copy installed may differ from "
                        "the one a reviewer reads first.",
                    )
                )
            seen.add(name)

            if member.isdir():
                files.append(ArchiveFile(name, 0, "dir"))
            elif member.issym() or member.islnk():
                kind = "symlink" if member.issym() else "hardlink"
                files.append(ArchiveFile(name, 0, kind))
                findings.append(
                    _finding(
                        "archive.link",
                        Severity.MEDIUM,
                        name,
                        f"The package contains a {kind}; npm does not need links in a tarball.",
                        f"-> {member.linkname}",
                    )
                )
            elif member.isfile():
                entry = _read_file(entries, member, name, max_file, budget)
                files.append(entry)
                if entry.is_binary and PurePosixPath(name).suffix.lower() in TEXT_EXTENSIONS:
                    findings.append(
                        _finding(
                            "archive.disguised_binary",
                            Severity.MEDIUM,
                            name,
                            "A file with a script or text extension starts with the bytes of "
                            "a compiled executable.",
                        )
                    )
                elif entry.is_binary:
                    findings.append(
                        _finding(
                            "archive.binary_file",
                            Severity.INFO,
                            name,
                            "The package ships a compiled binary, which cannot be analysed.",
                        )
                    )
            else:
                files.append(ArchiveFile(name, 0, "special"))
                findings.append(
                    _finding(
                        "archive.special_file",
                        Severity.HIGH,
                        name,
                        "The package contains a device or pipe entry.",
                    )
                )
    except OutOfTime:
        out_of_time = True
        findings.append(
            _finding(
                "analysis.out_of_time",
                Severity.INFO,  # as for analysis.truncated below
                "archive",
                "The time limit for the scan was reached before the whole archive was read.",
            )
        )
        complete = False
    except ArchiveTooLarge as exc:
        findings.append(
            _finding("archive.limit_exceeded", Severity.HIGH, "archive", f"Reading stopped: {exc}.")
        )
        complete = False
    except UnreadableArchive as exc:
        findings.append(
            _finding(
                "archive.invalid",
                Severity.HIGH,
                "archive",
                "The file is not a readable gzipped tar archive, or it ends early.",
                str(exc),
            )
        )
        complete = False
    if entries.doubts:
        findings.append(
            _finding(
                "archive.invalid",
                Severity.HIGH,
                "archive",
                "The archive is not well formed, so what npm would install may differ from what "
                "was read.",
                "; ".join(entries.doubts),
            )
        )
        complete = False

    if budget.exhausted:
        findings.append(
            _finding(
                "analysis.truncated",
                # Not read is not the same as risky: the incomplete scan is what the policy
                # acts on (an unknown band), so this signal itself adds no risk.
                Severity.INFO,
                "archive",
                "Not every file was read: the analysis size or file-count limit was reached.",
            )
        )
        complete = False

    root = roots.most_common(1)[0][0] if roots else ""
    if len(roots) > 1:
        findings.append(
            _finding(
                "archive.multiple_roots",
                Severity.LOW,
                "archive",
                "Entries sit under more than one top-level folder.",
                ", ".join(sorted(roots)[:5]),
            )
        )

    contents = ArchiveContents(root=root, files=tuple(files), findings=(), complete=complete)
    manifest_findings = _check_manifest(contents)
    if out_of_time and contents.get(f"{root}/package.json") is None:
        manifest_findings = []  # it may be in the part that was not read
    findings.extend(manifest_findings)
    if manifest_findings:
        complete = False
    return ArchiveContents(root, tuple(files), tuple(findings), complete)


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


def _read_file(
    entries: TarEntries,
    member: tarfile.TarInfo,
    name: str,
    max_file: int,
    budget: _Budget,
) -> ArchiveFile:
    suffix = PurePosixPath(name).suffix.lower()
    is_js = suffix in JS_EXTENSIONS
    # Files without an extension are read too when small: package bins ("bin/setup") and
    # require('./payload') run them, so they are code as much as any .js file.
    wanted = (suffix in TEXT_EXTENSIONS or suffix == "") and (is_js or member.size <= max_file)
    # The root manifest decides what runs at install time, so it is always read (up to the
    # per-file cap), however much of the analysis budget large packages have used up.
    is_root_manifest = name.count("/") == 1 and name.endswith("/package.json")
    if is_root_manifest and member.size <= max_file:
        raw = entries.read(member, member.size)
        return ArchiveFile(
            name,
            member.size,
            "file",
            is_binary=_looks_binary(raw[:4], suffix),
            text=raw.decode("utf-8", "replace"),
        )
    if wanted and not budget.exhausted:
        js_count = budget.js_files + (1 if is_js else 0)
        if (
            js_count > budget.max_js_files
            or budget.text_bytes + member.size > budget.max_text_bytes
        ):
            budget.exhausted = True
        else:
            raw = entries.read(member, member.size)
            budget.js_files = js_count
            budget.text_bytes += len(raw)
            # Oversized JS keeps its text: the analysers fall back to a regex pass for it. A file
            # with a text extension and executable magic bytes keeps its text too, because node or
            # a shell would still run it as text; dropping it would let a payload hide behind two
            # bytes. An extensionless executable is a real binary and has no text.
            is_binary = _looks_binary(raw[:4], suffix)
            keep_text = not is_binary or suffix in TEXT_EXTENSIONS
            return ArchiveFile(
                name,
                member.size,
                "file",
                is_binary=is_binary,
                text=raw.decode("utf-8", "replace") if keep_text else None,
            )

    head = entries.read(member, 4)
    return ArchiveFile(name, member.size, "file", is_binary=_looks_binary(head, suffix))


def _check_manifest(contents: ArchiveContents) -> list[PluginFinding]:
    path = f"{contents.root}/package.json"
    manifest = contents.get(path)
    if manifest is None:
        return [
            _finding(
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
            _finding(
                "manifest.invalid",
                Severity.HIGH,
                path,
                "package.json is not a readable JSON object.",
            )
        ]
    return []
