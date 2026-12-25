"""What wheels and source distributions have in common when they are read in memory.

What counts is what pip would write to disk. It leaves it to the system what a name means, so a
name that systems read differently makes the scan incomplete.
"""

from __future__ import annotations

from ...acquisition.archive import (
    BINARY_EXTENSIONS,
    TEXT_EXTENSIONS,
    Inventory,
    Layout,
    finding,
)
from ...models import ArchiveContents, Severity

# Python acts on these files in the folder for modules every time it starts: it runs the lines of a
# ".pth" file that start with "import" and, from version 3.15, the functions a ".start" file names.
STARTUP_EXTENSIONS = (".pth", ".start")
_CODE = frozenset({".py", ".pyw", *STARTUP_EXTENSIONS})


def _normalise(name: str) -> str:
    """The path of an entry, with the parts dropped that change nothing about where it lands.

    Tools that build packages write no such parts, so an archive that has any is reported. An
    absolute path stays one, to be refused.
    """
    path = name.replace("\\", "/")
    parts = (part for part in path.split("/") if part not in ("", "."))
    # Nothing is left of "./", an entry for the folder that everything goes to.
    return ("/" if path.startswith("/") else "") + ("/".join(parts) or ".")


# The parts of a layout that wheels and source distributions share.
PIP_LAYOUT = Layout(
    installer="pip",
    archive="package",
    format="zip archive",
    normalise=_normalise,
    is_manifest=lambda _path: False,
    code=_CODE,
    text=_CODE | TEXT_EXTENSIONS | {".toml", ".cfg", ".ini"},
    # Python loads ".pyd" files as native code and ".pyc" files as compiled Python.
    binary=BINARY_EXTENSIONS | {".pyd", ".pyc", ".pyo"},
    literal_names=False,
)


def archive_contents(
    root: str, inventory: Inventory, layout: Layout, problem: str = "", detail: str = ""
) -> ArchiveContents:
    """The contents of an archive. ``problem`` says why pip would not install it, if so."""
    files, findings = inventory.files, inventory.findings
    unread = [
        file.path
        for file in files
        if file.kind == "file" and file.text is None and layout.is_manifest(file.path)
    ]
    # An archive that was not read to its end says so already, and what seems to be missing may
    # be in the rest of it.
    if inventory.complete:
        if problem:
            findings.append(finding("manifest.missing", Severity.HIGH, "archive", problem, detail))
        findings += [
            finding(
                "analysis.truncated",
                Severity.INFO,  # not read is not the same as risky; the scan is incomplete
                path,
                "The file controls the installation, but it is too large to be read.",
            )
            for path in unread
        ]
    complete = inventory.complete and not problem and not unread
    return ArchiveContents(root, tuple(files), tuple(findings), complete)
