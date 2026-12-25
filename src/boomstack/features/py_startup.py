"""Read the files that make Python run code every time it starts.

Python goes through the folder for modules when it starts. Each line of a ".pth" file there that
starts with "import" is run, and any other line is a folder to load modules from. From version 3.15
on, each line of a ".start" file names a function to call. Versions differ in where a line ends, in
whether it can be indented and in what is done with the mark of UTF-8, so a line counts if any of
them would run it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

_BOM = "\N{ZERO WIDTH NO-BREAK SPACE}"
_IMPORT_RE = re.compile(r"import[ \t]")


@dataclass(slots=True)
class StartupFile:
    imports: dict[str, int] = field(default_factory=dict)  # lines of code, with where they are
    folders: dict[str, None] = field(default_factory=dict)


def read_pth(raw: bytes) -> StartupFile:
    found = StartupFile()
    text = _decode(raw)
    # Up to 3.14 a line ends as in any text file, from 3.15 on also at a form feed and the like.
    for number, line in enumerate(re.split(r"\r\n|\r|\n", text), start=1):
        for part in dict.fromkeys((line, *(part.strip() for part in line.splitlines()))):
            if _IMPORT_RE.match(part):
                found.imports.setdefault(part, number)
            elif part.strip() and not part.startswith("#"):
                found.folders[part.strip().replace("\\", "/")] = None
    return found


def read_start(raw: bytes) -> dict[str, int]:
    """The functions that a ".start" file names, as in "package.module:function"."""
    found: dict[str, int] = {}
    for number, line in enumerate(_decode(raw).splitlines(), start=1):
        name = line.strip()
        if name and not name.startswith("#"):
            found.setdefault(name, number)
    return found


def _decode(raw: bytes) -> str:
    try:
        return raw.decode("utf-8").removeprefix(_BOM)
    except UnicodeDecodeError:
        # Then it is read in the encoding of the machine. What matters looks the same in all.
        return raw.decode("latin-1")
