"""Folders as the system has them, and paths that it takes as they are."""

from __future__ import annotations

import os
import stat
from pathlib import Path

MODULES = "node_modules"

# Windows has two kinds of links, and not every Python tells the second from a folder.
_LINKS = (stat.IO_REPARSE_TAG_SYMLINK, stat.IO_REPARSE_TAG_MOUNT_POINT) if os.name == "nt" else ()


def is_folder(found: os.stat_result) -> bool:
    """For what ``lstat`` says. A link to a folder is not one."""
    return stat.S_ISDIR(found.st_mode) and not (_LINKS and found.st_reparse_tag in _LINKS)


def as_is(path: Path) -> str:
    """For names that Windows would change, and for long ones: it leaves out a dot at the end, and
    reads no more than 260 characters."""
    full = os.path.abspath(path)
    if os.name != "nt" or full.startswith("\\\\?\\"):
        return full
    return f"\\\\?\\UNC{full[1:]}" if full.startswith("\\\\") else f"\\\\?\\{full}"
