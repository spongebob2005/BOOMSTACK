"""What an ecosystem's extractor hands to the plugins, and how an extractor is run."""

from __future__ import annotations

import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from ..config import Limits
from ..models import ArchiveContents, FeatureSet
from .schema import Observation

# The parser recurses once per level of nesting, in native code, where running out of stack ends
# the process: no decision and no audit event. Source nested as deeply as its size allows needed
# up to 16 MB of stack per MB of source; this leaves room to spare.
_STACK_MB_PER_FILE_MB = 64
_MAX_STACK_MB = 255  # Python accepts less than 256 MB on Windows; enough for a 15 MB file
_MB = 1024 * 1024
# How often the wait for the analysis looks for Ctrl+C, which a plain join would hold back.
_WAKE_S = 0.1
# The stack size for new threads is one setting for the whole process.
_STACK_SIZE_LOCK = threading.Lock()


@dataclass(frozen=True, slots=True)
class Extraction:
    language: str  # what the analysed files are written in, for the report
    features: FeatureSet
    observations: tuple[Observation, ...]
    script_files: frozenset[str]  # archive paths of the code that runs at install time
    manifest: Mapping[str, Any] | None  # the manifest an installer keeps (last copy)
    parse_errors: tuple[str, ...] = ()  # parsed with a tree that contained syntax errors
    regex_only: tuple[str, ...] = ()  # too large or not parseable: regex pass only
    files_analysed: int = 0
    files_without_text: tuple[str, ...] = ()  # code that was not read (limits)


def run_extractor(
    extractor: Callable[[ArchiveContents, Limits], Extraction],
    contents: ArchiveContents,
    limits: Limits,
) -> Extraction:
    """Run ``extractor`` with enough stack for the deepest source the size limits let through.

    Only a new thread can be given a larger stack. Whatever the extractor raises is raised here.
    """
    results: list[Extraction] = []
    errors: list[BaseException] = []

    def work() -> None:
        try:
            results.append(extractor(contents, limits))
        except BaseException as exc:
            errors.append(exc)

    stack_mb = min(limits.max_file_mb * _STACK_MB_PER_FILE_MB, _MAX_STACK_MB)
    # A daemon, so that an interrupted scan does not wait for the analysis to finish.
    worker = threading.Thread(target=work, name="extractor", daemon=True)
    # Without the lock, two scans starting together could each restore the other's size: one
    # would run with the small default stack, or every later thread would get the large one.
    with _STACK_SIZE_LOCK:
        default = threading.stack_size(stack_mb * _MB)
        try:
            worker.start()
        finally:
            threading.stack_size(default)
    while worker.is_alive():
        worker.join(_WAKE_S)
    if errors:
        raise errors[0]
    return results[0]
