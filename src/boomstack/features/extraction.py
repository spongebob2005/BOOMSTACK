"""What an ecosystem's extractor hands to the plugins, and how an extractor is run."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from ..config import Limits
from ..deadline import Deadline, run_until
from ..models import ArchiveContents, FeatureSet
from .schema import Observation

# The parser recurses once per level of nesting, in native code, where running out of stack ends
# the process: no decision and no audit event. Source nested as deeply as its size allows needed
# up to 16 MB of stack per MB of source; this leaves room to spare.
_STACK_MB_PER_FILE_MB = 64
_MAX_STACK_MB = 255  # Python accepts less than 256 MB on Windows; enough for a 15 MB file
_MB = 1024 * 1024
# Extractors stop at the deadline by themselves and return what they have. This is how long they
# get to do so before the scan goes on without any result from them. The parser can work through
# 2 MB of hostile source for some 20 s without a point at which it could be stopped.
_GRACE_S = 60.0


@dataclass(frozen=True, slots=True)
class Extraction:
    language: str  # what the analysed files are written in, for the report
    features: FeatureSet
    observations: tuple[Observation, ...]
    script_files: frozenset[str]  # archive paths of the code that runs at install time
    manifest: Mapping[str, Any] | None  # the manifest an installer keeps (last copy)
    parse_errors: tuple[str, ...] = ()  # the parser could not follow them; also searched by regex
    regex_only: tuple[str, ...] = ()  # too large or not parseable: regex pass only
    files_analysed: int = 0
    files_without_text: tuple[str, ...] = ()  # code that was not read (limits)
    unread_encodings: tuple[str, ...] = ()  # what was analysed may not be the code that runs
    unread_manifests: tuple[str, ...] = ()  # an installer may still read them and act on them
    unread_languages: tuple[str, ...] = ()  # code that can run, in a language that is not read
    unfinished: tuple[str, ...] = ()  # not analysed, or only partly: the scan ran out of time
    startup_files: frozenset[str] = frozenset()  # archive paths of code that runs with every Python

    @property
    def is_complete(self) -> bool:
        return not (
            self.unfinished
            or self.files_without_text
            or self.unread_encodings
            or self.unread_manifests
            or self.unread_languages
        )


def run_extractor(
    extractor: Callable[[ArchiveContents, Limits, Deadline], Extraction],
    contents: ArchiveContents,
    limits: Limits,
    deadline: Deadline,
) -> Extraction:
    """Run ``extractor`` with enough stack for the deepest source the size limits let through.

    Whatever the extractor raises is raised here, and ``OutOfTime`` if it does not stop in time.
    """
    stack_mb = min(limits.max_file_mb * _STACK_MB_PER_FILE_MB, _MAX_STACK_MB)
    return run_until(
        deadline,
        lambda: extractor(contents, limits, deadline),
        name="extractor",
        grace_s=_GRACE_S,
        stack_bytes=stack_mb * _MB,
    )
