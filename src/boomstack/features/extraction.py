"""What an ecosystem's extractor hands to the plugins."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from ..models import FeatureSet
from .schema import Observation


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
