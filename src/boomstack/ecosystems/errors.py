"""What can go wrong between a typed package spec and one published file, in every ecosystem."""

from __future__ import annotations

from typing import Literal


class SpecError(ValueError):
    """The spec cannot be scanned. ``kind`` says why, for the CLI message and exit code."""

    def __init__(self, message: str, kind: Literal["invalid", "range", "unsupported"]):
        super().__init__(message)
        self.kind = kind


class RegistryError(Exception):
    """The registry answered, but not with something that resolves the spec."""


class PackageNotFound(RegistryError):
    pass


class VersionNotFound(RegistryError):
    pass
