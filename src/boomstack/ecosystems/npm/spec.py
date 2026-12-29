"""Parse and validate npm package specs.

Only registry specs are accepted: ``name``, ``name@<exact version>`` or ``name@<dist-tag>``, with an
optional ``@scope/``. Version ranges are refused rather than resolved: re-implementing npm's range
resolution would mean scanning a version npm might not pick, so the user must name an exact version
or a tag that the registry resolves to one.

The same validators guard the npm command line built by the npm installer. On Windows, npm is a
``.cmd`` file and its arguments pass through the ``cmd.exe`` parser, so the character sets here are
deliberately narrower than npm's own rules: nothing ``cmd.exe`` treats specially can get through.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Literal

from ..errors import SpecError

# The patterns below end in \Z because $ also matches before a trailing newline, and cmd.exe ends
# the command at a newline: the npm options after the package name would be dropped.

# npm's limit for package names, scope included.
MAX_NAME_LENGTH = 214

# Legacy packages may contain uppercase letters, so they are accepted; npm also forbids a leading
# dot or underscore. "~" is the only extra character npm ever allowed and is literal for cmd.exe.
_NAME_PART = r"[A-Za-z0-9~-][A-Za-z0-9._~-]*"
_NAME_RE = re.compile(rf"^(?:@{_NAME_PART}/)?{_NAME_PART}\Z")

# Strict Semantic Versioning 2.0.0 (the regex published at semver.org). ASCII because \d also
# matches the digits of other scripts, which npm does not accept in a version.
_SEMVER_RE = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?"
    r"(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?\Z",
    re.ASCII,
)

_TAG_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._-]{0,63}\Z")
# Tags that npm would read as a version range ("x", "x.1", "v1", "v1.2").
_RANGE_LIKE_TAG_RE = re.compile(r"^(?:[xX](?:\..*)?|[vV]\d.*)\Z")
_RANGE_CHARS = set("^~<>=*| ")

_NON_REGISTRY_PREFIXES = ("file:", "git+", "git:", "github:", "http:", "https:", "npm:", "link:")


@dataclass(frozen=True, slots=True)
class PackageSpec:
    name: str
    selector: str  # exact version or dist-tag
    kind: Literal["version", "tag"]

    def __str__(self) -> str:
        return f"{self.name}@{self.selector}"


def is_valid_name(name: str) -> bool:
    return len(name) <= MAX_NAME_LENGTH and bool(_NAME_RE.match(name))


def is_exact_version(version: str) -> bool:
    return bool(_SEMVER_RE.match(version))


def is_preview(version: str) -> bool:
    match = _SEMVER_RE.match(version)
    return match is not None and match[4] is not None


def version_order(version: str) -> tuple[Any, ...]:
    """A key that sorts versions as semver does. What is no version comes before all of them."""
    match = _SEMVER_RE.match(version)
    if match is None:
        return (0,)
    preview = match[4]
    parts = () if preview is None else tuple(map(_part_order, preview.split(".")))
    return (1, *map(_number_order, match.group(1, 2, 3)), preview is None, parts)


def _number_order(digits: str) -> tuple[int, str]:
    # Not as an int, which Python refuses to make of a very long one. There are no leading zeros.
    return len(digits), digits


def _part_order(part: str) -> tuple[Any, ...]:
    is_number = part.isascii() and part.isdigit()
    return (0, _number_order(part)) if is_number else (1, part)


def validate_name(name: str) -> str:
    if not is_valid_name(name):
        raise SpecError(f"not a valid npm package name: {name!r}", "invalid")
    return name


def validate_version(version: str) -> str:
    if not is_exact_version(version):
        raise SpecError(f"not an exact version: {version!r}", "invalid")
    return version


def parse_spec(text: str) -> PackageSpec:
    """Parse ``[@scope/]name[@version-or-tag]``; a missing selector means the ``latest`` tag."""
    # Only spaces are trimmed, so a line break is refused wherever it stands.
    spec = text.strip(" ")
    if not spec:
        raise SpecError("empty package spec", "invalid")
    if not spec.isprintable():
        raise SpecError(f"line break or control character in package spec: {spec!r}", "invalid")
    lowered = spec.lower()
    if lowered.startswith(_NON_REGISTRY_PREFIXES) or lowered.endswith((".tgz", ".tar.gz")):
        raise SpecError(
            f"only registry packages can be installed: {spec!r} (scan a local tarball by its path)",
            "unsupported",
        )

    # The name/selector separator is the first "@" after the scope's leading "@".
    at = spec.find("@", 1)
    name, selector = (spec, "") if at == -1 else (spec[:at], spec[at + 1 :])

    if not spec.startswith("@") and "/" in name:
        raise SpecError(
            f"only registry packages can be installed: {spec!r} looks like a git shorthand",
            "unsupported",
        )
    validate_name(name)

    if at != -1 and not selector:
        raise SpecError(f"missing version or tag after '@' in {spec!r}", "invalid")
    if not selector:
        return PackageSpec(name, "latest", "tag")
    if is_exact_version(selector):
        return PackageSpec(name, selector, "version")
    if _TAG_RE.match(selector) and not _RANGE_LIKE_TAG_RE.match(selector):
        return PackageSpec(name, selector, "tag")
    if _RANGE_CHARS & set(selector) or selector[0].isdigit() or _RANGE_LIKE_TAG_RE.match(selector):
        raise SpecError(
            f"version ranges are not resolved: {selector!r}. Give an exact version "
            f"(for example {name}@1.2.3) or a dist-tag such as {name}@latest",
            "range",
        )
    raise SpecError(f"not a valid version or dist-tag: {selector!r}", "invalid")


def encode_name(name: str) -> str:
    """Encode a name for a registry URL path: ``@scope/name`` becomes ``@scope%2Fname``."""
    return validate_name(name).replace("/", "%2F")
