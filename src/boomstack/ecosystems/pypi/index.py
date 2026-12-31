"""Read the files of a PyPI project from the Simple API, the same answer pip chooses from.

The JSON form of the API is used (https://packaging.python.org/specifications/simple-repository-api).
Its data is untrusted. Whatever decides which file is chosen must have the expected form, and an
answer that contradicts itself is refused as a whole: leaving out one bad entry could hide the very
file pip would install.
"""

from __future__ import annotations

import hashlib
import posixpath
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote, urlsplit

from ...acquisition.fetch import Fetcher, NotFound, check_json_parts
from ...untrusted import parse_json
from ..errors import PackageNotFound, RegistryError
from .spec import canonical_name, normalise

PYPI = "https://pypi.org"
PYPI_FILES = "https://files.pythonhosted.org"

_ACCEPT = "application/vnd.pypi.simple.v1+json"
# The common limit of file systems, so pip could not save a file with a longer name. A wheel name
# also lists alternatives that multiply with each other: a thousand characters take seconds to read.
MAX_FILE_NAME_LENGTH = 255
# Requires-Python is read in one step that the scan's time limit cannot interrupt, and megabytes of
# clauses take minutes. The longest one among 600,000 real files has 77 characters.
MAX_REQUIREMENT_LENGTH = 1000


@dataclass(frozen=True, slots=True)
class IndexFile:
    name: str
    url: str
    sha256: str | None  # as the index wrote it
    size: int | None
    uploaded: str | None
    requires_python: str | None
    yanked: bool
    yanked_reason: str | None
    metadata_sha256: str | None = None  # of the METADATA that the index has as a separate file
    build_record: bool | None = None  # whether the index has a signed record of how it was built


@dataclass(frozen=True, slots=True)
class Project:
    name: str  # canonical
    files: tuple[IndexFile, ...]  # in the order of the index, which pip uses to settle a draw


def project_url(name: str) -> str:
    """Where the index lists the project; only the canonical name is served without a redirect."""
    return f"{PYPI}/simple/{normalise(name)}/"


def fetch_project(name: str, *, fetcher: Fetcher, max_bytes: int, max_parts: int) -> Project:
    try:
        body = fetcher.get(project_url(name), accept=_ACCEPT, max_bytes=max_bytes)
    except NotFound as exc:
        raise PackageNotFound(f"project not found on {PYPI}: {name}") from exc
    check_json_parts(body, max_parts)
    try:
        document = parse_json(body)
    except ValueError as exc:
        raise RegistryError(f"PyPI returned invalid JSON for {name}") from exc
    return read_project(name, document)


def fetch_metadata(file: IndexFile, *, fetcher: Fetcher, max_bytes: int) -> str:
    """The METADATA of a wheel, without the wheel. Raises ``FetchError`` or ``RegistryError``."""
    if file.metadata_sha256 is None:
        raise RegistryError(f"PyPI lists no metadata for {file.name}")
    body = fetcher.get(f"{file.url}.metadata", accept="*/*", max_bytes=max_bytes)
    if hashlib.sha256(body).hexdigest() != file.metadata_sha256:
        raise RegistryError(f"the metadata of {file.name} does not match the hash that PyPI lists")
    return body.decode("utf-8", "replace")


def read_project(name: str, document: Any) -> Project:
    """Check the index's answer for ``name``.

    Raises ``PackageNotFound`` for a quarantined project, else ``RegistryError``.
    """
    if not isinstance(document, dict):
        raise RegistryError(f"PyPI returned an unexpected document for {name}")
    meta = _table(document.get("meta"))
    version = meta.get("api-version")
    # Within version 1 only additions are allowed; another major version can mean anything.
    if not isinstance(version, str) or version.partition(".")[0] != "1":
        raise RegistryError(f"PyPI answered in an unknown format for {name}")
    listed_name = document.get("name")
    if not isinstance(listed_name, str) or canonical_name(listed_name) != canonical_name(name):
        raise RegistryError(f"PyPI returned a document for a different project than {name}")
    if _is_quarantined(document, meta):
        raise PackageNotFound(
            f"PyPI has quarantined {name}, as it does with projects that may be malicious. "
            "It cannot be installed"
        )
    entries = document.get("files")
    if not isinstance(entries, list):
        raise RegistryError(f"PyPI returned no list of files for {name}")
    files = tuple(_read_file(entry, name) for entry in entries)
    if len({file.name for file in files}) != len(files):
        raise RegistryError(f"PyPI lists a file of {name} twice")
    return Project(canonical_name(name), files)


def _table(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, dict) else {}


def _is_quarantined(document: Mapping[str, Any], meta: Mapping[str, Any]) -> bool:
    # The specification describes a table of its own but shows the status inside "meta".
    status = _table(document.get("project-status")).get("status")
    return "quarantined" in (status, meta.get("project-status"))


def _read_file(entry: Any, project: str) -> IndexFile:
    if not isinstance(entry, dict):
        raise RegistryError(f"PyPI returned a malformed file entry for {project}")
    name, url = entry.get("filename"), entry.get("url")
    if not isinstance(name, str) or not 0 < len(name) <= MAX_FILE_NAME_LENGTH:
        raise RegistryError(f"PyPI returned an unusable file name for {project}")
    # pip takes the file name from the URL, so the two must agree.
    if not isinstance(url, str) or _file_name_in(url) != name:
        raise RegistryError(f"PyPI gives {name!r} of {project} a URL that does not match it")
    requires_python, yanked = entry.get("requires-python"), entry.get("yanked")
    if not isinstance(requires_python, str | None) or not isinstance(yanked, bool | str | None):
        raise RegistryError(f"PyPI returned a malformed entry for {name!r} of {project}")
    if len(requires_python or "") > MAX_REQUIREMENT_LENGTH:
        raise RegistryError(f"PyPI gives {name!r} of {project} a Requires-Python that is too long")

    sha256 = _table(entry.get("hashes")).get("sha256")
    size, uploaded = entry.get("size"), entry.get("upload-time")
    return IndexFile(
        name=name,
        url=url,
        sha256=sha256 if isinstance(sha256, str) else None,
        size=size if isinstance(size, int) and not isinstance(size, bool) else None,
        uploaded=uploaded if isinstance(uploaded, str) else None,
        requires_python=requires_python or None,
        yanked=bool(yanked),
        yanked_reason=yanked if isinstance(yanked, str) and yanked else None,
        metadata_sha256=_metadata_sha256(entry),
        build_record=entry["provenance"] is not None if "provenance" in entry else None,
    )


def _metadata_sha256(entry: Mapping[str, Any]) -> str | None:
    value = _table(entry.get("core-metadata")).get("sha256")
    return value.lower() if isinstance(value, str) else None


def _file_name_in(url: str) -> str | None:
    """The file name in a plain URL. None if pip could read anything else from the URL."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    # After "#", pip accepts a project name and a hash that replace what the index says.
    if "#" in url or "?" in url:
        return None
    return posixpath.basename(unquote(parts.path))
