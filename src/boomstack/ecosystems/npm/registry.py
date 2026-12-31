"""Fetch what the registry says and resolve a spec to one exact, published version.

The full packument (``Accept: application/json``) is requested rather than npm's abbreviated
install document, because the abbreviated form omits the publish times the metadata checks need.

A packument grows with every version, and whoever publishes a package decides how much each one
adds. The registry also has every version as a document of its own, with the same contents as its
entry in the packument. That one says nothing about the past, but it is enough to find and check the
code.

Everything in these documents comes from the network and is treated as untrusted. In particular, the
resolved version must itself be strict semver and the tarball URL must be a string, because both
later reach the npm command line and the fetcher. The selected entry must also name the package
and version it is filed under, so a scan is never recorded under an identity the registry's own
metadata contradicts.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote

from ...acquisition.fetch import Fetcher, NotFound, check_json_parts
from ...untrusted import parse_json
from ..errors import PackageNotFound, RegistryError, VersionNotFound
from .spec import PackageSpec, encode_name, is_exact_version


@dataclass(frozen=True, slots=True)
class Resolution:
    name: str
    version: str
    tarball_url: str
    integrity: str | None
    shasum: str | None
    manifest: Mapping[str, Any] = field(default_factory=dict)  # what is said about the version
    packument: Mapping[str, Any] | None = None  # whole document, for metadata; None if not read
    problem: str = ""  # why it was not read


def packument_url(registry: str, name: str) -> str:
    return f"{registry.rstrip('/')}/{encode_name(name)}"


def version_url(registry: str, spec: PackageSpec) -> str:
    return f"{packument_url(registry, spec.name)}/{quote(spec.selector, safe='')}"


def fetch_packument(
    name: str, *, registry: str, fetcher: Fetcher, max_bytes: int, max_parts: int
) -> dict[str, Any]:
    try:
        return _fetch(packument_url(registry, name), name, fetcher, max_bytes, max_parts)
    except NotFound as exc:
        raise PackageNotFound(f"package not found on {registry}: {name}") from exc


def fetch_version(
    spec: PackageSpec, *, registry: str, fetcher: Fetcher, max_bytes: int, max_parts: int
) -> dict[str, Any]:
    """The document of one version only. The registry looks up a tag itself."""
    try:
        return _fetch(version_url(registry, spec), str(spec), fetcher, max_bytes, max_parts)
    except NotFound as exc:
        raise VersionNotFound(f"{registry} has no version or dist-tag {spec}") from exc


def _fetch(
    url: str, subject: str, fetcher: Fetcher, max_bytes: int, max_parts: int
) -> dict[str, Any]:
    body = fetcher.get(url, accept="application/json", max_bytes=max_bytes)
    check_json_parts(body, max_parts)
    try:
        document = parse_json(body)
    except ValueError as exc:
        raise RegistryError(f"the registry returned invalid JSON for {subject}") from exc
    if not isinstance(document, dict):
        raise RegistryError(f"the registry returned an unexpected document for {subject}")
    return document


def resolve(spec: PackageSpec, packument: Mapping[str, Any]) -> Resolution:
    if packument.get("name") != spec.name:
        raise RegistryError(
            f"the registry returned a document for a different package: {spec.name}"
        )
    versions = packument.get("versions")
    if not isinstance(versions, dict) or not versions:
        raise VersionNotFound(f"{spec.name} has no published versions (it may be unpublished)")

    if spec.kind == "version":
        version = spec.selector
    else:
        tags = packument.get("dist-tags")
        version = tags.get(spec.selector) if isinstance(tags, dict) else None
        if not isinstance(version, str):
            raise VersionNotFound(f"{spec.name} has no dist-tag {spec.selector!r}")
    _require_exact(version, spec)

    manifest = versions.get(version)
    if not isinstance(manifest, dict):
        raise VersionNotFound(f"{spec.name}@{version} is not published")
    return _resolution(spec, version, manifest, packument=packument)


def resolve_version(spec: PackageSpec, manifest: Mapping[str, Any], problem: str) -> Resolution:
    """Resolve with the document of one version. ``problem`` says why there is no packument."""
    version = spec.selector if spec.kind == "version" else manifest.get("version")
    _require_exact(version, spec)
    return _resolution(spec, version, manifest, problem=problem)


def _require_exact(version: Any, spec: PackageSpec) -> None:
    if not isinstance(version, str) or not is_exact_version(version):
        raise RegistryError(f"the registry resolved {spec} to an invalid version: {version!r}")


def _resolution(
    spec: PackageSpec,
    version: str,
    manifest: Mapping[str, Any],
    *,
    packument: Mapping[str, Any] | None = None,
    problem: str = "",
) -> Resolution:
    if manifest.get("name") != spec.name or manifest.get("version") != version:
        raise RegistryError(
            f"the registry entry for {spec.name}@{version} names a different package or version"
        )
    dist = manifest.get("dist")
    tarball = dist.get("tarball") if isinstance(dist, dict) else None
    if not isinstance(tarball, str) or not tarball:
        raise RegistryError(f"{spec.name}@{version} has no tarball URL")

    integrity = dist.get("integrity")
    shasum = dist.get("shasum")
    return Resolution(
        name=spec.name,
        version=version,
        tarball_url=tarball,
        integrity=integrity if isinstance(integrity, str) else None,
        shasum=shasum if isinstance(shasum, str) else None,
        manifest=manifest,
        packument=packument,
        problem=problem,
    )
