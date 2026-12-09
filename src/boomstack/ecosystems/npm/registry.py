"""Fetch a packument and resolve a spec to one exact, published version.

The full packument (``Accept: application/json``) is requested rather than npm's abbreviated
install document, because the abbreviated form omits the publish times the metadata checks need.

Everything in a packument comes from the network and is treated as untrusted. In particular, the
resolved version must itself be strict semver and the tarball URL must be a string, because both
later reach the npm command line and the fetcher. The selected entry must also name the package
and version it is filed under, so a scan is never recorded under an identity the registry's own
metadata contradicts.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from ...acquisition.fetch import Fetcher, NotFound
from ...untrusted import parse_json
from .spec import PackageSpec, encode_name, is_exact_version


class RegistryError(Exception):
    """The registry answered, but not with something that resolves the spec."""


class PackageNotFound(RegistryError):
    pass


class VersionNotFound(RegistryError):
    pass


@dataclass(frozen=True, slots=True)
class Resolution:
    name: str
    version: str
    tarball_url: str
    integrity: str | None
    shasum: str | None
    manifest: Mapping[str, Any] = field(default_factory=dict)  # packument entry for the version
    packument: Mapping[str, Any] = field(default_factory=dict)  # whole document, for metadata


def packument_url(registry: str, name: str) -> str:
    return f"{registry.rstrip('/')}/{encode_name(name)}"


def fetch_packument(
    name: str, *, registry: str, fetcher: Fetcher, max_bytes: int
) -> dict[str, Any]:
    try:
        body = fetcher.get(
            packument_url(registry, name), accept="application/json", max_bytes=max_bytes
        )
    except NotFound as exc:
        raise PackageNotFound(f"package not found on {registry}: {name}") from exc
    try:
        document = parse_json(body)
    except ValueError as exc:
        raise RegistryError(f"the registry returned invalid JSON for {name}") from exc
    if not isinstance(document, dict):
        raise RegistryError(f"the registry returned an unexpected document for {name}")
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
    if not is_exact_version(version):
        raise RegistryError(f"the registry resolved {spec} to an invalid version: {version!r}")

    manifest = versions.get(version)
    if not isinstance(manifest, dict):
        raise VersionNotFound(f"{spec.name}@{version} is not published")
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
    )
