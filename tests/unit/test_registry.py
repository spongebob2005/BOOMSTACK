import json

import pytest

from boomstack.acquisition.fetch import FetchError
from boomstack.ecosystems.errors import PackageNotFound, RegistryError, VersionNotFound
from boomstack.ecosystems.npm.registry import (
    fetch_packument,
    fetch_version,
    packument_url,
    resolve,
    resolve_version,
    version_url,
)
from boomstack.ecosystems.npm.spec import parse_spec
from tests.conftest import REGISTRY, FakeFetcher, packument

DOC = packument("express", {"4.21.2": b"four", "5.2.1": b"five"}, latest="5.2.1")
LIMITS = {"max_bytes": 10**6, "max_parts": 10**6}


def test_scoped_packument_url_is_encoded():
    assert packument_url(REGISTRY + "/", "@types/node") == f"{REGISTRY}/@types%2Fnode"


def test_fetch_packument_parses_json():
    fetcher = FakeFetcher({f"{REGISTRY}/express": json.dumps(DOC).encode()})
    assert fetch_packument("express", registry=REGISTRY, fetcher=fetcher, **LIMITS) == DOC


def test_unknown_package_is_reported():
    with pytest.raises(PackageNotFound):
        fetch_packument("no-such-pkg", registry=REGISTRY, fetcher=FakeFetcher(), **LIMITS)


@pytest.mark.parametrize("body", [b"not json", b"[1, 2]"])
def test_bad_packument_is_a_registry_error(body):
    fetcher = FakeFetcher({f"{REGISTRY}/express": body})
    with pytest.raises(RegistryError):
        fetch_packument("express", registry=REGISTRY, fetcher=fetcher, **LIMITS)


def test_network_errors_pass_through_for_the_caller_to_report():
    fetcher = FakeFetcher({f"{REGISTRY}/express": FetchError("network error: ConnectionError")})
    with pytest.raises(FetchError):
        fetch_packument("express", registry=REGISTRY, fetcher=fetcher, **LIMITS)


def test_resolve_exact_version_and_tags():
    assert resolve(parse_spec("express@4.21.2"), DOC).version == "4.21.2"
    latest = resolve(parse_spec("express"), DOC)
    assert latest.version == "5.2.1"
    assert latest.tarball_url.endswith("express-5.2.1.tgz")
    assert latest.integrity.startswith("sha512-")


def test_missing_version_or_tag_is_reported():
    with pytest.raises(VersionNotFound):
        resolve(parse_spec("express@9.9.9"), DOC)
    with pytest.raises(VersionNotFound):
        resolve(parse_spec("express@nightly"), DOC)


def test_document_for_another_package_is_rejected():
    with pytest.raises(RegistryError, match="different package"):
        resolve(parse_spec("expresz"), DOC)


def test_untrusted_tag_target_must_be_an_exact_version():
    # The resolved version later reaches the npm command line, so registry data is validated too.
    doc = {**DOC, "dist-tags": {"latest": "5.2.1 & calc"}}
    with pytest.raises(RegistryError, match="invalid version"):
        resolve(parse_spec("express"), doc)


def test_unpublished_package_has_no_versions():
    with pytest.raises(VersionNotFound, match="unpublished"):
        resolve(parse_spec("express"), {"name": "express", "versions": {}})


def test_version_without_tarball_is_rejected():
    doc = json.loads(json.dumps(DOC))
    del doc["versions"]["5.2.1"]["dist"]["tarball"]
    with pytest.raises(RegistryError, match="tarball"):
        resolve(parse_spec("express@5.2.1"), doc)


@pytest.mark.parametrize(
    ("field", "value"), [("name", "other-package"), ("version", "9.9.9"), ("name", None)]
)
def test_entry_that_contradicts_its_own_key_is_refused(field, value):
    doc = json.loads(json.dumps(DOC))
    doc["versions"]["5.2.1"][field] = value
    with pytest.raises(RegistryError, match="different package or version"):
        resolve(parse_spec("express@5.2.1"), doc)


def test_deeply_nested_packument_is_a_registry_error():
    fetcher = FakeFetcher({f"{REGISTRY}/express": b"[" * 100_000})
    with pytest.raises(RegistryError):
        fetch_packument("express", registry=REGISTRY, fetcher=fetcher, **LIMITS)


# The document of one version


@pytest.mark.parametrize(
    ("spec", "path"),
    [
        ("express", "express/latest"),
        ("express@5.2.1", "express/5.2.1"),
        ("@types/node@22.0.0", "@types%2Fnode/22.0.0"),
        ("express@1.0.0-rc.1+build.7", "express/1.0.0-rc.1%2Bbuild.7"),
    ],
)
def test_a_version_or_tag_is_one_part_of_the_url(spec, path):
    assert version_url(REGISTRY + "/", parse_spec(spec)) == f"{REGISTRY}/{path}"


@pytest.mark.parametrize("spec", ["express", "express@5.2.1"])
def test_the_document_of_a_version_gives_the_same_file_as_the_whole_one(spec):
    spec = parse_spec(spec)
    entry = DOC["versions"]["5.2.1"]
    whole, alone = resolve(spec, DOC), resolve_version(spec, entry, "too big")
    fields = ("name", "version", "tarball_url", "integrity", "shasum", "manifest")
    assert [getattr(whole, f) for f in fields] == [getattr(alone, f) for f in fields]
    assert (whole.packument, whole.problem) == (DOC, "")
    assert (alone.packument, alone.problem) == (None, "too big")


def test_a_version_that_the_registry_does_not_have_is_reported():
    with pytest.raises(VersionNotFound, match="express@9.9.9"):
        fetch_version(
            parse_spec("express@9.9.9"), registry=REGISTRY, fetcher=FakeFetcher(), **LIMITS
        )


@pytest.mark.parametrize("body", [b"not json", b"[1, 2]", b'"version not found"', b"[" * 100_000])
def test_a_bad_document_of_a_version_is_a_registry_error(body):
    fetcher = FakeFetcher({f"{REGISTRY}/express/5.2.1": body})
    with pytest.raises(RegistryError, match="express@5.2.1"):
        fetch_version(parse_spec("express@5.2.1"), registry=REGISTRY, fetcher=fetcher, **LIMITS)


@pytest.mark.parametrize(
    ("spec", "changes"),
    [
        ("express@5.2.1", {"name": "other"}),
        ("express@5.2.1", {"version": "4.21.2"}),
        ("express@5.2.1", {"version": None}),
        ("express@5.2.1", {"dist": None}),
        ("express", {"name": "other"}),
        ("express", {"version": "5.2.1 & calc"}),
        ("express", {"version": None}),
        ("express", {"version": ["5.2.1"]}),
        ("express", {"dist": {"tarball": 1}}),
    ],
)
def test_the_document_of_a_version_has_to_be_about_what_was_asked_for(spec, changes):
    entry = {**DOC["versions"]["5.2.1"], **changes}
    with pytest.raises(RegistryError):
        resolve_version(parse_spec(spec), entry, "too big")
