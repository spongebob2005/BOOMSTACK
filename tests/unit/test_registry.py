import json

import pytest

from boomstack.acquisition.fetch import FetchError
from boomstack.ecosystems.errors import PackageNotFound, RegistryError, VersionNotFound
from boomstack.ecosystems.npm.registry import fetch_packument, packument_url, resolve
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
