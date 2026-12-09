import json

import pytest

from boomstack.acquisition.acquire import LocalFileError, acquire_local, acquire_registry
from boomstack.acquisition.fetch import FetchError, ResponseTooLarge
from boomstack.ecosystems.npm.registry import PackageNotFound, VersionNotFound
from boomstack.ecosystems.npm.spec import parse_spec
from tests.conftest import REGISTRY, FakeFetcher, packument, serve
from tests.fixtures.build_fixtures import build

BENIGN = build("bs-fixture-benign")


def stage_status(acquisition):
    return {s.name: s.status for s in acquisition.stages}


def test_registry_package_is_resolved_verified_and_read(config):
    fetcher = serve("bs-fixture-benign", {"1.0.0": BENIGN})
    result = acquire_registry(parse_spec("bs-fixture-benign"), config, fetcher)
    assert result.complete
    assert result.findings == ()
    assert result.artifact.identity.spec == "bs-fixture-benign@1.0.0"
    assert result.artifact.integrity_source == "registry"
    assert result.contents.get("package/index.js") is not None
    assert stage_status(result) == {
        "resolution": "ok",
        "acquisition": "ok",
        "integrity": "ok",
        "unpack": "ok",
    }


def test_tampered_tarball_is_never_read(config):
    fetcher = serve("bs-fixture-benign", {"1.0.0": BENIGN})
    tarball_url = next(u for u in fetcher.responses if u.endswith(".tgz"))
    fetcher.responses[tarball_url] = build("bs-fixture-install-remote")
    result = acquire_registry(parse_spec("bs-fixture-benign@1.0.0"), config, fetcher)
    assert [f.signal_id for f in result.findings] == ["integrity.mismatch"]
    assert result.contents is None
    assert not result.complete
    assert stage_status(result)["integrity"] == "failed"


def test_missing_integrity_is_reported_but_still_read(config):
    doc = packument("bs-fixture-benign", {"1.0.0": BENIGN})
    del doc["versions"]["1.0.0"]["dist"]["integrity"]
    tarball = doc["versions"]["1.0.0"]["dist"]["tarball"]
    fetcher = FakeFetcher(
        {f"{REGISTRY}/bs-fixture-benign": json.dumps(doc).encode(), tarball: BENIGN}
    )
    result = acquire_registry(parse_spec("bs-fixture-benign"), config, fetcher)
    assert [f.signal_id for f in result.findings] == ["integrity.missing"]
    assert result.contents is not None
    assert result.artifact.integrity_source == "none"


def test_unknown_package_and_version_are_raised_for_the_cli(config):
    with pytest.raises(PackageNotFound):
        acquire_registry(parse_spec("nope"), config, FakeFetcher())
    with pytest.raises(VersionNotFound):
        acquire_registry(
            parse_spec("bs-fixture-benign@2.0.0"),
            config,
            serve("bs-fixture-benign", {"1.0.0": BENIGN}),
        )


def test_unreachable_registry_is_an_incomplete_scan(config):
    fetcher = FakeFetcher({f"{REGISTRY}/express": FetchError("network error: ConnectionError")})
    result = acquire_registry(parse_spec("express"), config, fetcher)
    assert not result.complete
    assert [f.signal_id for f in result.findings] == ["acquisition.registry_unreachable"]


def test_oversized_tarball_is_an_incomplete_scan(config):
    fetcher = serve("bs-fixture-benign", {"1.0.0": BENIGN})
    tarball_url = next(u for u in fetcher.responses if u.endswith(".tgz"))
    fetcher.responses[tarball_url] = ResponseTooLarge("too big")
    result = acquire_registry(parse_spec("bs-fixture-benign"), config, fetcher)
    assert not result.complete
    assert [f.signal_id for f in result.findings] == ["archive.limit_exceeded"]


def test_local_tarball_uses_a_computed_hash(config, tmp_path):
    path = tmp_path / "pkg.tgz"
    path.write_bytes(build("bs-fixture-install-remote"))
    result = acquire_local(path, config)
    assert result.artifact.source == "local"
    assert result.artifact.integrity_source == "computed"
    assert result.artifact.identity.spec == "bs-fixture-install-remote@1.0.0"
    assert result.findings == ()
    assert stage_status(result)["integrity"] == "warn"


def test_local_tarball_with_invalid_identity_is_named_unknown(config, tmp_path):
    from tests.fixtures.build_fixtures import Member, make_tgz

    path = tmp_path / "pkg.tgz"
    bad = json.dumps({"name": "Bad Name & calc", "version": "^1"}).encode()
    path.write_bytes(make_tgz([Member("package/package.json", bad)]))
    identity = acquire_local(path, config).artifact.identity
    assert (identity.name, identity.version) == ("unknown", "unknown")


def test_unreadable_local_file(config, tmp_path):
    with pytest.raises(LocalFileError):
        acquire_local(tmp_path / "missing.tgz", config)


@pytest.mark.parametrize("port", ["99999", "abc"])
def test_malformed_tarball_url_from_the_registry_is_an_incomplete_scan(config, port):
    # The real fetcher, with a fake session that must never be called.
    from boomstack.acquisition.fetch import RequestsFetcher

    doc = packument("bs-fixture-benign", {"1.0.0": BENIGN})
    doc["versions"]["1.0.0"]["dist"]["tarball"] = f"{REGISTRY}:{port}/x/-/x-1.0.0.tgz"

    class Session:
        auth = None

        def get(self, url, **kwargs):
            if url == f"{REGISTRY}/bs-fixture-benign":
                return _Response(json.dumps(doc).encode())
            raise AssertionError(f"unexpected request to {url}")

    fetcher = RequestsFetcher(REGISTRY, connect_timeout_s=1, read_timeout_s=1, session=Session())
    result = acquire_registry(parse_spec("bs-fixture-benign"), config, fetcher)
    assert not result.complete
    assert [f.signal_id for f in result.findings] == ["acquisition.host_mismatch"]
    assert result.contents is None


class _Response:
    status_code = 200
    headers: dict = {}

    def __init__(self, body):
        self._body = body

    def iter_content(self, size):
        yield self._body

    def close(self):
        pass
