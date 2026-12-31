import dataclasses
import hashlib
import json
import os
import time
from pathlib import Path

import pytest

from boomstack.acquisition.acquire import (
    _verify_planned,
    acquire_local,
    acquire_planned,
    acquire_registry,
)
from boomstack.acquisition.fetch import (
    FetchError,
    FetchTimedOut,
    RedirectRefused,
    ResponseTooLarge,
    UrlRefused,
)
from boomstack.acquisition.integrity import compute_sri
from boomstack.acquisition.pipeline import LocalFileError
from boomstack.asked import AskedBun, AskedNpm
from boomstack.deadline import NO_DEADLINE
from boomstack.ecosystems.errors import PackageNotFound, VersionNotFound
from boomstack.ecosystems.npm.registry import Resolution
from boomstack.ecosystems.npm.spec import parse_spec
from boomstack.installers.plan import PlannedPackage
from tests.conftest import REGISTRY, FakeFetcher, packument, serve, serve_too_large
from tests.fixtures.build_fixtures import Member, build, make_tgz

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
    path = tmp_path / "pkg.tgz"
    bad = json.dumps({"name": "Bad Name & calc", "version": "^1"}).encode()
    path.write_bytes(make_tgz([Member("package/package.json", bad)]))
    identity = acquire_local(path, config).artifact.identity
    assert (identity.name, identity.version) == ("unknown", "unknown")


def test_unreadable_local_file(config, tmp_path):
    with pytest.raises(LocalFileError):
        acquire_local(tmp_path / "missing.tgz", config)


def test_only_a_file_is_read(config, tmp_path):
    # A device can have no end, and reading a pipe waits for someone to write to it.
    paths = [tmp_path, Path(os.devnull)]
    if hasattr(os, "mkfifo"):
        paths.append(tmp_path / "pipe.tgz")
        os.mkfifo(paths[-1])
    for path in paths:
        with pytest.raises(LocalFileError, match="is not a file"):
            acquire_local(path, config)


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

    fetcher = RequestsFetcher(
        REGISTRY, connect_timeout_s=1, read_timeout_s=1, deadline=NO_DEADLINE, session=Session()
    )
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


def _serve_doc(doc, tarball=BENIGN, raw=None):
    url = doc["versions"]["1.0.0"]["dist"]["tarball"]
    body = raw if raw is not None else json.dumps(doc).encode()
    return FakeFetcher({f"{REGISTRY}/bs-fixture-benign": body, url: tarball})


def _benign_doc():
    return packument("bs-fixture-benign", {"1.0.0": BENIGN})


@pytest.mark.parametrize(
    "make_body",
    [
        lambda doc: b"not json",
        lambda doc: b"[" * 100_000,
        lambda doc: json.dumps({**doc, "name": "other"}).encode(),
        lambda doc: json.dumps({**doc, "dist-tags": {"latest": "not-semver"}}).encode(),
    ],
    ids=["invalid-json", "deep-json", "wrong-document", "bad-tag-target"],
)
def test_malformed_registry_answer_is_an_incomplete_scan(config, make_body):
    doc = _benign_doc()
    result = acquire_registry(
        parse_spec("bs-fixture-benign"), config, _serve_doc(doc, raw=make_body(doc))
    )
    assert not result.complete
    assert [f.signal_id for f in result.findings] == ["acquisition.registry_invalid"]
    assert stage_status(result) == {"resolution": "failed"}


@pytest.mark.parametrize("field", ["name", "version"])
def test_registry_entry_that_contradicts_itself_is_an_incomplete_scan(config, field):
    doc = _benign_doc()
    doc["versions"]["1.0.0"][field] = "other" if field == "name" else "9.9.9"
    result = acquire_registry(parse_spec("bs-fixture-benign@1.0.0"), config, _serve_doc(doc))
    assert not result.complete
    assert [f.signal_id for f in result.findings] == ["acquisition.registry_invalid"]


def test_missing_tarball_url_is_an_incomplete_scan(config):
    doc = _benign_doc()
    url = doc["versions"]["1.0.0"]["dist"].pop("tarball")
    fetcher = FakeFetcher({f"{REGISTRY}/bs-fixture-benign": json.dumps(doc).encode(), url: BENIGN})
    result = acquire_registry(parse_spec("bs-fixture-benign"), config, fetcher)
    assert [f.signal_id for f in result.findings] == ["acquisition.registry_invalid"]


@pytest.mark.parametrize(
    ("error", "signal"),
    [
        (RedirectRefused("redirect"), "acquisition.redirect_refused"),
        (UrlRefused("refused"), "acquisition.host_mismatch"),
        (FetchTimedOut("too slow"), "acquisition.out_of_time"),
    ],
)
def test_registry_failures_keep_their_own_signal(config, error, signal):
    fetcher = FakeFetcher({f"{REGISTRY}/express": error})
    result = acquire_registry(parse_spec("express"), config, fetcher)
    assert not result.complete
    assert [f.signal_id for f in result.findings] == [signal]


# Without the document that has all versions


@pytest.mark.parametrize("selector", ["", "@1.0.0", "@latest"])
def test_a_package_with_too_large_a_document_is_still_read(config, selector):
    fetcher = serve_too_large("bs-fixture-benign", {"0.9.0": b"never downloaded", "1.0.0": BENIGN})
    result = acquire_registry(parse_spec(f"bs-fixture-benign{selector}"), config, fetcher)
    assert result.identity.spec == "bs-fixture-benign@1.0.0"
    assert result.contents.get("package/index.js") is not None
    assert result.artifact.integrity_verified
    assert result.manifests.listed is not None
    # What was read is fine, but nothing is known about the past.
    assert not result.complete
    assert result.history is None
    [finding] = result.findings
    assert (finding.signal_id, finding.severity) == ("acquisition.history_unavailable", "info")
    assert finding.evidence[0].excerpt == "too big"


def test_too_many_parts_are_too_large_too(config):
    entry = _benign_doc()["versions"]["1.0.0"]
    doc = _benign_doc()
    doc["keywords"] = ["x"] * 1000
    fetcher = _serve_doc(doc)
    fetcher.responses[f"{REGISTRY}/bs-fixture-benign/latest"] = json.dumps(entry).encode()
    limits = dataclasses.replace(config.limits, max_packument_parts=500)
    small = dataclasses.replace(config, limits=limits)
    result = acquire_registry(parse_spec("bs-fixture-benign"), small, fetcher)
    assert [f.signal_id for f in result.findings] == ["acquisition.history_unavailable"]
    assert "over the 500 cap" in result.findings[0].evidence[0].excerpt
    assert result.contents is not None


def test_the_large_document_is_gone_before_the_small_one_is_asked_for(config):
    gone = []

    class Document(bytes):
        def __del__(self):
            gone.append(True)

    class Registry(FakeFetcher):
        def get(self, url, **options):
            if url.endswith("/bs-fixture-benign"):
                return Document(b"," * 1000)
            if url.endswith("/latest"):
                assert gone
            return super().get(url, **options)

    fetcher = Registry(serve_too_large("bs-fixture-benign", {"1.0.0": BENIGN}).responses)
    limits = dataclasses.replace(config.limits, max_packument_parts=500)
    small = dataclasses.replace(config, limits=limits)
    result = acquire_registry(parse_spec("bs-fixture-benign"), small, fetcher)
    assert result.contents is not None


def test_a_file_that_names_another_package_is_reported_beside_the_missing_history(config):
    fields = {"name": "bs-fixture-other", "version": "1.0.0"}
    tarball = make_tgz([Member("package/package.json", json.dumps(fields).encode())])
    fetcher = serve_too_large("bs-fixture-benign", {"1.0.0": tarball})
    result = acquire_registry(parse_spec("bs-fixture-benign"), config, fetcher)
    signals = [f.signal_id for f in result.findings]
    assert signals == ["manifest.identity_mismatch", "acquisition.history_unavailable"]


@pytest.mark.parametrize(
    ("error", "signal"),
    [
        (ResponseTooLarge("still too big"), "archive.limit_exceeded"),
        (FetchError("HTTP 500"), "acquisition.registry_unreachable"),
        (FetchTimedOut("too slow"), "acquisition.out_of_time"),
        (RedirectRefused("redirect"), "acquisition.redirect_refused"),
    ],
)
def test_the_second_failure_decides_the_signal_and_the_report_has_both(config, error, signal):
    fetcher = serve_too_large("bs-fixture-benign", {"1.0.0": BENIGN})
    fetcher.responses[f"{REGISTRY}/bs-fixture-benign/1.0.0"] = error
    result = acquire_registry(parse_spec("bs-fixture-benign@1.0.0"), config, fetcher)
    assert (result.complete, result.contents) == (False, None)
    assert [f.signal_id for f in result.findings] == [signal]
    detail = result.stages[0].detail
    assert str(error) in detail and detail.endswith("too big")
    assert len(fetcher.requests) == 2


def test_a_version_missing_from_a_large_package_is_raised_for_the_cli(config):
    fetcher = serve_too_large("bs-fixture-benign", {"1.0.0": BENIGN})
    with pytest.raises(VersionNotFound):
        acquire_registry(parse_spec("bs-fixture-benign@2.0.0"), config, fetcher)


@pytest.mark.parametrize(
    "error", [FetchError("HTTP 500"), RedirectRefused("redirect"), FetchTimedOut("too slow")]
)
def test_only_a_size_limit_leads_to_a_second_question(config, error):
    fetcher = serve_too_large("bs-fixture-benign", {"1.0.0": BENIGN})
    fetcher.responses[f"{REGISTRY}/bs-fixture-benign"] = error
    result = acquire_registry(parse_spec("bs-fixture-benign"), config, fetcher)
    assert result.contents is None
    assert len(fetcher.requests) == 1


def test_an_unusable_document_is_not_replaced_by_a_smaller_one(config):
    fetcher = serve_too_large("bs-fixture-benign", {"1.0.0": BENIGN})
    fetcher.responses[f"{REGISTRY}/bs-fixture-benign"] = b"not json"
    result = acquire_registry(parse_spec("bs-fixture-benign"), config, fetcher)
    assert [f.signal_id for f in result.findings] == ["acquisition.registry_invalid"]
    assert len(fetcher.requests) == 1


@pytest.mark.parametrize(
    ("name", "version"),
    [("bs-fixture-other", "1.0.0"), ("bs-fixture-benign", "2.0.0"), ("bs-fixture-benign", None)],
)
def test_tarball_naming_another_package_or_version_is_an_incomplete_scan(config, name, version):
    fields = {"name": name} if version is None else {"name": name, "version": version}
    tarball = make_tgz(
        [
            Member("package/package.json", json.dumps(fields).encode()),
            Member("package/index.js", b"module.exports = 1;\n"),
        ]
    )
    fetcher = serve("bs-fixture-benign", {"1.0.0": tarball})
    result = acquire_registry(parse_spec("bs-fixture-benign"), config, fetcher)
    assert not result.complete
    assert [f.signal_id for f in result.findings] == ["manifest.identity_mismatch"]
    assert result.artifact.identity.spec == "bs-fixture-benign@1.0.0"


def test_a_hostile_version_in_the_tarball_is_compared_in_linear_time(config):
    fields = {"name": "bs-fixture-benign", "version": "+" * 100_000 + "\nx"}
    tarball = make_tgz([Member("package/package.json", json.dumps(fields).encode())])
    fetcher = serve("bs-fixture-benign", {"1.0.0": tarball})
    started = time.perf_counter()
    result = acquire_registry(parse_spec("bs-fixture-benign"), config, fetcher)
    assert time.perf_counter() - started < 10  # well under a second; minutes if quadratic
    assert [f.signal_id for f in result.findings] == ["manifest.identity_mismatch"]


@pytest.mark.parametrize("version", ["v1.0.0", "1.0.0+build.7", "= v1.0.0+build.7"])
def test_version_parts_npm_cleans_on_publish_are_not_a_mismatch(config, version):
    fields = {"name": "bs-fixture-benign", "version": version}
    tarball = make_tgz([Member("package/package.json", json.dumps(fields).encode())])
    result = acquire_registry(
        parse_spec("bs-fixture-benign"), config, serve("bs-fixture-benign", {"1.0.0": tarball})
    )
    assert result.complete
    assert result.findings == ()


# The file that npm planned


def planned(data=BENIGN, version="1.0.0", integrity=None, name="bs-fixture-benign"):
    file = f"{name}-{version}.tgz"
    url = f"{REGISTRY}/{name}/-/{file}"
    return PlannedPackage(name, version, file, url, integrity or compute_sri(data), True)


def acquire(package, fetcher, config, kind=AskedNpm, installer="npm 11.0.0"):
    asked = kind(parse_spec(package.name), REGISTRY)
    return asked.acquire(package, installer, config, fetcher, None, NO_DEADLINE)


def served_dist(fetcher, **changes):
    """Change what the registry says about the file."""
    url = f"{REGISTRY}/bs-fixture-benign"
    doc = json.loads(fetcher.responses[url])
    dist = doc["versions"]["1.0.0"]["dist"]
    dist.update(changes)
    doc["versions"]["1.0.0"]["dist"] = {k: v for k, v in dist.items() if v is not None}
    fetcher.responses[url] = json.dumps(doc).encode()
    return fetcher


def test_the_planned_file_is_verified_and_read(config):
    # Not the newest version, which is what a look at the registry alone would give.
    fetcher = serve("bs-fixture-benign", {"1.0.0": BENIGN, "2.0.0": b"never downloaded"})
    package = planned()
    result = acquire(package, fetcher, config)
    assert result.complete
    assert result.artifact.identity.spec == "bs-fixture-benign@1.0.0"
    assert (result.artifact.integrity, result.artifact.integrity_verified) == (
        package.integrity,
        True,
    )
    assert result.stages[0].detail == "npm 11.0.0 chose bs-fixture-benign@1.0.0"
    assert result.history is not None
    assert fetcher.requests == [f"{REGISTRY}/bs-fixture-benign", package.url]


def test_bun_gets_the_same_packages_and_the_scan_keeps_their_files(config):
    fetcher = serve("bs-fixture-benign", {"1.0.0": BENIGN})
    result = acquire(planned(), fetcher, config, AskedBun, "bun 1.5.0")
    identity = result.identity
    assert (identity.package_manager, identity.ecosystem) == ("bun", "npm")
    assert result.stages[0].detail == "bun 1.5.0 chose bs-fixture-benign@1.0.0"
    spec = parse_spec("bs-fixture-benign")
    for asked in (AskedBun(spec, REGISTRY), AskedNpm(spec, REGISTRY)):
        assert set(asked.files_of(result.contents)) == {"package.json", "index.js"}


@pytest.mark.parametrize(
    ("integrity", "dist"),
    [
        (compute_sri(b"other bytes"), {}),
        (
            f"{compute_sri(b'other bytes')} {compute_sri(BENIGN, 'sha1')}",
            {"shasum": hashlib.sha1(BENIGN).hexdigest()},
        ),
        (compute_sri(b"other bytes", "sha1"), {"shasum": hashlib.sha1(BENIGN).hexdigest()}),
        (None, {"integrity": compute_sri(BENIGN, "sha256")}),
        (None, {"integrity": "sha512-broken", "shasum": hashlib.sha1(BENIGN).hexdigest()}),
        (None, {"integrity": None, "shasum": hashlib.sha1(BENIGN).hexdigest()}),
        (None, {"integrity": None, "shasum": "zz"}),
        (None, {"integrity": None}),
    ],
)
def test_the_registry_has_to_confirm_the_planned_hash(config, integrity, dist):
    fetcher = served_dist(serve("bs-fixture-benign", {"1.0.0": BENIGN}), **dist)
    result = acquire(planned(integrity=integrity), fetcher, config)
    assert (result.complete, result.artifact) == (False, None)
    assert "the registry has another hash for bs-fixture-benign@1.0.0" in result.stages[0].detail
    assert len(fetcher.requests) == 1


@pytest.mark.parametrize("kind", [AskedNpm, AskedBun])
def test_the_planned_file_is_read_without_the_history_too(config, kind):
    fetcher = serve_too_large("bs-fixture-benign", {"1.0.0": BENIGN, "2.0.0": b"not downloaded"})
    result = acquire(planned(), fetcher, config, kind)
    assert result.contents is not None
    assert result.artifact.integrity_verified
    assert not result.complete
    assert [f.signal_id for f in result.findings] == ["acquisition.history_unavailable"]


def test_the_document_of_a_version_has_to_confirm_the_planned_hash_too(config):
    fetcher = serve_too_large("bs-fixture-benign", {"1.0.0": BENIGN})
    result = acquire(planned(integrity=compute_sri(b"other bytes")), fetcher, config)
    assert (result.complete, result.artifact) == (False, None)
    assert "the registry has another hash" in result.stages[0].detail


@pytest.mark.parametrize("listed", [compute_sri(BENIGN), None])
def test_an_old_lockfile_can_have_only_a_sha1(config, listed):
    dist = {"shasum": hashlib.sha1(BENIGN).hexdigest(), "integrity": listed}
    fetcher = served_dist(serve("bs-fixture-benign", {"1.0.0": BENIGN}), **dist)
    result = acquire(planned(integrity=compute_sri(BENIGN, "sha1")), fetcher, config)
    assert [f.signal_id for f in result.findings] == ["integrity.weak_sha1"]
    assert (result.complete, result.artifact.integrity_verified) == (True, True)


def test_bytes_have_to_match_the_plan_and_the_registry(config):
    fetcher = serve("bs-fixture-benign", {"1.0.0": BENIGN})
    fetcher.responses[planned().url] = b"other bytes"
    result = acquire(planned(), fetcher, config)
    assert [f.signal_id for f in result.findings] == ["integrity.mismatch"]
    assert result.contents is None
    found = Resolution("x", "1.0.0", "", compute_sri(BENIGN), None)
    assert _verify_planned(BENIGN, compute_sri(BENIGN), found).ok
    assert _verify_planned(BENIGN, compute_sri(b"other bytes"), found).status == "mismatch"
    assert _verify_planned(b"other bytes", compute_sri(b"other bytes"), found).status == "mismatch"


@pytest.mark.parametrize("package", [planned(version="1.0.1"), planned(name="nobody")])
def test_a_planned_package_that_the_registry_does_not_have_is_no_usage_error(config, package):
    result = acquire_planned(
        package, "npm 11.0.0", config, serve("bs-fixture-benign", {"1.0.0": BENIGN})
    )
    assert not result.complete
    assert [f.signal_id for f in result.findings] == ["acquisition.registry_invalid"]
    assert f"npm 11.0.0 chose {package.name}@{package.version}, but" in result.stages[0].detail
