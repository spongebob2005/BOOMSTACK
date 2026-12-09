"""Property tests: hostile or broken input must end in a handled result, never a crash.

Each component that reads network or package data is given arbitrary input and may only answer in
its documented ways. An unexpected exception type would stop a scan without a report, so it fails
the test even when the input is nonsense.
"""

import gzip
import json

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from boomstack.acquisition.acquire import acquire_registry
from boomstack.acquisition.fetch import RequestsFetcher, UrlRefused
from boomstack.acquisition.integrity import verify
from boomstack.acquisition.unpack import read_archive
from boomstack.config import load_config
from boomstack.ecosystems.npm.registry import (
    PackageNotFound,
    RegistryError,
    VersionNotFound,
    resolve,
)
from boomstack.ecosystems.npm.spec import parse_spec
from tests.conftest import REGISTRY, FakeFetcher
from tests.fixtures.build_fixtures import build

CONFIG = load_config()
BENIGN_TAR = gzip.decompress(build("bs-fixture-benign"))
FUZZ = settings(max_examples=300, deadline=None, suppress_health_check=[HealthCheck.too_slow])

json_values = st.recursive(
    st.none() | st.booleans() | st.integers() | st.text(max_size=20),
    lambda children: (
        st.lists(children, max_size=4) | st.dictionaries(st.text(max_size=10), children, max_size=4)
    ),
    max_leaves=30,
)


def packument_like():
    """Documents shaped roughly like a packument, so the deeper checks are reached too."""
    entry = st.fixed_dictionaries(
        {},
        optional={
            "name": st.sampled_from(["express", "other"]) | json_values,
            "version": st.sampled_from(["1.0.0", "2.0.0"]) | json_values,
            "dist": st.fixed_dictionaries(
                {},
                optional={
                    "tarball": st.text(max_size=40) | json_values,
                    "integrity": st.text(max_size=40) | json_values,
                    "shasum": st.text(max_size=40) | json_values,
                },
            )
            | json_values,
        },
    )
    return st.fixed_dictionaries(
        {},
        optional={
            "name": st.sampled_from(["express", "other"]) | json_values,
            "dist-tags": st.dictionaries(st.sampled_from(["latest", "next"]), json_values)
            | json_values,
            "versions": st.dictionaries(st.sampled_from(["1.0.0", "2.0.0", "x"]), entry)
            | json_values,
        },
    )


@FUZZ
@given(doc=packument_like() | json_values, spec=st.sampled_from(["express", "express@1.0.0"]))
def test_resolve_only_raises_registry_errors(doc, spec):
    if not isinstance(doc, dict):
        return
    try:
        resolution = resolve(parse_spec(spec), doc)
    except RegistryError:
        return
    assert resolution.name == "express"
    assert isinstance(resolution.tarball_url, str)


@FUZZ
@given(url=st.text(max_size=80) | st.from_regex(r"https://[^/]{0,30}/[a-z]{0,10}", fullmatch=True))
def test_url_check_only_refuses(url):
    fetcher = RequestsFetcher(REGISTRY, connect_timeout_s=1, read_timeout_s=1)
    try:
        fetcher.check_url(url)
    except UrlRefused:
        return


@FUZZ
@given(
    data=st.binary(max_size=64),
    integrity=st.none() | st.text(max_size=120),
    shasum=st.none() | st.text(max_size=60),
)
def test_integrity_check_always_returns_a_status(data, integrity, shasum):
    result = verify(data, integrity, shasum)
    assert result.status in ("verified", "weak_sha1", "missing", "unverifiable", "mismatch")


@FUZZ
@given(data=st.binary(max_size=2048))
def test_archive_reader_never_raises_on_arbitrary_bytes(data):
    contents = read_archive(data, CONFIG.limits)
    assert not contents.complete


@FUZZ
@given(
    edits=st.lists(st.tuples(st.integers(0, len(BENIGN_TAR) - 1), st.integers(0, 255)), max_size=8)
)
def test_archive_reader_never_raises_on_damaged_tarballs(edits):
    raw = bytearray(BENIGN_TAR)
    for offset, value in edits:
        raw[offset] = value
    read_archive(gzip.compress(bytes(raw)), CONFIG.limits)


@FUZZ
@given(doc=packument_like() | json_values, raw=st.none() | st.binary(max_size=200))
def test_acquisition_ends_in_a_result_or_a_usage_error(doc, raw):
    body = raw if raw is not None else json.dumps(doc).encode()
    fetcher = FakeFetcher({f"{REGISTRY}/express": body})
    try:
        result = acquire_registry(parse_spec("express"), CONFIG, fetcher)
    except (PackageNotFound, VersionNotFound):
        return
    # Nothing here serves a tarball that matches, so no scan can be complete.
    assert not result.complete
    assert result.findings
