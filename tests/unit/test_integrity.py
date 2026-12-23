import base64
import hashlib

import pytest

from boomstack.acquisition.integrity import (
    compute_sri,
    integrity_finding,
    parse_sri,
    verify,
    verify_sha256,
)
from boomstack.models import Severity

DATA = b"package bytes"
OTHER = b"tampered bytes"


def sri(algorithm, data=DATA):
    return f"{algorithm}-{base64.b64encode(hashlib.new(algorithm, data).digest()).decode()}"


def test_express_integrity_format_round_trips():
    value = compute_sri(DATA)
    assert value.startswith("sha512-")
    assert parse_sri(value)["sha512"] == [hashlib.sha512(DATA).digest()]


@pytest.mark.parametrize("algorithm", ["sha512", "sha384", "sha256"])
def test_strong_hashes_verify(algorithm):
    result = verify(DATA, sri(algorithm), None)
    assert (result.status, result.algorithm, result.ok) == ("verified", algorithm, True)
    assert integrity_finding(result) is None


def test_mismatch_is_critical():
    result = verify(OTHER, sri("sha512"), None)
    assert result.status == "mismatch"
    assert not result.ok
    finding = integrity_finding(result)
    assert (finding.signal_id, finding.severity) == ("integrity.mismatch", Severity.CRITICAL)


def test_strongest_algorithm_decides():
    # A matching weak hash cannot rescue a mismatching strong one.
    value = f"{sri('sha1')} {sri('sha512', OTHER)}"
    assert verify(DATA, value, None).status == "mismatch"


def test_any_listed_digest_of_the_strongest_algorithm_may_match():
    value = f"{sri('sha512', OTHER)} {sri('sha512')}?opt"
    assert verify(DATA, value, None).status == "verified"


def test_sha1_only_is_accepted_but_reported():
    for result in (
        verify(DATA, sri("sha1"), None),
        verify(DATA, None, hashlib.sha1(DATA).hexdigest()),
    ):
        assert result.status == "weak_sha1"
        assert integrity_finding(result).signal_id == "integrity.weak_sha1"
    assert verify(OTHER, None, hashlib.sha1(DATA).hexdigest()).status == "mismatch"


@pytest.mark.parametrize("value", [None, ""])
def test_missing_record(value):
    result = verify(DATA, value, None)
    assert result.status == "missing"
    finding = integrity_finding(result)
    assert (finding.signal_id, finding.severity) == ("integrity.missing", Severity.HIGH)


@pytest.mark.parametrize("value", ["md5-abc", "sha512-not*base64", "sha512-" + "A" * 8])
def test_uncheckable_record_is_never_treated_as_verified(value):
    result = verify(DATA, value, None)
    assert result.status == "unverifiable"
    assert integrity_finding(result).signal_id == "integrity.missing"


def test_sha256_hex_is_always_computed():
    assert verify(DATA, None, None).sha256 == hashlib.sha256(DATA).hexdigest()


@pytest.mark.parametrize("value", ["md5-abc", "sha512-not*base64"])
def test_shasum_never_rescues_an_uncheckable_integrity_value(value):
    result = verify(DATA, value, hashlib.sha1(DATA).hexdigest())
    assert result.status == "unverifiable"
    assert integrity_finding(result).signal_id == "integrity.missing"


@pytest.mark.parametrize("shasum", ["\x80", "not-a-digest", "ab" * 19])
def test_malformed_shasum_is_unverifiable(shasum):
    assert verify(DATA, None, shasum).status == "unverifiable"


@pytest.mark.parametrize(
    "broken",
    [
        "sha512-not*base64",
        "sha512-" + "A" * 8,
        "sha512-",
        "sha512",
        sri("sha512").replace("sha512", "SHA512", 1),
    ],
)
def test_a_broken_stronger_token_is_never_rescued_by_a_matching_sha1(broken):
    value = f"{broken} {sri('sha1')}"
    assert parse_sri(value) == {}
    result = verify(DATA, value, None)
    assert (result.status, result.ok) == ("unverifiable", False)
    assert integrity_finding(result).signal_id == "integrity.missing"


def test_a_broken_token_spoils_the_whole_value_even_next_to_a_good_sha512():
    assert verify(DATA, f"{sri('sha512')} sha1-not*base64", None).status == "unverifiable"


def test_an_algorithm_npm_does_not_use_is_skipped_as_sri_requires():
    assert verify(DATA, f"md5-abc {sri('sha1')}", None).status == "weak_sha1"
    assert verify(DATA, f"md5-abc {sri('sha512')}", None).status == "verified"


HEX = hashlib.sha256(DATA).hexdigest()


@pytest.mark.parametrize("digest", [HEX, HEX.upper()])
def test_the_digest_of_a_pypi_file_verifies(digest):
    result = verify_sha256(DATA, digest)
    assert (result.status, result.algorithm, result.ok) == ("verified", "sha256", True)
    assert result.sha256 == HEX
    assert integrity_finding(result) is None


def test_another_pypi_file_is_a_mismatch_that_shows_both_digests():
    result = verify_sha256(OTHER, HEX)
    assert (result.status, result.ok) == ("mismatch", False)
    finding = integrity_finding(result)
    assert (finding.signal_id, finding.severity) == ("integrity.mismatch", Severity.CRITICAL)
    (evidence,) = finding.evidence
    assert evidence.location == "hashes.sha256"
    assert evidence.excerpt == f"expected {HEX}; got {hashlib.sha256(OTHER).hexdigest()}"


@pytest.mark.parametrize(
    ("digest", "status"),
    [
        (None, "missing"),
        ("", "missing"),
        (HEX[:-1], "unverifiable"),
        (HEX + "0", "unverifiable"),
        ("g" * 64, "unverifiable"),
        ("\u0661" * 64, "unverifiable"),
        (hashlib.sha1(DATA).hexdigest(), "unverifiable"),
        (sri("sha256"), "unverifiable"),
        (f"{HEX} {HEX}", "unverifiable"),
    ],
)
def test_a_pypi_file_without_a_usable_digest_is_never_verified(digest, status):
    result = verify_sha256(DATA, digest)
    assert (result.status, result.algorithm, result.ok) == (status, None, False)
    assert integrity_finding(result).signal_id == "integrity.missing"
