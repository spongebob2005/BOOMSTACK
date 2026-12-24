"""Verify downloaded bytes against the registry's integrity record.

npm records Subresource Integrity strings (``sha512-<base64>``, possibly several hashes separated
by spaces) and, for old packages, only a sha1 ``shasum``. The strongest algorithm present decides:
a weaker hash that happens to match cannot rescue a mismatch on a stronger one. A sha1-only match
is accepted but reported, because sha1 collisions are practical. The legacy ``shasum`` field is
used only when there is no ``integrity`` string at all: an ``integrity`` value that cannot be
checked, in whole or in part, is reported as unverifiable, never rescued by a sha1 match.

PyPI gives one sha256 digest per file. pip installs a file without one unchecked; here a digest that
is absent or malformed is reported, as it is for npm. Comparison is constant-time.

Verification happens before the archive is parsed, so bytes that differ from the registry's own
record are never analysed or installed.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import re
from dataclasses import dataclass
from typing import Literal

from ..models import Evidence, PluginFinding, Severity

ACQUISITION_PLUGIN_ID = "acquisition"
ACQUISITION_VERSION = "0.1.0"

# Strongest first.
_ALGORITHMS = ("sha512", "sha384", "sha256", "sha1")
_SHA1_HEX_RE = re.compile(r"[0-9a-f]{40}")
_SHA256_HEX_RE = re.compile(r"[0-9a-f]{64}")

IntegrityStatus = Literal["verified", "weak_sha1", "missing", "unverifiable", "mismatch"]


@dataclass(frozen=True, slots=True)
class IntegrityResult:
    status: IntegrityStatus
    algorithm: str | None  # algorithm the decision was based on
    expected: str  # the registry's value, as given (SRI string or hex digest)
    computed: str  # what the bytes have instead, for a report of a mismatch
    sha256: str  # hex, for audit keys
    record: str = "dist.integrity"  # where the registry's answer has the value

    @property
    def ok(self) -> bool:
        return self.status in ("verified", "weak_sha1")


def compute_sri(data: bytes, algorithm: str = "sha512") -> str:
    digest = hashlib.new(algorithm, data).digest()
    return f"{algorithm}-{base64.b64encode(digest).decode('ascii')}"


def sha256_sri(digest: str | None) -> str:
    """A hex digest from PyPI's index in SRI form. Anything malformed is returned as it is."""
    text = digest or ""
    if not _SHA256_HEX_RE.fullmatch(text.lower()):
        return text
    return f"sha256-{base64.b64encode(bytes.fromhex(text)).decode('ascii')}"


def parse_sri(value: str) -> dict[str, list[bytes]]:
    """Decoded digests per supported algorithm, or ``{}`` if any of them is malformed.

    Tokens of algorithms this module does not know are skipped, as SRI requires. A token that
    names a supported algorithm but does not decode to a digest of the right size makes the whole
    value unusable: dropping it instead would let a weaker hash in the same string decide, so a
    broken sha512 next to a matching sha1 would count as a sha1 match. The algorithm name is
    compared case-insensitively for the same reason: ``SHA512-...`` is refused, not skipped.
    """
    hashes: dict[str, list[bytes]] = {}
    for token in value.split():
        name, sep, rest = token.partition("-")
        if name.lower() not in _ALGORITHMS:
            continue
        if not sep or name not in _ALGORITHMS:
            return {}
        encoded = rest.split("?", 1)[0]  # SRI allows "?options" after the digest
        try:
            digest = base64.b64decode(encoded, validate=True)
        except (binascii.Error, ValueError):
            return {}
        if len(digest) != hashlib.new(name).digest_size:
            return {}
        hashes.setdefault(name, []).append(digest)
    return hashes


def verify(data: bytes, integrity: str | None, shasum: str | None) -> IntegrityResult:
    computed = compute_sri(data)
    sha256 = hashlib.sha256(data).hexdigest()

    def result(status: IntegrityStatus, algorithm: str | None, expected: str) -> IntegrityResult:
        return IntegrityResult(status, algorithm, expected, computed, sha256)

    hashes = parse_sri(integrity or "")
    for algorithm in _ALGORITHMS[:-1]:
        if algorithm in hashes:
            actual = hashlib.new(algorithm, data).digest()
            matched = any(hmac.compare_digest(actual, d) for d in hashes[algorithm])
            return result("verified" if matched else "mismatch", algorithm, integrity or "")

    # npm's legacy shasum is sha1. It is only compared, and a match is reported as weak.
    sha1 = hashlib.new("sha1", data)  # noqa: S324
    if "sha1" in hashes:
        matched = any(hmac.compare_digest(sha1.digest(), d) for d in hashes["sha1"])
        return result("weak_sha1" if matched else "mismatch", "sha1", integrity or "")
    if shasum and not (integrity or "").strip():
        expected = shasum.strip().lower()
        if not _SHA1_HEX_RE.fullmatch(expected):
            # Registry text of any shape can arrive here; only a real sha1 digest is compared.
            return result("unverifiable", None, shasum)
        matched = hmac.compare_digest(sha1.hexdigest(), expected)
        return result("weak_sha1" if matched else "mismatch", "sha1", shasum)

    if integrity:
        # Present but in no form we can check: treat like a missing record, never as verified.
        return result("unverifiable", None, integrity)
    return result("missing", None, "")


def verify_sha256(data: bytes, digest: str | None) -> IntegrityResult:
    """Check a file against the sha256 digest that PyPI's index lists for it."""
    actual = hashlib.sha256(data).hexdigest()
    expected = digest or ""
    status: IntegrityStatus
    if not expected:
        status = "missing"
    elif not _SHA256_HEX_RE.fullmatch(expected.lower()):
        status = "unverifiable"
    else:
        matched = hmac.compare_digest(actual, expected.lower())
        status = "verified" if matched else "mismatch"
    algorithm = "sha256" if status in ("verified", "mismatch") else None
    return IntegrityResult(status, algorithm, expected, actual, actual, "hashes.sha256")


def integrity_finding(result: IntegrityResult) -> PluginFinding | None:
    """The finding to report for a registry download, or None when the bytes verified cleanly."""
    if result.status == "verified":
        return None
    if result.status == "mismatch":
        signal, severity = "integrity.mismatch", Severity.CRITICAL
        text = "The downloaded bytes do not match the registry's integrity record."
        excerpt = f"expected {result.expected}; got {result.computed}"
    elif result.status == "weak_sha1":
        signal, severity = "integrity.weak_sha1", Severity.MEDIUM
        text = "Only a sha1 checksum was available; it matched, but sha1 is a weak hash."
        excerpt = f"sha1 {result.expected}"
    else:
        signal, severity = "integrity.missing", Severity.HIGH
        text = "The registry gave no integrity record that could be checked."
        excerpt = result.expected
    return PluginFinding(
        plugin_id=ACQUISITION_PLUGIN_ID,
        plugin_version=ACQUISITION_VERSION,
        status="finding",
        signal_id=signal,
        severity=severity,
        confidence=1.0,
        evidence=(Evidence("metadata", result.record, excerpt),),
        explanation=text,
    )
