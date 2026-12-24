"""Text patterns shared by the install-script and JavaScript analysers.

Every regular expression here is a plain alternation or a bounded character class, with no nested
quantifiers, so matching time stays linear in the input even for hostile text.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import re

_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
# ASCII because \d also matches the digits of other scripts, which are not part of an address.
_IPV4_RE = re.compile(rf"(?<![\d.])(?:{_OCTET}\.){{3}}{_OCTET}(?![\d.])", re.ASCII)
_URL_RE = re.compile(r"\b(?:https?|wss?|ftp)://([A-Za-z0-9.-]{1,253})", re.IGNORECASE)

# Addresses that say nothing about where data goes: unspecified, loopback, private (RFC 1918),
# link-local, multicast and broadcast. The documentation ranges of RFC 5737 are deliberately not
# excluded, although Python's ipaddress calls them private: the test packages use them so that the
# signal fires without naming a real host.
_UNREMARKABLE_NETWORKS = tuple(
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "224.0.0.0/4",
        "255.255.255.255/32",
    )
)

# Files whose content is credentials or shell start-up code. "/bin/sh" (in MalPacDetector's list) is
# left out: benign packages name it whenever they spawn a shell.
SENSITIVE_PATHS: tuple[str, ...] = (
    "/etc/passwd",
    "/etc/shadow",
    "/etc/hosts",
    ".bashrc",
    ".zshrc",
    ".bash_profile",
    ".ssh/",
    "id_rsa",
    "id_ed25519",
    ".npmrc",
    ".pypirc",
    ".aws/credentials",
    ".git-credentials",
    ".netrc",
)
_SENSITIVE_RE = re.compile("|".join(re.escape(p) for p in SENSITIVE_PATHS), re.IGNORECASE)

_BASE64_RE = re.compile(r"[A-Za-z0-9+/]+={0,2}")
MIN_BASE64_CHARS = 24
# Longer strings are almost always embedded assets (fonts, images); checking them costs time and
# finds nothing the shorter test would not.
_MAX_BASE64_CHARS = 1_000_000


def public_ipv4_literals(text: str) -> list[str]:
    found = []
    for match in _IPV4_RE.finditer(text):
        address = ipaddress.ip_address(match.group(0))
        if not any(address in network for network in _UNREMARKABLE_NETWORKS):
            found.append(match.group(0))
    return found


def url_hosts(text: str) -> list[str]:
    return [m.group(1).lower() for m in _URL_RE.finditer(text)]


def sensitive_paths(text: str) -> list[str]:
    return [m.group(0) for m in _SENSITIVE_RE.finditer(text)]


def is_base64_payload(value: str) -> bool:
    """True for a string that is strict base64 of mostly printable text.

    Stricter than "alphanumeric with a length divisible by four": that test matches identifiers
    and hex digests. Here the string must decode, and the decoded bytes must look like text or
    code, which is what an encoded payload is.
    """
    value = value.strip()
    if not MIN_BASE64_CHARS <= len(value) <= _MAX_BASE64_CHARS or len(value) % 4:
        return False
    if not _BASE64_RE.fullmatch(value):
        return False
    try:
        decoded = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return False
    printable = sum(1 for b in decoded if 32 <= b < 127 or b in (9, 10, 13))
    return printable >= 0.9 * len(decoded)


def base64_tokens(text: str) -> list[str]:
    """Whitespace- or quote-separated tokens of ``text`` that are base64 payloads."""
    return [t for t in re.split(r"[\s'\"`;|&()]+", text) if t and is_base64_payload(t)]
