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
# "types-setuptools==67.2.0.1" and "lz4 >= 1.7.4.2" ask for a version, which can have four numbers.
_REQUIREMENT_RE = re.compile(r"[\w\])][ \t]*(?:[=!<>~]=|===)[ \t]*\Z")
_MAX_OPERATOR_CHARS = 10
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

# Download tools and download calls only: a URL on its own (printed by echo, say) is recorded but
# is not a download.
DOWNLOAD_RE = re.compile(
    r"\b(?:curl|wget|invoke-webrequest|invoke-restmethod|iwr|irm|certutil|bitsadmin|nc|ncat|"
    r"netcat|ftp|tftp|scp|start-bitstransfer|downloadstring|downloadfile|downloaddata|"
    r"net\.webclient|urlopen|urlretrieve)\b|\bgit\s+(?:clone|fetch|pull)\b|/dev/(?:tcp|udp)/",
    re.IGNORECASE,
)
# Output piped into an interpreter, a fetch run through command substitution, or PowerShell's
# Invoke-Expression. Combined with a network fetch in the same command, this is download-and-run.
EXEC_SINK_RE = re.compile(
    r"\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|ksh|node|python[0-9.]*|perl|ruby|php|pwsh|powershell|"
    r"iex|cmd)\b|\$\(\s*(?:curl|wget)\b|`\s*(?:curl|wget)\b|\b(?:iex|invoke-expression)\b",
    re.IGNORECASE,
)
# A command that fetches something, in a text that may be about anything: a tool counts only where a
# command starts, so that a sentence with "curl" in it does not. The tool can also be all there is,
# as in ["curl", "-o", ...].
_FETCH_RE = re.compile(
    r"(?:^|[;&|(`'\"\n])[ \t]*+(?:sudo[ \t]++)?(?:[\w.:/\\-]*[/\\])?"
    r"(?:(?:curl|wget|iwr|certutil|bitsadmin)(?:\.exe)?(?=[\s'\"]|$)|"
    r"git[ \t]++(?:clone|fetch|pull)\b)"
    r"|\b(?:invoke-webrequest|invoke-restmethod|start-bitstransfer|downloadstring|downloadfile|"
    r"downloaddata|net\.webclient)\b|/dev/(?:tcp|udp)/",
    re.IGNORECASE,
)
# "pip install ." builds what is there already.
_INSTALL_RE = re.compile(
    r"(?:\b(?:pip[0-9.]*|conda|mamba|npm|pipx)(?:\.exe)?|-m[ \t]++pip|\buv(?:[ \t]++pip)?)[ \t]++"
    r"(?:install|add|i)(?:[ \t]++-\S++)*+[ \t]++(?![.~/\\-])\S|\beasy_install[ \t]++\w",
    re.IGNORECASE,
)
# What Python loads from the folder of installed packages whenever it starts.
_STARTUP_NAME_RE = re.compile(
    r"(?:[\w.-]*\.(?:pth|start)|(?:site|user)customize\.py)\Z", re.IGNORECASE
)
_BASE64_RE = re.compile(r"[A-Za-z0-9+/]+={0,2}")
MIN_BASE64_CHARS = 24
_MAX_FILE_NAME = 100
# Longer strings are almost always embedded assets (fonts, images); checking them costs time and
# finds nothing the shorter test would not.
_MAX_BASE64_CHARS = 1_000_000


def public_ipv4_literals(text: str) -> list[str]:
    found = []
    for match in _IPV4_RE.finditer(text):
        before = text[max(0, match.start() - _MAX_OPERATOR_CHARS) : match.start()]
        if _REQUIREMENT_RE.search(before):
            continue
        address = ipaddress.ip_address(match.group(0))
        if not any(address in network for network in _UNREMARKABLE_NETWORKS):
            found.append(match.group(0))
    return found


def url_hosts(text: str) -> list[str]:
    return [m.group(1).lower() for m in _URL_RE.finditer(text)]


def sensitive_paths(text: str) -> list[str]:
    return [m.group(0) for m in _SENSITIVE_RE.finditer(text)]


def download_commands(text: str) -> list[str]:
    """The lines that hold a shell command which downloads something and runs it."""
    if not EXEC_SINK_RE.search(text):
        return []
    lines = (line for line in text.splitlines() if EXEC_SINK_RE.search(line))
    return [line for line in lines if DOWNLOAD_RE.search(line)]


def has_fetch_command(text: str) -> bool:
    return bool(_FETCH_RE.search(text))


def installs_packages(command: str) -> bool:
    """Whether a shell command installs packages that are not part of this one."""
    return bool(_INSTALL_RE.search(command))


def startup_name(text: str) -> str:
    """The name of a start-up file of Python at the end of a path, or ""."""
    match = _STARTUP_NAME_RE.search(text[-_MAX_FILE_NAME:])
    return match.group(0) if match else ""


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
