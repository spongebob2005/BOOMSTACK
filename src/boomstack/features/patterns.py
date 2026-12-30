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
    # Not "curl-config", "curl/lib/x.c" and "scp.c", but Debian has a "nc.traditional". The last
    # part is for lists of programs that a Makefile builds, as in "scp$(EXEEXT) ssh$(EXEEXT)".
    r"\b(?:(?:curl|wget|nc|ncat|netcat|ftp|tftp|scp)"
    r"(?![-/\\]|\.(?!(?:exe|traditional|openbsd)\b)\w|"
    r"\.?\$\((?:EXE|OBJ)EXT\)[ \t]*+(?:$|[:\\]|[\w.-]++\$\((?:EXE|OBJ)EXT\)))|"
    r"invoke-webrequest|invoke-restmethod|iwr|irm|"
    r"certutil|bitsadmin|start-bitstransfer|downloadstring|downloadfile|downloaddata|"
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
# A command that sends something away. Release tools push to git and upload packages, so these are
# left out.
_SEND_RE = re.compile(
    r"(?:^|[;&|(`'\"\n])[ \t]*+(?:sudo[ \t]++)?"
    r"(?:(?:scp|rsync|nslookup|ncat|netcat)(?:\.exe)?(?=[ \t])|"
    r"(?:nc|dig|ftp|sftp|tftp)[ \t]++[^\n;|&]{0,200}[.$@]|"
    r"gh[ \t]++(?:api|gist|repo[ \t]++create)\b)"
)
# A command that shows all environment variables.
_LISTS_VARIABLES_RE = re.compile(
    r"(?:^|[;&|(`'\"\n]|\s-c\s|/c\s)[ \t]*+"
    r"(?:env(?:[ \t]++-0)?+|printenv(?:[ \t]++-0)?+|(?P<set>set)|export[ \t]++-p|"
    r"(?:declare|typeset)[ \t]++-[px]{1,2}|compgen[ \t]++-[ev])[ \t]*+"
    r"(?:$|[|>;&)`'\"\n])"
    r"|\b(?:get-childitem|gci|dir|ls)\s++env:"
    # node -p "JSON.stringify(process.env)"
    r"|\([ \t]*+(?:process\.env|os\.environ)[ \t]*+\)",
    re.IGNORECASE,
)
# The same in Perl, Ruby and PHP.
_LISTS_IN_CODE_RE = re.compile(
    r"%ENV\b(?![{%])|\bENV\.(?:to_\w++|each\w*+|map|inspect|collect)\b|"
    r"\$_(?:ENV|SERVER)\b(?!\s*+\[)|\bgetenv\(\s*+\)"
)
# How every "configure" that autoconf makes writes its cache: "set" lists all variables, and "sed"
# lets only the results of its own checks through, which have "_cv_" in their name. Compared line by
# line, without comments, and also as it stands in the quotes of a "trap".
_NAMES_OF_VARIABLES = (
    r"for ac_var in `(set) 2>&1 | sed -n 's/^\([a-zA-Z_][a-zA-Z0-9_]*\)=.*/\1/p'`; do",
    r"eval ac_val=\$$ac_var",
    "case $ac_val in #(",
    "*${as_nl}*)",
    "case $ac_var in #(",
    '*_cv_*) { $as_echo "$as_me:${as_lineno-$LINENO}: WARNING: '
    'cache variable $ac_var contains a newline" >&5',
    '$as_echo "$as_me: WARNING: cache variable $ac_var contains a newline" >&2;} ;;',
    "esac",
    "case $ac_var in #(",
    "_ | IFS | as_nl) ;; #(",
    "BASH_ARGV | BASH_SOURCE) eval $ac_var= ;; #(",
    "*) { eval $ac_var=; unset $ac_var;} ;;",
    "esac ;;",
    "esac",
    "done",
)
_CACHE_OF_CONFIGURE = (
    "(set) 2>&1 |",
    "case $as_nl`(ac_space=' '; set) 2>&1` in #(",
    r"*${as_nl}ac_space=\ *)",
    "sed -n \\",
    r""""s/'/'\\\\''/g;""",
    r"s/^\\([_$as_cr_alnum]*_cv_[_$as_cr_alnum]*\\)=\\(.*\\)/\\1='\\2'/p" + '"',
    ";; #(",
    "*)",
    'sed -n "/^[_$as_cr_alnum]*_cv_[_$as_cr_alnum]*=/p"',
    ";;",
    "esac |",
)
_AUTOCONF_TEXTS = tuple(
    tuple(line.replace("'", quote) for line in lines)
    for lines in (_NAMES_OF_VARIABLES, _CACHE_OF_CONFIGURE)
    for quote in ("'", r"'\''")
)
# Microsoft's compiler gives its settings as variables. Build tools run this and list them.
_COMPILER_SETTINGS_RE = re.compile(r"\b(?:vcvars|vsdevcmd|vsvars32)", re.IGNORECASE)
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
# Services that show their user whatever is sent to an address of theirs. Security testers and
# thieves use them to get data out. The name alone is also in lists of what to look for, so it
# counts only as part of an address: "x.oastify.com" or "beeceptor.com/x".
_CAPTURE_HOST = (
    r"(oastify\.com|burpcollaborator\.net|interact\.sh|interactsh\.com|"
    r"oast\.(?:fun|pro|live|site|online|me)|"
    r"requestbin\.(?:com|net)|pipedream\.net|canarytokens\.(?:com|org)|dnslog\.cn|ceye\.io|"
    r"requestcatcher\.com|requestrepo\.com|beeceptor\.com|hookb\.in)"
)
_CAPTURE_HOST_RE = re.compile(
    rf"[\w}}-]\.{_CAPTURE_HOST}(?![\w-]|\.\w)|(?<![\w.-]){_CAPTURE_HOST}/[\w$-]",
    re.IGNORECASE | re.ASCII,
)
# Addresses with a part that nobody can guess, which lets anybody write to one mailbox or chat.
# Without it, or with a made-up one, they are examples in documentation and tests.
_CAPTURE_SECRETS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (name, re.compile(pattern, re.ASCII))
    for name, pattern in (
        ("webhook.site", r"(?i:webhook\.site)/(?:#!/)?([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-)"),
        (
            "a Discord webhook",
            r"(?i:discord(?:app)?\.com)/api/(?:v\d{1,3}/)?webhooks/\d{15,}/([\w-]{40})",
        ),
        ("a Slack webhook", r"hooks\.slack\.com/services/T\w{1,20}/B\w{1,20}/(\w{20})"),
        ("a Telegram bot", r"(?<!\w)\d{8,10}:AA([\w-]{33})(?![\w-])"),
    )
)
_MIN_DIFFERENT_CHARS = 3  # of a secret that is not a placeholder such as "XXXXXXXX"
_SHELL = r"(?<![\w-])(?:ba|z|da|k|a)?sh"
# A shell whose input comes from another computer. Without the shell, /dev/tcp and nc are how
# scripts wait for a server.
_REMOTE_SHELL_RE = re.compile(
    rf"{_SHELL}[ \t]++-i\b[^\n]{{0,200}}/dev/(?:tcp|udp)/"
    rf"|{_SHELL}[ \t]++-i\b[^\n|]{{0,60}}\|[ \t]*+(?:nc|ncat|openssl)\b",
    re.IGNORECASE,
)
# Netcat with the option that starts a shell, in parts: a single pattern would read on from every
# "nc", which takes seconds for a text that is full of them.
_NETCAT_RE = re.compile(
    r"(?P<name>(?<![\w-])nc(?:at)?(?:\.exe)?[ \t])"
    r"|(?P<end>[\n|;&])"
    r"|(?<!\S)-[a-z]{0,5}[ec][ \t]++[^\s|;&]{0,60}?(?:sh|cmd|powershell)(?:\.exe)?(?!\w)",
    re.IGNORECASE,
)
_MAX_BEFORE_OPTION = 200
_POWERSHELL_RE = re.compile(r"(?<![\w-])(?:powershell|pwsh)(?!\w)", re.IGNORECASE)
# PowerShell takes any unique beginning of the name of an option.
_HIDDEN_RE = re.compile(
    r"(?<!\S)-w[a-z]{0,10}[ \t]++['\"]?hidden\b"
    r"|(?<!\S)-e(?:c|n[a-z]{0,12})?[ \t]++['\"]?[A-Za-z0-9+/]{24}",
    re.IGNORECASE,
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


def has_send_command(text: str) -> bool:
    return bool(_SEND_RE.search(text))


def lists_variables(command: str) -> bool:
    settings = _COMPILER_SETTINGS_RE.search(command)
    return any(
        not (settings and match["set"] and settings.end() <= match.start())
        for match in _LISTS_VARIABLES_RE.finditer(command)
    )


def without_autoconf_lists(text: str) -> tuple[str, list[int]]:
    """The text without the lines where a "configure" of autoconf lists all variables to find its
    own, and the numbers of the first of them."""
    if "(set) 2>&1" not in text:
        return text, []
    text = text.replace(r'printf "%s\n" "$as_me', '$as_echo "$as_me')  # since autoconf 2.70
    lines = [
        (number, stripped)
        for number, line in enumerate(text.splitlines(), 1)
        if (stripped := line.strip()) and not stripped.startswith("#")
    ]
    taken: set[int] = set()
    found: list[int] = []
    for index, (_, first) in enumerate(lines):
        for expected in _AUTOCONF_TEXTS:
            if first == expected[0]:
                part = lines[index : index + len(expected)]
                if tuple(line for _, line in part) == expected:
                    taken.update(number for number, _ in part)
                    found.append(part[0][0])
    kept = ("" if n in taken else line for n, line in enumerate(text.splitlines(), 1))
    return ("\n".join(kept), sorted(set(found))) if found else (text, [])


def lists_variables_in_code(code: str) -> bool:
    """The same for code in Perl, Ruby or PHP."""
    return _LISTS_IN_CODE_RE.search(code) is not None


def capture_addresses(text: str) -> list[str]:
    """What the text names that collects whatever is sent to it."""
    found = [(m.group(1) or m.group(2)).lower() for m in _CAPTURE_HOST_RE.finditer(text)]
    for name, pattern in _CAPTURE_SECRETS:
        secrets = (match.group(1) for match in pattern.finditer(text))
        found += [name for secret in secrets if len(set(secret)) >= _MIN_DIFFERENT_CHARS]
    return found


def opens_remote_shell(text: str) -> bool:
    """Whether the text holds a command that lets another computer use a shell of this one."""
    return bool(_REMOTE_SHELL_RE.search(text)) or _netcat_starts_shell(text)


def _netcat_starts_shell(text: str) -> bool:
    after_name = None  # where the arguments of the last netcat of this command begin
    for part in _NETCAT_RE.finditer(text):
        if part["name"]:
            after_name = part.end()
        elif part["end"]:
            after_name = None
        elif after_name is not None and part.start() - after_name <= _MAX_BEFORE_OPTION:
            return True
    return False


def hides_command(text: str) -> bool:
    """Whether the text starts PowerShell without a window, or with an encoded command."""
    return bool(_POWERSHELL_RE.search(text) and _HIDDEN_RE.search(text))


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
