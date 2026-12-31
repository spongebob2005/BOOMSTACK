"""Whether a command sends something away, by the program that it runs.

Names of programs such as "mail" and "host" are ordinary words, too. This is therefore only for text
that is known to be a command, and not for any string that code contains.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from .schema import Capability
from .shell_words import (
    OTHER_INTERPRETER_RE,
    POSIX_SHELLS,
    POWERSHELL,
    base_name,
    is_runner,
    program,
    segments,
    started_by,
)

_SEND = frozenset(
    {"curl", "wget", "aria2c", "nc", "ncat", "netcat", "socat", "telnet", "ssh", "scp", "sftp"}
    | {"rsync", "ftp", "lftp", "tftp", "mail", "mailx", "sendmail", "msmtp", "mutt", "swaks"}
    | {"nslookup", "dig", "drill", "delv", "kdig", "rclone", "gsutil", "azcopy", "s3cmd", "croc"}
)
# They ask for one name or address. What a script puts together for that can carry anything.
_ASK = frozenset(
    {"ping", "ping6", "host", "getent", "traceroute", "tracert", "resolve-dnsname", "whois"}
)
_PUT_TOGETHER_RE = re.compile(r"[$`%{]")
# Programs that send only with one of these words.
_SEND_WITH = {
    "openssl": {"s_client"},
    "aws": {"s3", "s3api", "sns", "sqs", "ses", "lambda"},
    "az": {"storage"},
    "gcloud": {"storage", "pubsub"},
}
# Tools that upload a package or a repository.
_PUBLISH_WITH = {
    **dict.fromkeys(("npm", "yarn", "pnpm", "bun", "cargo", "poetry", "flit"), {"publish"}),
    **dict.fromkeys(("uv", "hatch", "pdm"), {"publish"}),
    **dict.fromkeys(("docker", "podman", "gem", "hg", "nuget"), {"push"}),
    "git": {"push", "send-email"},
    "svn": {"commit", "ci", "import"},
    "twine": {"upload"},
    "gh": {"api", "gist", "release", "repo", "secret"},
    "glab": {"api", "snippet", "release", "repo"},
}
_KNOWN = _SEND | _ASK | _SEND_WITH.keys() | _PUBLISH_WITH.keys()
_MODULE_OPTION = "-m"  # python -m twine upload
_GAP = "{}"  # a program that the text does not name, such as "sys.executable" of Python
_CODE_OPTION_RE = re.compile(r"-[A-Za-z]*[cerpE]|--eval|--print")
# What other languages use the network with, in code that is given on the command line.
_NETWORK_CODE_RE = re.compile(
    r"(?:\b|(?<=-M))(?:urllib|urlopen|requests|httpx|aiohttp|http\.client|httplib|smtplib|ftplib|sockets?|"
    r"LWP|HTTP::\w++|IO::Socket|Net::\w++|TCPSocket|UDPSocket|open-uri|OpenURI|URI\.open|"
    r"fsockopen|stream_socket_client|curl_(?:init|exec)|"
    r"gethostbyname|getaddrinfo|XMLHttpRequest|WebSocket)\b"
    r"|\bfetch\s*+\(|['\"`](?:node:)?(?:https?|http2|net|tls|dgram|dns)['\"`]"
    r"|\bfile_(?:get|put)_contents\s*+\(\s*+['\"](?:https?|ftp):",
)
# Programs that start the one that stands behind their options and values.
_START_ANOTHER = frozenset(
    {"timeout", "gtimeout", "xargs", "parallel", "stdbuf", "setsid", "watch", "flock", "ionice"}
    | {"taskset", "strace", "unshare", "chroot", "torsocks", "torify", "proxychains", "busybox"}
    | {"unbuffer", "script", "chronic", "toybox", "wsl", "faketime"}
)
_SHELLS = POSIX_SHELLS | POWERSHELL | {"cmd"}
_MAX_COMMANDS = 200
_MAX_STARTED = 12  # programs that start another one in one command


def uses_network(code: str) -> bool:
    """Whether code in some scripting language names something for the network."""
    return _NETWORK_CODE_RE.search(code) is not None


def sent_by(name: str, args: list[str]) -> Capability | None:
    """How a program sends something, for the arguments that it is given."""
    if name in _START_ANOTHER:
        given = ((base_name(word), args[index + 1 :]) for index, word in enumerate(args))
        return next((_sent_by_itself(*other) for other in given if other[0] in _KNOWN), None)
    if is_runner(name) or OTHER_INTERPRETER_RE.fullmatch(name) or name == _GAP:
        if _MODULE_OPTION in args[:-1]:
            module = args.index(_MODULE_OPTION) + 1
            return _sent_by_itself(base_name(args[module]), args[module + 1 :])
        # What a shell gets is followed as commands. In "sh -c", a word such as "socket" is no code.
        is_code = name not in _SHELLS and any(map(_CODE_OPTION_RE.fullmatch, args))
        if is_code and uses_network(" ".join(args)):
            return Capability.NETWORK
    return _sent_by_itself(name, args)


def _sent_by_itself(name: str, args: list[str]) -> Capability | None:
    if (name in _SEND and args) or (name in _ASK and any(map(_PUT_TOGETHER_RE.search, args))):
        return Capability.NETWORK
    given = set(args)
    if not given.isdisjoint(_SEND_WITH.get(name, ())):
        return Capability.NETWORK
    keeps_it_here = name == "git" and "stash" in given  # "git stash push"
    if keeps_it_here or given.isdisjoint(_PUBLISH_WITH.get(name, ())):
        return None
    return Capability.PUBLISH


def sends(command: str) -> set[Capability]:
    """How the programs of a command send something."""
    return {found for name, args in _programs(command) if (found := sent_by(name, args))}


def _programs(command: str) -> Iterator[tuple[str, list[str]]]:
    for segment in segments(command)[:_MAX_COMMANDS]:
        words = segment.words
        for _ in range(_MAX_STARTED):
            _, name, args = program(words)
            if not name:
                break
            yield name, args
            words = started_by(name, args)
