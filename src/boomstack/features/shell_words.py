"""Take the commands of install scripts apart, as text. Nothing is expanded or run by a shell.

The commands come from a package that nobody trusts, and can be a megabyte long. So everything here
takes time in proportion to the length of the text. Where a shell would need to know more than the
text says, the answer is too many commands rather than too few.
"""

from __future__ import annotations

import re
from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass, field
from itertools import cycle

POSIX_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "ash", "fish"})
POWERSHELL = frozenset({"powershell", "pwsh"})
PACKAGE_MANAGERS = frozenset({"npm", "yarn", "pnpm", "bun"})
PACKAGE_RUNNERS = frozenset({"npx", "pnpx", "bunx"})  # download a package and run it
PACKAGE_STARTERS = PACKAGE_MANAGERS | PACKAGE_RUNNERS
# These run a file as node does, in TypeScript too, and share its options.
TYPESCRIPT_RUNNERS = frozenset({"tsx", "ts-node", "ts-node-esm", "vite-node", "jiti", "esno"})
NODE_RE = re.compile(r"node(?:js)?[\d.]*")
OTHER_INTERPRETER_RE = re.compile(r"(?:py|python|pypy|perl|ruby|php)[0-9.]*")

_OPERATOR_CHARS = frozenset("();<>|&")
_QUOTED = r""""((?:[^"\\]|\\.)*+)"|'([^']*)'"""
# A run of operators, or a word, in which quoted parts can stand anywhere. What is left is a quote
# that is never closed.
_PIECE_RE = re.compile(
    rf"""[();<>|&]++|\n|(?:(?:[^ \t\r\n"'();<>|&\\]|\\["' ]?)++|{_QUOTED})++|["']""", re.DOTALL
)
_QUOTED_PART_RE = re.compile(rf"""\\(["' ])|{_QUOTED}""", re.DOTALL)
_CONTINUED_RE = re.compile(r"\\\r?\n")
_ESCAPED_RE = re.compile(r"""\\(["$`\\])""")  # what a backslash changes in double quotes
KEYWORDS = frozenset({"if", "then", "elif", "else", "while", "until", "do", "!", "{", "coproc"})
_WRAPPERS = KEYWORDS | {"cross-env", "env", "sudo", "exec", "nohup", "time", "command", "builtin"}
_WRAPPERS |= {"nice", "call", "shx", "start"}
_WRAPPER_VALUE_OPTIONS = frozenset({"-a", "-u", "-g", "-C", "-f", "-o"})
_SET_VARIABLES = frozenset({"export", "set", "declare", "typeset", "local", "readonly", "setx"})
_FOLDER_OPTIONS = frozenset({"--cwd", "--prefix", "--dir", "--chdir", "-C", "-workingdirectory"})
_FOLDER_OPTIONS |= {"--directory"}
_FOLDER_OPTIONS |= {"-wd", "--workspace", "-w"}
# Their arguments are text, or files that they do not run.
_RUN_NOTHING = frozenset(
    {":", "break", "cd", "chdir", "continue", "false", "popd", "pushd", "sleep", "true", "uname"}
    | {"[", "[[", "alias", "cat", "chmod", "chown", "cp", "curl", "echo", "egrep", "esac", "exit"}
    | {"fgrep", "function", "for", "case", "grep", "hash", "kill", "killall", "ln", "ls", "mkdir"}
    | {"mv", "pkill", "printf", "read", "return", "rm", "rmdir", "select", "test", "touch"}
    | {"type", "unset", "unzip", "wget", "where", "which", "write-error", "write-host"}
    | {"write-output", "write-warning", *_SET_VARIABLES}
    | {"attrib", "basename", "cksum", "cmp", "codesign", "copy", "copyfiles", "cpx", "cpy", "cut"}
    | {"del", "diff", "dir", "dirname", "dos2unix", "erase", "file", "head", "icacls"}
    | {"install_name_tool", "md", "md5sum", "mkdirp", "move", "ncp", "rd", "readlink", "realpath"}
    | {"ren", "rename", "rimraf", "robocopy", "sha1sum", "sha256sum", "shasum", "stat", "strip"}
    | {"tail", "wc", "xattr", "xcopy", "copy-item", "get-item", "move-item", "new-item"}
    | {"remove-item", "rename-item", "set-content", "test-path", "unblock-file"}
)
# "env" can also set names that no shell takes: "npm_config_@scope:registry".
_ASSIGNMENT_RE = re.compile(r"\$?(?:env:)?([A-Za-z_]\w*(?:_@[^\s=:]*:\w+)?)(\+?)=(.*)", re.DOTALL)
VARIABLE_RE = re.compile(r"\$(?:env:)?(\w+)|\$\{(\w+)(?::?-([^{}$]*))?\}|%(\w+)%")
# In the place of a program: the name is not in the text, or many names can match it.
UNKNOWN_PROGRAM_RE = re.compile(r"\$.|%\w+%|[`*?]|\{[^{}]*,|\[[^][]", re.DOTALL)
# In the place of a file, where "{" alone is what find and xargs put a name in for.
UNKNOWN_FILE_RE = re.compile(r"[$`*?{[]|%\w+%|^~[+-]")
# The standard input, or a file that is already open, under a name.
OPEN_FILE_RE = re.compile(r"/dev/(?:stdin|fd/\d+)|/proc/self/fd/\d+")

# The folder that the script file is in, and the one that it was started in.
_SCRIPT_FOLDER_RE = re.compile(
    r"""\$\(\s*dirname\s+(?:--\s+)?"?\$\{?(?:0|BASH_SOURCE(?:\[0\])?)\}?"?\s*\)"""
    r"""|`dirname\s+(?:--\s+)?"?\$\{?(?:0|BASH_SOURCE(?:\[0\])?)\}?"?`"""
    r"""|\$\{(?:0|BASH_SOURCE(?:\[0\])?)%/\*\}|%~dp0|\$PSScriptRoot\b""",
    re.IGNORECASE,
)
_WORKING_FOLDER_RE = re.compile(
    r"\$\(\s*pwd(?:\s+-[LP])?\s*\)|`pwd(?:\s+-[LP])?`|\$PWD\b|\$\{PWD\}|%cd%", re.IGNORECASE
)
# What npm 8 and Yarn 1 print for it.
_PROGRAMS_FOLDER_RE = re.compile(r"\$\(\s*(?:npm|yarn)\s+bin\s*\)|`(?:npm|yarn)\s+bin`")
_FOLDER_IN_FULL_RE = re.compile(  # as in "$(cd ./tools && pwd)"
    r"""\$\(\s*cd\s+(?:-P\s+|--\s+)?"?(\.[^"\s;&|()$`]*)"?\s*(?:>\s*/dev/null\s*(?:2>&1\s*)?)?"""
    r"""(?:&&|;)\s*pwd(?:\s+-[LP])?\s*\)"""
)
_SUBSTITUTION_RE = re.compile(r"\\?\$\(|[()]")
_BACKTICKS_RE = re.compile(r"(?<!\\)`((?:[^`\\]|\\.)*+)`", re.DOTALL)
_BACKTICK_OR_QUOTED_RE = re.compile(rf"`|\\.|{_QUOTED}", re.DOTALL)
_MAX_QUOTES = 10  # that are open at the end of a line, in one command

# In front of characters that mean nothing to a shell, these signs are dropped. The first also
# stands between the folders of a path in Windows.
_ESCAPES = {
    "posix": re.compile(r"[\\^]([\w./-])"),
    "cmd": re.compile(r"\^([\w./-])"),
    "powershell": re.compile(r"`([\w./-])"),
}


@dataclass(slots=True)
class Segment:
    """One simple command, with where its standard input comes from."""

    words: list[str] = field(default_factory=list)
    piped_from: Segment | None = None
    stdin_file: str | None = None
    heredoc: str | None = None  # the delimiter word
    here_string: str | None = None
    writes: str | None = None  # the file that its output goes to
    continues: bool = False  # after a ")", so that it can be the rest of a command


def lex(command: str) -> list[str]:
    """Split a command as a shell does: into words, without their quotes, and operators. The end of
    a line is a ";".

    Backslashes stay literal: Windows paths use them, and continuation lines are joined before
    this. ``shlex`` can be set up to give the same pieces, but it reads one character at a time
    and needs half a minute for a script line of 1 MB.
    """
    pieces: list[str] = []
    if "\n" in command:
        command = _CONTINUED_RE.sub(" ", command)
    for match in _PIECE_RE.finditer(command):
        piece = match.group()
        if piece == "\n":
            pieces.append(";")
            continue
        if '"' in piece or "'" in piece or "\\ " in piece:
            if piece in ('"', "'"):  # unbalanced: split on whitespace and operators instead
                return [
                    word.replace('"', "").replace("'", "").replace("\n", ";")
                    for word in re.findall(r"[;&|()<>]+|\n|[^\s;&|()<>]+", command)
                ]
            piece = _unquoted(piece)
        pieces.append(piece)
    return pieces


def without_escapes(word: str, flavour: str) -> str:
    """The word as the shell passes it on: ``n\\ode`` is ``node``."""
    signs = _ESCAPES.get(flavour)
    return signs.sub(r"\1", word) if signs else word


def with_dollar_signs(command: str) -> str:
    """The command with ``$(x)`` in the place of x between backticks, unless it is in quotes."""
    if "`" not in command:
        return command
    signs = cycle(("$(", ")"))
    return _BACKTICK_OR_QUOTED_RE.sub(
        lambda match: next(signs) if match.group() == "`" else match.group(), command
    )


def expanded_words(command: str) -> set[str]:
    """The words in which a shell replaces something: a variable, or a command by its output."""
    if "$" not in command and "`" not in command:
        return set()
    found = set()
    for match in _PIECE_RE.finditer(command):
        piece = match.group()
        outside = _QUOTED_PART_RE.sub(lambda part: part.group(2) or "", piece)
        outside = _ESCAPED_RE.sub("", outside)
        if "$" in outside or "`" in outside:
            found.add(_unquoted(piece))
    return found


def _unquoted(piece: str) -> str:
    def part(match: re.Match[str]) -> str:
        escaped, double, single = match.groups()
        return escaped or single or _ESCAPED_RE.sub(r"\1", double or "")

    return _QUOTED_PART_RE.sub(part, piece)


def without_literals(command: str) -> str:
    """The command without what is in single quotes: a shell replaces nothing there."""
    if "'" not in command:
        return command
    return _QUOTED_PART_RE.sub(
        lambda part: part.group() if part.group(3) is None else "''", command
    )


def with_open_quotes(lines: Sequence[tuple[int, str]], index: int) -> str:
    """The command that starts in a line and goes on in others because of an open quote, or ""."""
    text = lines[index][1]
    quote = _open_quote(text)
    parts = [text]
    for _ in range(_MAX_QUOTES if quote else 0):
        closed = False
        while not closed and (index := index + 1) < len(lines):
            text = lines[index][1]
            parts.append(text)
            closed = quote in text
        if not closed:
            return ""
        quote = _open_quote(quote + "\n" + text)
        if not quote:
            return "\n".join(parts)
    return ""


def _open_quote(text: str) -> str:
    """The quote that is still open at the end of a line."""
    for match in _PIECE_RE.finditer(text) if '"' in text or "'" in text else ():
        if match.group() in ('"', "'"):
            return match.group()
    return ""


def segments(command: str) -> list[Segment]:
    pieces = lex(command)
    found: list[Segment] = []
    current = Segment()
    index = 0
    while index < len(pieces):
        piece = pieces[index]
        if not piece or not set(piece) <= _OPERATOR_CHARS:
            current.words.append(piece)
            index += 1
            continue
        if piece in ("<(", ">("):  # another command in the place of a file
            other = Segment()
            if piece == "<(" and current.piped_from is None:
                current.piped_from = other
            found.append(current)
            current = other
            index += 1
            continue
        if "<" in piece or ">" in piece:
            following = pieces[index + 1] if index + 1 < len(pieces) else ""
            target = following if following and not set(following) <= _OPERATOR_CHARS else ""
            if current.words and current.words[-1].isdigit():
                current.words.pop()  # the file descriptor of "2>file"
            if piece in ("<<", "<<-"):
                current.heredoc = target
            elif piece == "<<<":
                current.here_string = target
            elif piece in ("<", "<&"):
                current.stdin_file = target
            elif not piece.startswith("<"):
                current.writes = target
            index += 2 if target else 1
            continue
        found.append(current)
        piped = piece in ("|", "|&")
        current = Segment(piped_from=current if piped else None, continues=piece.endswith(")"))
        index += 1
    found.append(current)
    return [s for s in found if s.words]


def base_name(word: str) -> str:
    name = word.replace("\\", "/").rsplit("/", 1)[-1].lower()
    for suffix in (".exe", ".cmd", ".bat"):
        name = name.removesuffix(suffix)
    return name


def in_some_folder(word: str) -> bool:
    """Whether a program is named by a path that can lead into the package."""
    return "/" in word.replace("\\", "/")[1:] and not word.startswith("/")


def is_runner(name: str) -> bool:
    """Whether a program runs the code or the command that it is given."""
    return (
        name in POSIX_SHELLS
        or name in PACKAGE_MANAGERS
        or name in PACKAGE_RUNNERS
        or name in TYPESCRIPT_RUNNERS
        or name in POWERSHELL
        or name == "cmd"
        or NODE_RE.fullmatch(name) is not None
        or OTHER_INTERPRETER_RE.fullmatch(name) is not None
    )


def program(words: Sequence[str]) -> tuple[str, str, list[str]]:
    """The program a command runs as written, its bare lowercase name, and its arguments."""
    left = deque(words)
    while left:
        word = left.popleft().lstrip("@")  # which keeps cmd and make from showing the command
        if "=" in word and not word.startswith("-"):
            continue  # VAR=value
        name = base_name(word)
        if name not in _WRAPPERS or in_some_folder(word):
            return word, name, list(left)
        while left and left[0].startswith("-") or name == "start" and _is_for_start(left):
            option = left.popleft()
            if name == "env" and option.startswith(("-S", "--split-string")):
                value = option.removeprefix("--split-string").removeprefix("-S").lstrip("=")
                value = value or (left.popleft() if left else "")
                left.extendleft(reversed(value.split()))
            elif left and (
                option in _WRAPPER_VALUE_OPTIONS or option == "-n" and left[0].lstrip("-").isdigit()
            ):
                left.popleft()
    return "", "", []


def _is_for_start(left: deque[str]) -> bool:
    """Whether a word is the title of a window or an option, as in ``start "" /wait x.bat``."""
    return bool(left) and (not left[0] or left[0].startswith("/"))


def can_start(name: str) -> bool:
    """Whether a program can start others that are named in its arguments."""
    return name not in _RUN_NOTHING


def started_by(name: str, args: list[str]) -> list[str]:
    """The command among the arguments of another program, as in ``timeout 5 node x.js``."""
    if can_start(name):
        for index, word in enumerate(args):
            is_text = word.startswith("-") or "=" in word or "://" in word
            if not is_text and is_runner(base_name(word)):
                return args[index:]
    return []


def folder_options(words: list[str]) -> list[str]:
    """The folders that options tell a program to work in."""
    found = []
    for index, word in enumerate(words):
        option, has_value, value = word.partition("=")
        if option.lower() in _FOLDER_OPTIONS or option in _FOLDER_OPTIONS:
            found += [value] if has_value else words[index + 1 : index + 2]
        elif word.startswith("-C"):
            found.append(word[2:])
    return found


def assigned(words: list[str]) -> list[tuple[str, str]]:
    """The variables that a command sets. For a value that is not in the text it is ``$name``."""
    first = next((i for i, word in enumerate(words) if word not in KEYWORDS), 0)
    words = words[first:]
    if len(words) > 2 and words[1] == "=":  # PowerShell
        words = [f"{words[0]}={' '.join(words[2:])}"]
    elif len(words) > 3 and words[0] in ("for", "select") and words[2] == "in":
        return [(words[1], value) for value in words[3:]]
    elif words[0] == "read":
        return [(name, f"${name}") for name in words[1:]]
    found = []
    for word in words:
        match = _ASSIGNMENT_RE.fullmatch(word)
        if match:
            name, appended, value = match.groups()
            found.append((name, f"${name}" if appended else value))
        elif not word.startswith("-") and base_name(word) not in _WRAPPERS | _SET_VARIABLES:
            break
    return found


def with_plain_folders(command: str, own_folder: str) -> tuple[str, bool]:
    """The command with ``own_folder`` for the folder of the script, and ``./`` for the one that
    it runs in.

    The second value is whether the folder of the script was there.
    """
    if not any(sign in command for sign in "$`%"):
        return command, False
    command, count = _SCRIPT_FOLDER_RE.subn(own_folder, command)
    command = _PROGRAMS_FOLDER_RE.sub("./node_modules/.bin", command)
    return _FOLDER_IN_FULL_RE.sub(r"\1", _WORKING_FOLDER_RE.sub("./", command)), count > 0


def inner_commands(command: str, *, backticks: bool = True) -> list[str]:
    """Commands whose output is a part of this one. They can stand between double quotes, which
    are otherwise taken for text."""
    found = []
    depth = start = 0
    for match in _SUBSTITUTION_RE.finditer(command) if "$(" in command else ():
        if depth == 0:
            if match.group() == "$(":
                depth, start = 1, match.end()  # one with a backslash is text
        elif match.group() == ")":
            depth -= 1
            if depth == 0:
                inner = command[start : match.start()]
                if inner.count('"') % 2 or inner.count("'") % 2:
                    depth = 1  # that one was quoted, so nobody knows where it ends
                    break
                found.append(inner)
        else:
            depth += 1
    if depth:
        found.append(command[start:])
    if backticks:
        found += [inner.replace("\\`", "`") for inner in _BACKTICKS_RE.findall(command)]
    return found


def logical_lines(text: str, continuation: str) -> list[tuple[int, str]]:
    """(first line number, text) with continuation lines joined, as the shell reads them."""
    joined: list[tuple[int, str]] = []
    pending: list[str] = []
    start = 0
    for number, line in enumerate(text.splitlines(), start=1):
        if not pending:
            start = number
        stripped = line.rstrip()
        if stripped.endswith(continuation):
            pending.append(stripped[: -len(continuation)])
            continue
        pending.append(line)
        joined.append((start, " ".join(pending)))
        pending = []
    if pending:
        joined.append((start, " ".join(pending)))
    return joined
