"""Read the lifecycle scripts npm runs at install time, as text. Nothing is executed.

npm runs ``preinstall``, ``install`` and ``postinstall`` when a registry package is installed. A
root ``binding.gyp`` with neither ``preinstall`` nor ``install`` makes npm run ``node-gyp rebuild``
as an implicit install script. ``prepare`` is not considered: it runs for git dependencies, which
BoomStack does not accept, not for registry tarballs.

What a hook runs is followed too, so a payload cannot hide one step away from the hook text:

- ``node`` entry scripts of any extension and ``-r`` / ``--import`` preloads, resolved as Node
  resolves them;
- the same for ``bun`` and other programs that run TypeScript, resolved as Bun resolves them;
- inline JavaScript (``node -e``, ``node <<EOF``, ``echo ... | node``), analysed as JavaScript;
- shell, PowerShell, batch and Python files given to an interpreter, sourced, redirected or piped
  in, or run directly, read line by line with continuation lines joined;
- ``npm run`` / ``yarn`` / ``pnpm`` / ``node --run`` scripts and ``sh -c`` / ``cmd /c`` strings.

A target that cannot be read, or that is not in the package (a downloaded file, ``npx``, another
package's file), is reported rather than skipped, so code the scanner did not see never looks
clean. Downloading something and running a file from outside the package in the same script is
treated as download-and-run.

The command text comes from the package and is untrusted. It is split with a shell-like lexer
only to classify it; nothing is expanded or run.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from collections.abc import Mapping
from contextlib import suppress
from dataclasses import dataclass, field, replace
from typing import Any

from ..deadline import NO_DEADLINE, Deadline, OutOfTime
from .attack_signs import SIGN_CAPABILITIES, attack_signs
from .js_ast import analyse_js, is_relative_specifier
from .module_loading import TYPES_CONDITION, ModuleLoading
from .package_files import TYPESCRIPT_SUFFIXES, PackageFiles
from .patterns import (
    DOWNLOAD_RE,
    EXEC_SINK_RE,
    base64_tokens,
    public_ipv4_literals,
    sensitive_paths,
    url_hosts,
)
from .schema import (
    KIND_HOOK,
    KIND_IMPLICIT_GYP,
    KIND_SCRIPT_ENCODED,
    KIND_SCRIPT_INLINE,
    KIND_SCRIPT_IP,
    KIND_SCRIPT_NETWORK,
    KIND_SCRIPT_REMOTE_EXEC,
    KIND_SCRIPT_RUNS_EXTERNAL,
    KIND_SCRIPT_RUNS_FILE,
    KIND_SCRIPT_RUNS_JS,
    KIND_SCRIPT_RUNS_UNREADABLE,
    KIND_SCRIPT_SECRETS,
    KIND_SCRIPT_SENSITIVE_PATH,
    KIND_SCRIPT_URL,
    Observation,
)
from .urls import is_data_url, url_path

INSTALL_HOOKS: tuple[str, ...] = ("preinstall", "install", "postinstall")

_INLINE_RE = re.compile(
    r"\bnode(?:\.exe)?\s+(?:-e|--eval|-p|--print)\b|(?:^|[;&|(]\s*)eval\s|"
    r"\b(?:python[0-9.]*|perl|ruby)\s+-[ce]\b",
    re.IGNORECASE,
)
_ENCODED_RE = re.compile(
    r"\bbase64\s+(?:-d|-D|--decode)\b|\bfrombase64string\b|\batob\s*\(|(?:\\x[0-9a-f]{2}){4}|"
    r"-(?:e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20}",
    re.IGNORECASE,
)
_SECRETS_RE = re.compile(
    r"\$\{?[A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|AWS_)[A-Z0-9_]*|"
    r"%[A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD)[A-Z0-9_]*%|\$env:[A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD)|"
    r"\bprintenv\b|\benv\s*(?:\||>)|\bset\s*\||\bget-childitem\s+env:",
    re.IGNORECASE,
)

_EXCERPT_CHARS = 200
# Per kind and file: enough to show and count a behaviour. A script of 1 MB can hold more than a
# hundred thousand download commands.
_MAX_OBSERVATIONS = 100
_MAX_FOLLOWED = 50  # files, package scripts and inline programs followed from one manifest
_MAX_DEPTH = 12  # nesting of scripts, files and "sh -c" strings; deeper is reported, not followed
_MAX_SEGMENTS = 200  # commands looked at in one logical line

_OPERATOR_CHARS = frozenset("();<>|&")
# A run of operators, or a word, in which quoted parts can stand anywhere. What is left is a quote
# that is never closed.
_PIECE_RE = re.compile(r"""[();<>|&]++|(?:[^ \t\r\n"'();<>|&]++|"[^"]*"|'[^']*')++|["']""")
_QUOTED_PART_RE = re.compile(r""""([^"]*)"|'([^']*)'""")
_WRAPPERS = frozenset(
    {"cross-env", "env", "sudo", "exec", "nohup", "time", "command", "nice", "call"}
)
_WRAPPER_VALUE_OPTIONS = frozenset({"-u", "-g", "-C", "-S", "-n", "-f", "-o"})
_POSIX_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "ash", "fish"})
_SOURCE = frozenset({"source", "."})
_POWERSHELL = frozenset({"powershell", "pwsh"})
_OTHER_INTERPRETER_RE = re.compile(r"^(?:python[0-9.]*|perl|ruby|php)$")
_PACKAGE_MANAGERS = frozenset({"npm", "yarn", "pnpm", "bun"})
# These run a file as node does, in TypeScript too, and share its options.
_TYPESCRIPT_RUNNERS = frozenset({"tsx", "ts-node", "ts-node-esm", "vite-node", "jiti", "esno"})
# What "bun x" does instead of running x. The commands that fetch packages are not listed here.
_BUN_COMMANDS = frozenset(
    {"audit", "build", "ci", "create", "info", "init", "link", "outdated", "patch", "pm"}
    | {"publish", "remove", "repl", "rm", "test", "unlink", "update", "upgrade", "why"}
)
_BUN_VALUE_OPTIONS = frozenset(
    {"-c", "--config", "--cwd", "--define", "-d", "--env-file", "--external", "--filter", "-F"}
    | {"--inspect", "--install", "--loader", "-l", "--main-fields", "--port", "--title"}
    | {"--conditions", "--extension-order", "--tsconfig-override", "--drop", "--user-agent"}
)
_BUN_SETTINGS = "bunfig.toml"  # of the folder that Bun runs in; can name code to load first
_PACKAGE_RUNNERS = frozenset({"npx", "pnpx", "bunx"})  # download a package and run it
_MANAGER_FETCH = frozenset({"install", "i", "add", "isntall", "exec", "x", "dlx"})
_NPM_SCRIPT_ALIASES = {"test": "test", "t": "test", "tst": "test", "start": "start"}
_NPM_SCRIPT_ALIASES |= {"stop": "stop", "restart": "restart"}

_NODE_INLINE = frozenset({"-e", "--eval", "-p", "--print", "-pe", "-ep"})
_NODE_PRELOAD = frozenset({"-r", "--require", "--import", "--loader", "--experimental-loader"})
_BUN_PRELOAD = frozenset({"-r", "--preload", "--require", "--import"})
_NODE_CONDITIONS = frozenset({"-C", "--conditions"})
# Files that hold more options for node, code to load first included.
_NODE_OPTION_FILES = frozenset({"--env-file", "--env-file-if-exists", "--experimental-config-file"})
_NODE_DEFAULT_OPTION_FILE = ("--experimental-default-config-file", "node.config.json")
# An environment variable, or a setting of npm that becomes one: both reach every node that runs.
_NODE_OPTIONS_RE = re.compile(r"node[_-]options\s*\+?=?", re.IGNORECASE)
# Options that never take the next word for their value. For others that are not listed, it is open
# whether that word is the value or the script to run.
_NODE_FLAG_RE = re.compile(
    r"-[a-z]$|--(?:no|trace|enable|harmony|allow|abort|preserve|throw|expose|pending|prof|warnings|"
    r"test|watch|check|interactive|inspect|strip|transform)\b"
)
# Node options written as "--option value" whose value is not the entry script.
_NODE_VALUE_OPTIONS = frozenset(
    {
        "--input-type",
        "--title",
        "--inspect-port",
        "--redirect-warnings",
        "--diagnostic-dir",
        "--icu-data-dir",
        "--openssl-config",
        "--tls-cipher-list",
        "--unhandled-rejections",
        "--experimental-default-type",
        "--watch-path",
        "--disable-warning",
        "--stack-trace-limit",
        "--max-old-space-size",
        "--max-http-header-size",
        "--dns-result-order",
        "--secure-heap",
        "--secure-heap-min",
        "--report-dir",
        "--report-directory",
        "--report-filename",
        "--report-signal",
        "--heapsnapshot-signal",
        "--cpu-prof-dir",
        "--cpu-prof-name",
        "--heap-prof-dir",
        "--heap-prof-name",
        "--trace-event-categories",
        "--trace-event-file-pattern",
        "--test-reporter",
        "--test-reporter-destination",
        "--test-name-pattern",
    }
)
_POWERSHELL_VALUE_OPTIONS = frozenset(
    {
        "-executionpolicy",
        "-ep",
        "-ex",
        "-windowstyle",
        "-w",
        "-inputformat",
        "-if",
        "-outputformat",
        "-of",
        "-o",
        "-configurationname",
        "-workingdirectory",
        "-wd",
        "-settingsfile",
        "-custompipename",
        "-psconsolefile",
        "-version",
        "-v",
    }
)
_PATH_LIKE_RE = re.compile(r"[/\\]|\.[A-Za-z0-9]{1,5}$")
_WORD_RE = re.compile(r"[\w.~/\\-]{1,256}")
_QUOTED_RE = re.compile(r"'([^'\n]{1,4096})'|\"([^\"\n]{1,4096})\"")
_JS_EXTENSIONS = (".js", ".cjs", ".mjs", ".jsx", *TYPESCRIPT_SUFFIXES)
_CONTINUATIONS = {"posix": "\\", "powershell": "`", "cmd": "^", "other": "\\"}
_COMMENTS = {
    "posix": ("#",),
    "powershell": ("#",),
    "cmd": ("rem ", "@rem ", "::"),
    "other": ("#", "//"),
}


def hook_line(manifest_text: str, hook: str) -> int:
    """Line of ``"hook":`` inside the scripts object, for evidence; 0 if it cannot be found."""
    scripts_at = manifest_text.find('"scripts"')
    if scripts_at < 0:
        return 0
    matches = [
        m.start()
        for m in re.finditer(rf'"{re.escape(hook)}"\s*:', manifest_text)
        if m.start() > scripts_at
    ]
    if not matches:
        return 0
    # JSON parsers keep the last duplicate key, so the last occurrence is the one npm runs.
    return manifest_text.count("\n", 0, matches[-1]) + 1


def install_hooks(manifest: Mapping[str, Any]) -> dict[str, str]:
    scripts = manifest.get("scripts")
    if not isinstance(scripts, dict):
        return {}
    return {h: scripts[h] for h in INSTALL_HOOKS if isinstance(scripts.get(h), str)}


def resolve_script_file(
    root: str, argument: str, available: Mapping[str, str | None] | PackageFiles
) -> str | None:
    """Installed path of the file ``node <argument>`` would run, if it is in the package."""
    files = _as_files(root, available)
    return files.resolve(files.inside(root, argument))


def _classify(command: str) -> list[tuple[str, str]]:
    """(kind, detail) pairs for one piece of shell text; detail is empty unless a value is found."""
    found: list[tuple[str, str]] = []
    if DOWNLOAD_RE.search(command):
        found.append((KIND_SCRIPT_NETWORK, ""))
        if EXEC_SINK_RE.search(command):
            found.append((KIND_SCRIPT_REMOTE_EXEC, ""))
    if _INLINE_RE.search(command):
        found.append((KIND_SCRIPT_INLINE, ""))
    if _ENCODED_RE.search(command) or base64_tokens(command):
        found.append((KIND_SCRIPT_ENCODED, ""))
    if _SECRETS_RE.search(command):
        found.append((KIND_SCRIPT_SECRETS, ""))
    found.extend((KIND_SCRIPT_SENSITIVE_PATH, p) for p in sensitive_paths(command)[:1])
    found.extend((KIND_SCRIPT_IP, a) for a in public_ipv4_literals(command)[:1])
    found.extend((KIND_SCRIPT_URL, h) for h in url_hosts(command)[:1])
    found.extend(dict(attack_signs(command)).items())  # each kind once
    return found


@dataclass(slots=True)
class _Segment:
    """One simple command, with where its standard input comes from."""

    words: list[str] = field(default_factory=list)
    piped_from: _Segment | None = None
    stdin_file: str | None = None
    heredoc: str | None = None  # the delimiter word
    here_string: str | None = None


def _lex(command: str) -> list[str]:
    """Split a command as a shell does: into words, without their quotes, and operators.

    Backslashes stay literal: Windows paths use them, and continuation lines are joined before
    this. ``shlex`` can be set up to give the same pieces, but it reads one character at a time
    and needs half a minute for a script line of 1 MB.
    """
    pieces: list[str] = []
    for match in _PIECE_RE.finditer(command):
        piece = match.group()
        if '"' in piece or "'" in piece:
            if len(piece) == 1:  # unbalanced quotes: split on whitespace and operators instead
                return re.findall(r"[;&|()<>]+|[^\s;&|()<>]+", command)
            piece = _QUOTED_PART_RE.sub(lambda part: part.group(1) or part.group(2) or "", piece)
        pieces.append(piece)
    return pieces


def _segments(command: str) -> list[_Segment]:
    pieces = _lex(command)
    segments: list[_Segment] = []
    current = _Segment()
    index = 0
    while index < len(pieces):
        piece = pieces[index]
        if not piece or not set(piece) <= _OPERATOR_CHARS:
            current.words.append(piece)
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
            elif piece == "<":
                current.stdin_file = target
            index += 2 if target else 1
            continue
        segments.append(current)
        piped = piece in ("|", "|&")
        current = _Segment(piped_from=current if piped else None)
        index += 1
    segments.append(current)
    return [s for s in segments if s.words][:_MAX_SEGMENTS]


def _base_name(word: str) -> str:
    name = word.replace("\\", "/").rsplit("/", 1)[-1].lower()
    for suffix in (".exe", ".cmd", ".bat"):
        name = name.removesuffix(suffix)
    return name


def _program(words: list[str]) -> tuple[str, str, list[str]]:
    """The program a command runs as written, its bare lowercase name, and its arguments."""
    index = 0
    while index < len(words):
        word = words[index]
        if "=" in word and not word.startswith("-"):
            index += 1  # VAR=value
        elif _base_name(word) in _WRAPPERS:
            index += 1
            while index < len(words) and words[index].startswith("-"):
                index += 2 if words[index] in _WRAPPER_VALUE_OPTIONS else 1
        else:
            break
    if index >= len(words):
        return "", "", []
    return words[index], _base_name(words[index]), words[index + 1 :]


def _logical_lines(text: str, continuation: str) -> list[tuple[int, str]]:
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


def _flavour_of(path: str) -> str:
    lowered = path.lower()
    if lowered.endswith((".ps1", ".psm1")):
        return "powershell"
    if lowered.endswith((".cmd", ".bat")):
        return "cmd"
    if lowered.endswith((".py", ".pl", ".rb", ".php")):
        return "other"
    return "posix"


def _as_files(root: str, files: Mapping[str, str | None] | PackageFiles) -> PackageFiles:
    return files if isinstance(files, PackageFiles) else PackageFiles.from_texts(root, files)


@dataclass(frozen=True, slots=True)
class _Where:
    """Where a command was found, for evidence."""

    path: str
    line: int
    hook: str
    excerpt: str
    depth: int


class _Follower:
    """Follows everything the install hooks of one package.json run."""

    def __init__(
        self,
        files: PackageFiles,
        root: str,
        scripts: Mapping[str, Any],
        manifest_text: str,
        manifest_path: str,
        deadline: Deadline,
    ) -> None:
        self.files = files
        self.modules = ModuleLoading(files, deadline)
        self.deadline = deadline
        self.root = root
        self.scripts = scripts
        self.manifest_text = manifest_text
        self.manifest_path = manifest_path
        self.observations: list[Observation] = []
        self._counts: Counter[tuple[str, str]] = Counter()
        self._followed: set[str] = set()
        self._reported: set[tuple[str, str, str]] = set()
        self._out_of_budget = False

    # Recording

    def add(self, kind: str, path: str, line: int, excerpt: str, detail: str) -> None:
        self._counts[kind, path] += 1
        if self._counts[kind, path] > _MAX_OBSERVATIONS:
            return
        excerpt = excerpt.strip()[:_EXCERPT_CHARS]
        self.observations.append(
            Observation(
                kind, path, line, excerpt, True, detail, capability=SIGN_CAPABILITIES.get(kind)
            )
        )

    def report(self, kind: str, target: str, where: _Where) -> None:
        key = (kind, where.path, target)
        if key not in self._reported and self._counts[kind, where.path] < _MAX_OBSERVATIONS:
            self._reported.add(key)
            self.add(kind, where.path, where.line, where.excerpt, target)

    def claim(self, key: str, where: _Where) -> bool:
        """True if ``key`` is to be followed now. What is not followed is reported, not dropped."""
        if key in self._followed:
            return False
        if where.depth >= _MAX_DEPTH:
            self.report(KIND_SCRIPT_RUNS_UNREADABLE, "commands nested too deeply to follow", where)
            return False
        if len(self._followed) >= _MAX_FOLLOWED:
            if not self._out_of_budget:
                self._out_of_budget = True
                self.report(
                    KIND_SCRIPT_RUNS_UNREADABLE, "more scripts than are followed per package", where
                )
            return False
        self._followed.add(key)
        return True

    # Text

    def text(
        self,
        text: str,
        path: str,
        line: int,
        hook: str,
        flavour: str,
        depth: int,
        *,
        single_line: bool = False,
    ) -> None:
        """Follow a hook command (all at one manifest line) or a script file (``line`` unused)."""
        lines = _logical_lines(text, _CONTINUATIONS[flavour])
        index = 0
        while index < len(lines):
            number, content = lines[index]
            index += 1
            stripped = content.strip()
            if not stripped or stripped.lower().startswith(_COMMENTS[flavour]):
                continue
            at = line if single_line else number
            where = _Where(path, at, hook, stripped, depth)
            for reader, delimiter in self.command(content, where, flavour)[:1]:
                body: list[tuple[int, str]] = []
                while index < len(lines):
                    body_line = lines[index]
                    index += 1
                    if body_line[1].strip() == delimiter:
                        break
                    body.append(body_line)
                if reader == "js" and body:
                    first = line if single_line else body[0][0]
                    code = "\n".join(text_line for _, text_line in body)
                    self.inline_js(code, where, first)
                else:
                    # A shell or data here-document: every line is still classified.
                    for body_number, body_text in body:
                        at = line if single_line else body_number
                        self.command(body_text, _Where(path, at, hook, body_text, depth), flavour)

    def command(self, command: str, where: _Where, flavour: str) -> list[tuple[str, str]]:
        """Classify and follow one logical command line; return the here-documents it reads."""
        self.deadline.check()
        for kind, detail in _classify(command):
            self.add(kind, where.path, where.line, where.excerpt, detail or where.hook)
        segments = _segments(command)
        if flavour == "other":
            # Python, Perl and Ruby run commands from string literals (os.system("sh x.sh")).
            for match in _QUOTED_RE.finditer(command):
                segments.extend(_segments(match.group(1) or match.group(2)))
        requests = []
        for segment in segments[:_MAX_SEGMENTS]:
            request = self.segment(segment, where)
            if request:
                requests.append(request)
        return requests

    # One command

    def segment(self, segment: _Segment, where: _Where) -> tuple[str, str] | None:
        self.node_options(segment.words, where)
        raw, name, args = _program(segment.words)
        if not name:
            return None
        reader: str | None = None
        if name == "node":
            reader = self.node(args, where)
        elif name in _TYPESCRIPT_RUNNERS:
            self.files.for_bun = True
            reader = self.node(args, where)
        elif name == "bun":
            reader = self.bun(args, where)
        elif name in _POSIX_SHELLS:
            reader = self.posix_shell(args, where)
        elif name in _SOURCE:
            if args:
                self.script_argument(args[0], "posix", where)
        elif name in _POWERSHELL:
            reader = self.powershell(args, where)
        elif name == "cmd":
            reader = self.cmd(args, where)
        elif _OTHER_INTERPRETER_RE.match(name):
            reader = self.other_interpreter(name, args, where)
        elif name in _PACKAGE_MANAGERS:
            self.package_manager(name, args, where)
        elif name in _PACKAGE_RUNNERS:
            words = [a for a in args if not a.startswith("-")]
            if words:
                self.report(KIND_SCRIPT_RUNS_EXTERNAL, f"{name} {words[0]}", where)
        else:
            self.direct(raw, where)
        if reader is None:
            return None
        return self.standard_input(segment, reader, where)

    def standard_input(
        self, segment: _Segment, reader: str, where: _Where
    ) -> tuple[str, str] | None:
        """An interpreter given no script reads its program from standard input."""
        if segment.stdin_file:
            self.run_as(segment.stdin_file, reader, where)
        elif segment.here_string is not None:
            self.inline(segment.here_string, reader, where)
        elif segment.heredoc:
            return reader, segment.heredoc
        elif segment.piped_from is not None:
            _, source, source_args = _program(segment.piped_from.words)
            if source in ("echo", "printf"):
                self.inline(" ".join(source_args), reader, where)
            else:
                # "cat payload.sh | sh": the package files the previous command reads.
                for argument in source_args:
                    path = self.files.inside(self.root, argument)
                    if path and self.files.lookup(path):
                        self.run_as(argument, reader, where)
        return None

    def node_options(self, words: list[str], where: _Where) -> None:
        """Options that a command gives to every node started after it, as in NODE_OPTIONS=..."""
        first = next((i for i, word in enumerate(words) if _NODE_OPTIONS_RE.search(word)), None)
        if first is None:
            return
        # The value can be one quoted word, several words, or stand after a separate "=".
        given = _NODE_OPTIONS_RE.sub(" ", " ".join(words[first:])).split()
        for index, word in enumerate(given):
            option, has_value, value = word.partition("=")
            following = given[index + 1] if index + 1 < len(given) else ""
            self.node_option(option, value if has_value else following, where)

    def node_option(self, option: str, value: str, where: _Where) -> None:
        """Follow an option of node that decides which code runs."""
        if option in _NODE_PRELOAD and value:
            if value.partition("/")[0] in _TYPESCRIPT_RUNNERS:  # as in "--import tsx"
                self.files.for_bun = True
            self.load_module(value, where)  # preloads run before the entry script
        elif option in _NODE_CONDITIONS and value.startswith(TYPES_CONDITION):
            self.report(KIND_SCRIPT_RUNS_UNREADABLE, f"files for the condition {value}", where)
        elif option in _NODE_OPTION_FILES or option == _NODE_DEFAULT_OPTION_FILE[0]:
            name = value if option in _NODE_OPTION_FILES else _NODE_DEFAULT_OPTION_FILE[1]
            path = self.files.inside(self.root, name)
            for copy in self.files.copies(path) if path else ():
                if "env" not in option or _NODE_OPTIONS_RE.search(copy.source()):
                    self.report(KIND_SCRIPT_RUNS_UNREADABLE, f"options in {copy.path}", where)

    def node(self, args: list[str], where: _Where) -> str | None:
        index = 0
        entry = None
        entry_is_url = False
        unsure = False  # whether the next word is the value of an option
        while index < len(args):
            argument = args[index]
            if argument == "--":
                entry = args[index + 1] if index + 1 < len(args) else None
                break
            if argument == "-":
                return "js"
            if not argument.startswith("-"):
                entry = argument
                break
            option, has_value, value = argument.partition("=")
            following = args[index + 1] if not has_value and index + 1 < len(args) else ""
            if option in _NODE_INLINE:
                self.inline_js(value if has_value else following, where)
                return None
            given = value if has_value else following
            takes_value = (
                option == "--run"
                or option in _NODE_PRELOAD
                or option in _NODE_CONDITIONS
                or option in _NODE_OPTION_FILES
                or option in _NODE_VALUE_OPTIONS
            )
            if option == "--run" and given:
                self.package_script(given, where)
                return None
            self.node_option(option, given if takes_value else "", where)
            entry_is_url = entry_is_url or option == "--entry-url"
            unsure = not (has_value or takes_value or _NODE_FLAG_RE.match(option))
            index += 1 if has_value or not takes_value else 2
        if entry is None:
            return "js"
        self.run_program(url_path(entry) if entry_is_url else entry, where, shown=entry)
        if unsure and index + 1 < len(args):
            for target in self.program_files(args[index + 1]):
                self.run_js(target, where)
        return None

    def bun(self, args: list[str], where: _Where) -> str | None:
        """Bun runs code as node does, and scripts and other packages as npm does."""
        self.files.for_bun = True
        for copy in self.files.copies(f"{self.root}/{_BUN_SETTINGS}"):
            self.report(KIND_SCRIPT_RUNS_UNREADABLE, f"options in {copy.path}", where)
        index = 0
        running = False  # whether the word "run" was there
        while index < len(args):
            argument = args[index]
            option, has_value, value = argument.partition("=")
            following = args[index + 1] if not has_value and index + 1 < len(args) else ""
            if argument == "-":
                return "js"
            if option in _NODE_INLINE:
                self.inline_js(value if has_value else following, where)
                return None
            if option in _BUN_PRELOAD:
                self.load_module(value if has_value else following, where)
            if argument.startswith("-"):
                takes_value = option in _BUN_PRELOAD or option in _BUN_VALUE_OPTIONS
                index += 2 if takes_value and not has_value else 1
                continue
            if argument in ("run", "run-script") and not running:
                running = True
                index += 1
                continue
            if argument == "exec" and not running:
                self.nested(" ".join(args[index + 1 :]), "posix", where)
            elif argument in _MANAGER_FETCH and not running:
                self.package_manager("bun", args[index:], where)
            elif argument in self.scripts:
                self.package_script(argument, where)
            elif running or argument not in _BUN_COMMANDS:
                self.run_program(argument, where)
            return None
        return None if running else "js"

    def program_files(self, argument: str) -> list[str]:
        return sorted(self.files.loadable(self.files.inside(self.root, argument)))

    def run_program(self, argument: str, where: _Where, *, shown: str = "") -> None:
        targets = self.program_files(argument)
        for target in targets:
            self.run_js(target, where)
        if not targets:
            self.report(KIND_SCRIPT_RUNS_EXTERNAL, shown or argument, where)

    def posix_shell(self, args: list[str], where: _Where) -> str | None:
        index = 0
        while index < len(args):
            argument = args[index]
            if argument in ("-o", "+o", "-O", "+O"):
                index += 2
                continue
            if argument == "--":
                index += 1
                break
            if re.fullmatch(r"[-+][A-Za-z]+", argument):
                letters = argument[1:]
                if argument.startswith("-") and "c" in letters:
                    command = args[index + 1] if index + 1 < len(args) else ""
                    self.nested(command, "posix", where)
                    return None
                if "s" in letters:
                    return "posix"
                index += 1
                continue
            break
        if index < len(args):
            self.script_argument(args[index], "posix", where)
            return None
        return "posix"

    def powershell(self, args: list[str], where: _Where) -> str | None:
        index = 0
        while index < len(args):
            argument = args[index]
            lowered = argument.lower()
            if lowered in ("-command", "-c", "-com"):
                self.nested(" ".join(args[index + 1 :]), "powershell", where)
                return None
            if lowered in ("-file", "-f"):
                if index + 1 < len(args):
                    self.script_argument(args[index + 1], "powershell", where)
                return None
            if lowered in ("-encodedcommand", "-enc", "-e", "-ec"):
                return None  # classified as an encoded payload; its text cannot be followed
            if lowered in _POWERSHELL_VALUE_OPTIONS:
                index += 2
                continue
            if argument.startswith("-"):
                index += 1
                continue
            path = self.files.inside(self.root, argument)
            if path and self.files.lookup(path):
                self.script_argument(argument, "powershell", where)
            else:
                self.nested(" ".join(args[index:]), "powershell", where)
            return None
        return "powershell"

    def cmd(self, args: list[str], where: _Where) -> str | None:
        for index, argument in enumerate(args):
            if argument.lower() in ("/c", "/k", "/r"):
                self.nested(" ".join(args[index + 1 :]), "cmd", where)
                return None
        return "cmd"

    def other_interpreter(self, name: str, args: list[str], where: _Where) -> str | None:
        index = 0
        while index < len(args):
            argument = args[index]
            if argument in ("-c", "-e", "-E", "-r"):
                code = args[index + 1] if index + 1 < len(args) else ""
                # The code itself is classified with the command; package files it names run.
                for word in _WORD_RE.findall(code):
                    for candidate in (word, f"{word}.py"):
                        path = self.files.inside(self.root, candidate)
                        if path and self.files.lookup(path):
                            self.script_argument(candidate, "other", where)
                            break
                return None
            if argument == "-m":
                module = args[index + 1] if index + 1 < len(args) else ""
                self.report(KIND_SCRIPT_RUNS_EXTERNAL, f"{name} -m {module}".strip(), where)
                return None
            if argument in ("-W", "-X"):
                index += 2
                continue
            if argument.startswith("-"):
                index += 1
                continue
            self.script_argument(argument, "other", where)
            return None
        return "other"

    def package_manager(self, name: str, args: list[str], where: _Where) -> None:
        words = [a for a in args if not a.startswith("-")]
        if not words:
            return
        first = words[0]
        if first in ("run", "run-script"):
            if len(words) > 1:
                self.package_script(words[1], where)
        elif first in _MANAGER_FETCH:
            # Installing or running a named package fetches code that this scan did not see.
            if len(words) > 1:
                self.report(KIND_SCRIPT_RUNS_EXTERNAL, " ".join([name, *words[:3]]), where)
        elif first in _NPM_SCRIPT_ALIASES:
            self.package_script(_NPM_SCRIPT_ALIASES[first], where)
        elif name != "npm" and first in self.scripts:
            self.package_script(first, where)

    def direct(self, raw: str, where: _Where) -> None:
        """A program named by path: a package file run directly, or something from outside."""
        path = self.files.inside(self.root, raw)
        target = self.files.lookup(path) if path else None
        if target:
            if target.lower().endswith(_JS_EXTENSIONS):
                if target.lower().endswith(TYPESCRIPT_SUFFIXES):
                    self.files.for_bun = True
                self.run_js(target, where)
            else:
                self.run_script(target, _flavour_of(target), where)
        elif _PATH_LIKE_RE.search(raw):
            self.report(KIND_SCRIPT_RUNS_EXTERNAL, raw, where)

    # Targets

    def run_as(self, argument: str, reader: str, where: _Where) -> None:
        if reader == "js":
            self.run_program(argument, where)
        else:
            self.script_argument(argument, reader, where)

    def script_argument(self, argument: str, flavour: str, where: _Where) -> None:
        path = self.files.inside(self.root, argument)
        target = self.files.lookup(path) if path else None
        if target:
            self.run_script(target, flavour, where)
        else:
            self.report(KIND_SCRIPT_RUNS_EXTERNAL, argument, where)

    def run_js(self, target: str, where: _Where) -> None:
        if not self.claim(f"js:{target}", where):
            return
        if not self.files.readable(target):
            # Worth a warning even if it can be analysed: hooks have no reason to run such files.
            self.report(KIND_SCRIPT_RUNS_UNREADABLE, target, where)
            if not self.files.runnable(target):
                return
        for copy in self.files.copies(target):
            self.add(KIND_SCRIPT_RUNS_JS, copy.path, 0, where.excerpt, where.hook)

    def run_script(self, target: str, flavour: str, where: _Where) -> None:
        if not self.claim(f"script:{target}", where):
            return
        if not self.files.readable(target):
            self.report(KIND_SCRIPT_RUNS_UNREADABLE, target, where)
            return
        for copy in self.files.copies(target):
            self.add(KIND_SCRIPT_RUNS_FILE, copy.path, 0, where.excerpt, where.hook)
            self.text(copy.text or "", copy.path, 0, where.hook, flavour, where.depth + 1)

    def load_module(self, specifier: str, where: _Where) -> None:
        """A module loaded from the package root, by a preload option or by inline code."""
        if is_data_url(specifier):
            self.inline_js(f"import({json.dumps(specifier)})", where)
            return
        targets = self.modules.loaded_by(self.root, specifier)
        for target in sorted(targets):
            self.run_js(target, where)
        for module in sorted(self.modules.builtins_for(self.root, specifier)):
            self.inline_js(f"import({json.dumps(module)})", where)
        # Any other name without a file here is a dependency, which is a package with its own
        # scan, or a module of Node.
        if not targets and (
            is_relative_specifier(specifier) or self.modules.leaves_package(self.root, specifier)
        ):
            self.report(KIND_SCRIPT_RUNS_EXTERNAL, specifier, where)

    def inline(self, code: str, reader: str, where: _Where) -> None:
        if reader == "js":
            self.inline_js(code, where)
        else:
            self.nested(code, reader, where)

    def inline_js(self, code: str, where: _Where, first_line: int | None = None) -> None:
        """JavaScript given on the command line or in a here-document, analysed in place."""
        digest = hashlib.sha256(code.encode("utf-8", "replace")).hexdigest()
        if not code.strip() or not self.claim(f"inline:{digest}", where):
            return
        start = where.line if first_line is None else first_line
        analysis = analyse_js(where.path, code, deadline=self.deadline, for_bun=self.files.for_bun)
        for o in analysis.observations:
            line = start + o.line - 1 if start else 0
            self.observations.append(replace(o, line=line, in_script=True))
        loaded = [*analysis.relative_requires, *analysis.package_requires, *analysis.worker_files]
        for specifier in loaded:
            self.load_module(specifier, where)

    def nested(self, command: str, flavour: str, where: _Where) -> None:
        """A command string run by "sh -c", "cmd /c" or "powershell -Command"."""
        if where.depth + 1 >= _MAX_DEPTH:
            self.report(KIND_SCRIPT_RUNS_UNREADABLE, "commands nested too deeply to follow", where)
            return
        inner = _Where(where.path, where.line, where.hook, where.excerpt, where.depth + 1)
        self.command(command, inner, flavour)

    def package_script(self, name: str, where: _Where) -> None:
        # "npm run build" is only indirection: what the named script does is what counts.
        text = self.scripts.get(name)
        if isinstance(text, str) and self.claim(f"npm:{name}", where):
            line = hook_line(self.manifest_text, name)
            depth = where.depth + 1
            self.text(text, self.manifest_path, line, where.hook, "posix", depth, single_line=True)


def analyse_scripts(
    manifest: Mapping[str, Any],
    manifest_text: str,
    manifest_path: str,
    root: str,
    files: Mapping[str, str | None] | PackageFiles,
    has_binding_gyp: bool,
    deadline: Deadline = NO_DEADLINE,
) -> list[Observation]:
    """Observations for every install hook in one package.json, and for what the hooks run.

    ``root`` is the folder of this package.json (a bundled dependency has its own). ``files``
    holds the package's files; a plain mapping of path to text (None when not read) also works.
    Observations inside a followed script file carry that file's path and line numbers. At the
    deadline the result is what was found so far.
    """
    hooks = install_hooks(manifest)
    scripts = manifest.get("scripts")
    follower = _Follower(
        _as_files(root, files),
        root,
        scripts if isinstance(scripts, dict) else {},
        manifest_text,
        manifest_path,
        deadline,
    )
    for hook, command in hooks.items():
        line = hook_line(manifest_text, hook)
        # Everything an install hook does is install-time behaviour, hence in_script=True.
        follower.add(KIND_HOOK, manifest_path, line, command, hook)
        with suppress(OutOfTime):  # the other hooks are still listed
            follower.text(command, manifest_path, line, hook, "posix", 0, single_line=True)

    observations = follower.observations
    _mark_download_then_run(observations)
    if has_binding_gyp and "preinstall" not in hooks and "install" not in hooks:
        observations.append(
            Observation(
                KIND_IMPLICIT_GYP,
                f"{root}/binding.gyp",
                0,
                "node-gyp rebuild",
                True,
                "install",
                capability=None,
            )
        )
    return observations


def _mark_download_then_run(observations: list[Observation]) -> None:
    """A script that downloads and also runs a file from outside the package runs what it fetched.

    "curl -o /tmp/x URL && sh /tmp/x" never pipes into a shell, so the pattern for piping a
    download into an interpreter misses it; the pair of observations in one file does not.
    """
    downloads = {o.path for o in observations if o.kind == KIND_SCRIPT_NETWORK}
    flagged = {o.path for o in observations if o.kind == KIND_SCRIPT_REMOTE_EXEC}
    for o in list(observations):
        if o.kind == KIND_SCRIPT_RUNS_EXTERNAL and o.path in downloads and o.path not in flagged:
            flagged.add(o.path)
            observations.append(replace(o, kind=KIND_SCRIPT_REMOTE_EXEC))
