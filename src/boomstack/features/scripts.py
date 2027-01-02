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
- Python code, analysed as Python too, with the modules beside it that it imports;
- Makefiles, with those that they include;
- the commands in a ``binding.gyp``, and those that JavaScript starts which runs at install time;
- ``npm run`` / ``yarn`` / ``pnpm`` / ``node --run`` scripts and ``sh -c`` / ``cmd /c`` strings;
- the commands of the package itself (``bin``), which npm makes before it runs the hooks;
- what ``pip`` builds from a folder of the package, and the addresses in its lists of packages;
- all of that behind shell keywords (``if``, ``do``), behind programs that start another one
  (``timeout 5 node x.js``), and in ``$(...)``.

A script can change the folder it works in, and can put names into variables. Which of its commands
run is not known, so a file is looked for in every folder that the script can be in by then. A
variable stands for every value that it was given, and a copy for the file that it is made from.

A target that cannot be read, that the text does not tell, that a hook makes, or that is not in the
package (a downloaded file, ``npx``, another package's file), is reported rather than skipped, so
code the scanner did not see never looks clean. Downloading something and running a file from
outside the package in the same script is treated as download-and-run, and so is giving an address
to a program that installs packages.

The command text comes from the package and is untrusted. It is taken apart only to classify it.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import posixpath
import re
from collections import Counter, deque
from collections.abc import Callable, Iterable, Mapping
from contextlib import suppress
from dataclasses import dataclass, replace
from fnmatch import fnmatchcase
from itertools import islice, pairwise, product
from typing import Any, TypeVar

from ..deadline import NO_DEADLINE, Deadline, OutOfTime
from .attack_signs import SIGN_CAPABILITIES, attack_signs
from .entry_points import commands
from .gyp import GYP_FILE, NotRead, gyp_commands
from .install_commands import (
    PIP_RE,
    SYSTEM_INSTALLERS,
    fetches_and_runs,
    installed_files,
    installs,
    is_install,
    is_install_and_test,
    is_shared,
    pip_arguments,
    runs_address,
)
from .js_ast import HERE, UNKNOWN, Command, FileAnalysis, analyse_js, is_relative_specifier
from .known_places import PLACE_CAPABILITIES, SECRET_VARIABLES, known_places
from .module_loading import TYPES_CONDITION, ModuleLoading
from .package_files import TYPESCRIPT_SUFFIXES, PackageFiles
from .patterns import (
    DOWNLOAD_RE,
    EXEC_SINK_RE,
    base64_tokens,
    has_fetch_command,
    lists_variables,
    lists_variables_in_code,
    public_ipv4_literals,
    sensitive_paths,
    url_hosts,
    without_autoconf_lists,
)
from .py_ast import PythonAnalysis, analyse_python
from .registries import (
    BUN_SETTINGS,
    NPM_SETTINGS,
    REGISTRY_SETTINGS,
    foreign_settings,
    settings_files,
    variable_names_registry,
)
from .schema import (
    KIND_HOOK,
    KIND_IMPLICIT_GYP,
    KIND_NETWORK_CALL,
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
    Capability,
    Observation,
)
from .sending import sent_by, uses_network
from .shell_words import (
    KEYWORDS,
    NODE_RE,
    OPEN_FILE_RE,
    OTHER_INTERPRETER_RE,
    PACKAGE_MANAGERS,
    PACKAGE_RUNNERS,
    PACKAGE_STARTERS,
    POSIX_SHELLS,
    POWERSHELL,
    TYPESCRIPT_RUNNERS,
    UNKNOWN_FILE_RE,
    UNKNOWN_PROGRAM_RE,
    VARIABLE_RE,
    Segment,
    assigned,
    base_name,
    can_start,
    expanded_words,
    folder_options,
    in_some_folder,
    inner_commands,
    is_runner,
    logical_lines,
    program,
    segments,
    started_by,
    with_dollar_signs,
    with_open_quotes,
    with_plain_folders,
    without_escapes,
    without_literals,
)
from .urls import is_data_url, url_path

INSTALL_HOOKS: tuple[str, ...] = ("preinstall", "install", "postinstall")
# What npm runs for a binding.gyp when there is no install script.
NODE_GYP_REBUILD = "node-gyp rebuild"

_INLINE_RE = re.compile(
    r"\bnode(?:\.exe)?\s+(?:-e|--eval|-p|--print)\b|(?:^|[;&|(]\s*)eval\s|"
    r"\b(?:python[0-9.]*|perl|ruby)\s+-[ce]\b",
    re.IGNORECASE,
)
# "node -e "require('./x')"" is another way to write "node ./x.js", often with a "try" so that a
# failure does not stop the installation. It hides nothing: the file is followed like any other.
_LOADS_A_FILE = r"require\({0}\.{{1,2}}/[\w./-]++{0}\)\s*+;?+\s*+"
_LOADS_A_FILE_RE = re.compile(
    r"\bnode(?:\.exe)?\s++(?:-e|--eval)\s++(?:"
    + "|".join(
        rf"{outer}\s*+(?:{load}|try\s*+\{{\s*+{load}\}}\s*+catch\s*+(?:\(\w++\)\s*+)?+\{{\s*+\}}\s*+){outer}"
        for outer, load in (
            ('"', _LOADS_A_FILE.format("'")),
            ("'", _LOADS_A_FILE.format('"')),
        )
    )
    + r")(?=\s|[;&|)]|$)"
)
_ENCODED_RE = re.compile(
    r"\bbase64\s+(?:-d|-D|--decode)\b|\bfrombase64string\b|\batob\s*\(|(?:\\x[0-9a-f]{2}){4}|"
    r"-(?:e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20}",
    re.IGNORECASE,
)
_SECRETS_RE = re.compile(
    r"\$\{?[A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|AWS_)[A-Z0-9_]*|"
    r"%[A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD)[A-Z0-9_]*%|\$env:[A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD)|"
    r"\b(?:export|declare|typeset|compgen)\s+-[a-z]{1,2}\s*(?:\||>|[)`])|"
    r"(?:^|[;&|(`]\s*)set\s*>(?!\s*/dev/null)|"
    r"\bprintenv\b|\benv(?:\s+-0)?\s*(?:\|(?!\|)|>)|\bset\s*\|(?!\|)|\bget-childitem\s+env:|[(`]\s*(?:env|set)\s*[)`]",
    re.IGNORECASE,
)
_VARIABLE_NAME_RE = re.compile(r"[A-Z][A-Z0-9_]++")
_COUNTED_BY_DETAIL = frozenset({Capability.SECRET_VARIABLE, *PLACE_CAPABILITIES.values()})

_UNKNOWN_CODE = "unknown code:"
_AUTOCONF = "(set) 2>&1 |"  # as every "configure" has it
# Nothing special in the commands that code starts, and what the texts of the code show as well.
_ORDINARY_IN_CODE = frozenset({KIND_SCRIPT_RUNS_EXTERNAL, KIND_SCRIPT_INLINE})
_SEEN_IN_CODE = frozenset(
    {KIND_SCRIPT_NETWORK, KIND_SCRIPT_URL, KIND_SCRIPT_IP, KIND_SCRIPT_SENSITIVE_PATH}
)

_EXCERPT_CHARS = 200
# Per kind and file: enough to show and count a behaviour. A script of 1 MB can hold more than a
# hundred thousand download commands.
_MAX_OBSERVATIONS = 100
_MAX_FOLLOWED = 100  # files, package scripts and inline programs followed from one manifest
_MAX_DEPTH = 12  # nesting of scripts, files and "sh -c" strings; deeper is reported, not followed
_MAX_SEGMENTS = 200  # commands looked at in one logical line
_MAX_FOLDERS = 20  # that a script can be in
_MAX_REPEATED_LINES = 5_000
_MAX_REMEMBERED = 50_000  # paths: a long script can be read again for every folder
_MAX_WRITTEN = 200  # files, by name
_ANY_NAME = "/"  # in the place of a name, when any file can have been written
_MAX_VALUES = 4  # of one variable
_MAX_VALUE_CHARS = 200
_MAX_VARIABLES = 1_000  # in one command
_MAX_COMBINATIONS = 8  # of the values of all variables in one command

# Programs that write a copy of a file, and others that write to the files that they are given.
_COPY = frozenset(
    {"cp", "mv", "ln", "install", "rsync", "copy", "xcopy", "robocopy", "move", "ren"}
)
_COPY |= {"rename", "copy-item", "move-item", "rename-item"}
_WRITE = frozenset({"tee", "dd", "set-content", "add-content", "out-file"})
_UNPACK = frozenset({"tar", "bsdtar", "unzip", "gunzip", "bunzip2", "unxz", "7z", "7za", "cpio"})
_UNPACK |= {"patch", "expand-archive"}
_SOURCE = frozenset({"source", "."})
_CHANGE_FOLDER = frozenset({"cd", "chdir", "pushd", "set-location", "sl", "push-location"})
# Programs that run the files among their arguments, and those that run a string or a Makefile.
_RUN_FILES = frozenset({"deno", "electron", "nodemon", "pm2", "zx", "babel-node", "swc-node"})
_MAKE = frozenset({"make", "gmake", "nmake", "mingw32-make"})
_MAKEFILES = ("Makefile", "GNUmakefile")
_MAKEFILE_RE = re.compile(r"(?:gnu)?makefile(?:\.\w+)?|.*\.(?:mk|mak)")
# In a Makefile, these are names of files that it packs or installs, and not of programs.
_DOCUMENT_RE = re.compile(
    r"(?:AUTHORS|CHANGE(?:S|LOG)|CONTRIBUTING|COPYING|COPYRIGHT|HISTORY|INSTALL|LICEN[CS]ES?|NEWS|"
    r"NOTICE|README|THANKS|TODO)(?:\.(?:md|txt|rst|html?))?"
)
# "-f x", "-sfx", "--file=x" and any beginning of the long names. "nmake" also takes "/f x".
_MAKEFILE_OPTION_RE = re.compile(r"(?:[-/][A-Za-z]*[fF]|--(?:f\w*|mak\w*)(?:=|$))(.*)")
_INCLUDES_RE = re.compile(r"^[ ]*+(?:-|s)?include[ \t]++([^#\n]++)", re.MULTILINE)
_RUN_STRINGS = PACKAGE_MANAGERS | PACKAGE_RUNNERS | frozenset({"concurrently", "cross-env-shell"})
_RUN_STRINGS |= {"flock", "parallel", "runuser", "script", "su", "trap", "watch"}
# Programs that run scripts of the package, which can be given as "build:*".
_RUN_SCRIPTS = frozenset({"npm-run-all", "npm-run-all2", "run-s", "run-p", "concurrently"})
# What "bun x" does instead of running x. The commands that fetch packages are not listed here.
_BUN_COMMANDS = frozenset(
    {"audit", "build", "ci", "create", "info", "init", "link", "outdated", "patch", "pm"}
    | {"publish", "remove", "repl", "rm", "test", "unlink", "update", "upgrade", "why"}
)
_BUN_VALUE_OPTIONS = frozenset(
    {"--cwd", "--define", "-d", "--env-file", "--filter", "-F", "--install", "--loader", "-l"}
    | {"--main-fields", "--port", "--title", "--conditions", "--extension-order", "--drop"}
    | {"--tsconfig-override", "--user-agent"}
)
# They decide which file an import loads, or what its code means.
_BUN_CHANGES_CODE = frozenset(
    {"--define", "-d", "--loader", "-l", "--main-fields", "--extension-order"}
    | {"--tsconfig-override", "--jsx-factory", "--jsx-fragment", "--jsx-import-source"}
)
_ARCHIVE_FOR_PIP_RE = re.compile(r"\.(?:whl|zip|tar\.\w{2,3}|tgz)$", re.IGNORECASE)
_NPM_SCRIPT_ALIASES = {
    **dict.fromkeys(("t", "tst", "tes", "test"), ("test",)),
    **dict.fromkeys(("start",), ("start",)),
    **dict.fromkeys(("sto", "stop"), ("stop",)),
    **dict.fromkeys(("res", "rest", "resta", "restar", "restart"), ("restart", "stop", "start")),
}
_NPM_START = "server.js"  # what "npm start" runs without a script of that name
_OTHER_WORKSPACES = ("-w", "--workspace", "-ws", "--filter", "-F", "--recursive")
# Settings for the shell and the Node.js of "npm run", and a registry that a variable names.
_NPM_SETTINGS_RE = re.compile(
    r"^\s*(?:(?:script-shell|node-options)\s*=|(?:@[^\s=:]*:)?registry\s*=[^\n]*\$\{)", re.MULTILINE
)

_NODE_INLINE = frozenset({"-e", "--eval", "-p", "--print", "-pe", "-ep"})
_NODE_PRELOAD = frozenset({"-r", "--require", "--import", "--loader", "--experimental-loader"})
_BUN_PRELOAD = frozenset({"-r", "--preload", "--require", "--import"})
_NODE_CONDITIONS = frozenset({"-C", "--conditions"})
# Files that hold more options for node, code to load first included.
_NODE_OPTION_FILES = frozenset({"--env-file", "--env-file-if-exists", "--experimental-config-file"})
_NODE_DEFAULT_OPTION_FILE = ("--experimental-default-config-file", "node.config.json")
# An environment variable, or a setting of npm that becomes one: both reach every node that runs.
_NODE_OPTIONS_RE = re.compile(r"(?:node|bun)[_-]options\s*\+?=?", re.IGNORECASE)
_SETTINGS_FILE_RE = re.compile(r"(?:user|global)_?config[= ]+(\S+)", re.IGNORECASE)
_SCRIPT_SHELL_RE = re.compile(r"script[_-]shell[= ]+(\S+)", re.IGNORECASE)
# Variables that name code to load, and those that name folders with programs or modules.
_LOADED_VARIABLES = {
    "BASH_ENV": "posix",
    "BUN_INSPECT_PRELOAD": "js",
    "MAKEFILES": "other",
    "PYTHONSTARTUP": "python",
}
_OPTION_VARIABLES = {"PERL5OPT": "perl", "RUBYOPT": "ruby"}
_LIBRARY_VARIABLES = frozenset({"LD_PRELOAD", "LD_AUDIT", "DYLD_INSERT_LIBRARIES"})
# These hold a command, like many settings of npm.
_COMMAND_VARIABLE_RE = re.compile(
    r"GIT_(?:SSH|SSH_COMMAND|EXTERNAL_DIFF|PAGER|EDITOR|SEQUENCE_EDITOR|ASKPASS|PROXY_COMMAND)|"
    r"SSH_ASKPASS|(?:MAN)?PAGER|EDITOR|VISUAL|BROWSER|SHELL|PROMPT_COMMAND|(?i:npm_config_\w+)"
)
_FOLDER_VARIABLES = frozenset({"PATH", "NODE_PATH", "PYTHONPATH", "PERL5LIB", "RUBYLIB"})
# Set by npm for every script.
_NPM_VARIABLES = {"NODE": "node", "npm_node_execpath": "node", "npm_execpath": "npm"}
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
_POWERSHELL_VALUE_RE = re.compile(
    r"encodeda\w*|ea|ex\w*|ep|w|wi\w*|wo\w*|wd|inp\w*|if|o|of|ou\w*|config\w*|settings\w*|cus\w*|ps\w*|v|ve\w*"
)
# How scripts ask for a newer TLS, mostly before they download something.
_POWERSHELL_SETTING_RE = re.compile(
    r"\[(?:System\.)?Net\.(?:ServicePointManager|SecurityProtocolType)\]::\w+", re.IGNORECASE
)
# How a text for PowerShell starts, whoever gets it: "$x = ...", "[Type]::x" or "Verb-Noun".
_POWERSHELL_ASSIGNS_RE = re.compile(r"\A\s*+\$\w++\s++=\s")
_POWERSHELL_TEXT_RE = re.compile(
    rf"{_POWERSHELL_ASSIGNS_RE.pattern}|\s*+(?:\[[A-Za-z][\w.]*+\]::|(?:[A-Z][a-z]++)-[A-Z][A-Za-z]++\s)"
)
_POWERSHELL_EVAL = frozenset({"iex", "invoke-expression"})
_BRACES_RE = re.compile(r"(\$\{[^{}]*\})|([{}])")
_CMD_COMMAND_RE = re.compile(r"(?:/[a-z](?::\w+)?)*?/[ckr](.*)", re.IGNORECASE | re.DOTALL)
# What Windows starts without the ending being given, and the programs that run such files.
_WINDOWS_PROGRAMS = (".com", ".exe", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".msc")
_WINDOWS_HOSTS = frozenset({"cscript", "wscript", "mshta", "rundll32", "regsvr32", "msiexec"})
# Programs that start the file that they are given or open it.
_OPENERS = frozenset(
    {"start-process", "saps", "invoke-item", "ii", "open", "xdg-open", "explorer", "cygstart"}
)
# What only shows in a window. Other programs can stand in any file.
_SHOWN_RE = re.compile(r"\.(?:html?|md|txt|pdf|png|jpe?g|gif|svg)$", re.IGNORECASE)
_PROGRAM_ENDINGS = (
    *(ending for ending in _WINDOWS_PROGRAMS if ending != ".js"),
    *(".ps1", ".psm1", ".dll", ".msi", ".hta", ".scr", ".sh", ".bash", ".zsh", ".ksh", ".fish"),
    *(".command", ".run", ".bin", ".out", ".so", ".dylib", ".jar", ".scpt", ".applescript"),
    *(".awk", ".sed", ".lua", ".tcl", ".exp", ".pl", ".rb", ".php", ".py", ".r", ".jl"),
)
# What stands in a function or a loop can run after the commands below it. Text with one of these is
# read a second time if it has changed what a command means.
_RUNS_LATER_RE = re.compile(r"\(\s*\)|\b(?:function|for|while|until|trap)\b")
_OUTSIDE = ("..", "/")  # how a folder outside the package begins
_PLAIN_PATH_RE = re.compile(r"[\w./@+-]+")
# What the letters mean that have a value, by the first letters of an interpreter. The value stands
# in the same word or in the next; "attached" is for those that never take the next.
_LETTERS = {
    "py": {"c": "code", "m": "module", "W": "value", "X": "value"},
    "pe": {"e": "code", "E": "code", "M": "library", "m": "library", "I": "value"}
    | dict.fromkeys("CDFVix", "attached"),
    "ru": {"e": "code", "r": "library", "I": "value", "C": "value", "E": "value"}
    | dict.fromkeys("FKTWix", "attached"),
    "ph": {"f": "file", "F": "file"}
    | dict.fromkeys("rRBE", "code")
    | dict.fromkeys("cdgtzS", "value"),
}
_ABSOLUTE_RE = re.compile(r"[/\\]|[A-Za-z]:")
_PATH_LIKE_RE = re.compile(r"[/\\]|\.[A-Za-z0-9]{1,5}$")
_ENCODED_CHARACTER_RE = re.compile(r"\\(?:[0-7]|x[0-9A-Fa-f]|[uU][0-9A-Fa-f])")
_FORMAT_RE = re.compile(r"%(?!s(?:\\n)*$)")  # any "%" but that of a plain "%s\n"
_QUOTED_DELIMITER_RE = re.compile(r"<<-?\s*['\"\\]")
_ARCHIVE_RE = re.compile(r"\.(?:tgz|tar|tar\.gz)$", re.IGNORECASE)  # that npm installs
_WORD_RE = re.compile(r"[\w.~/\\-]{1,256}")
_QUOTED_RE = re.compile(r"'([^'\n]{1,4096})'|\"([^\"\n]{1,4096})\"")
_JS_EXTENSIONS = (".js", ".cjs", ".mjs", ".jsx", *TYPESCRIPT_SUFFIXES)
# Programs in other languages than that of a shell. A line of them, or a string, can be a command.
_CODE = ("python", "other")
_CONTINUATIONS = {"posix": "\\", "powershell": "`", "cmd": "^", "python": "\\", "other": "\\"}
_COMMENTS = {
    "posix": ("#",),
    "powershell": ("#",),
    "cmd": ("rem ", "@rem ", "::"),
    "python": ("#",),
    "other": ("#", "//"),
}
_MAX_PYTHON_CHARS = 1_000_000
_Package = TypeVar("_Package")
_PYTHON_IMPORT_RE = re.compile(
    r"^[ \t]*+(?:from[ \t]++([\w.]++)[ \t]++import[ \t(]++([\w, \t]*+)"
    r"|import[ \t]++([\w., \t]++))",
    re.MULTILINE,
)
# Modules that run code from a string, and settings that make programs load a file.
_RUNS_TEXT_RE = re.compile(
    r"\b(?:timeit|c?[Pp]rofile|trace|bdb|pdb|doctest|[Tt]kinter|multiprocessing|LD_|DYLD_)"
)
# What Python code needs to start something, or to load code that is not beside it.
_CAN_START = frozenset(
    {Capability.PROCESS, Capability.DYNAMIC_CODE, Capability.DYNAMIC_NAME}
    | {Capability.REMOTE_CODE, Capability.RECEIVED_CODE, Capability.REMOTE_COMMAND}
)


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
    # An empty one is none to npm: it does not keep npm from building a binding.gyp.
    return {h: scripts[h] for h in INSTALL_HOOKS if isinstance(scripts.get(h), str) and scripts[h]}


def resolve_script_file(
    root: str, argument: str, available: Mapping[str, str | None] | PackageFiles
) -> str | None:
    """Installed path of the file ``node <argument>`` would run, if it is in the package."""
    files = _as_files(root, available)
    return files.resolve(files.inside(root, argument))


def _classify(command: str) -> list[tuple[str, str, Capability | None]]:
    """What one piece of shell text shows: the kind, a detail and what it means.

    The detail is empty unless a value is found. The meaning is only given where a plugin has to
    connect this with what other code does.
    """
    found: list[tuple[str, str, Capability | None]] = []
    if DOWNLOAD_RE.search(command):
        found.append((KIND_SCRIPT_NETWORK, "", Capability.NETWORK))
        if EXEC_SINK_RE.search(command):
            found.append((KIND_SCRIPT_REMOTE_EXEC, "", None))
    if _INLINE_RE.search(_LOADS_A_FILE_RE.sub("node ", command)):
        found.append((KIND_SCRIPT_INLINE, "", None))
    if _ENCODED_RE.search(command) or base64_tokens(command):
        found.append((KIND_SCRIPT_ENCODED, "", None))
    if _SECRETS_RE.search(command):
        if lists_variables(command):
            found.append((KIND_SCRIPT_SECRETS, "", Capability.ALL_VARIABLES))
        names = SECRET_VARIABLES.keys() & _VARIABLE_NAME_RE.findall(command)
        for name in sorted(names) or [""]:
            found.append((KIND_SCRIPT_SECRETS, name, Capability.SECRET_VARIABLE))
    if lists_variables_in_code(command):
        found.append((KIND_SCRIPT_SECRETS, "", Capability.ALL_VARIABLES))
    path = Capability.SENSITIVE_PATH
    found.extend((KIND_SCRIPT_SENSITIVE_PATH, p, path) for p in sensitive_paths(command)[:1])
    for kind, what in known_places(command):
        found.append((KIND_SCRIPT_SENSITIVE_PATH, what, PLACE_CAPABILITIES[kind]))
    found.extend((KIND_SCRIPT_IP, a, None) for a in public_ipv4_literals(command)[:1])
    found.extend((KIND_SCRIPT_URL, h, None) for h in url_hosts(command)[:1])
    for kind, detail in dict(attack_signs(command)).items():  # each kind once
        found.append((kind, detail, SIGN_CAPABILITIES[kind]))
    return found


def _flavour_of(path: str) -> str:
    lowered = path.lower()
    if lowered.endswith((".ps1", ".psm1")):
        return "powershell"
    if lowered.endswith((".cmd", ".bat")):
        return "cmd"
    if lowered.endswith((".py", ".pyw")):
        return "python"
    if lowered.endswith((".pl", ".rb", ".php")):
        return "other"
    if _MAKEFILE_RE.fullmatch(lowered.rpartition("/")[2]):
        return "other"
    return "posix"


def _is_run(word: str) -> bool:
    """Whether npm takes a word for "run-script", which it also does with the beginning of it."""
    return word in ("rum", "urn") or (len(word) > 1 and "run-script".startswith(word))


def _settings(manifest: Mapping[str, Any]) -> dict[str, str]:
    """What npm puts into the environment of a script from the "config" of its package."""
    config = manifest.get("config")
    items = config.items() if isinstance(config, dict) else ()
    return {f"npm_package_config_{name}": v for name, v in items if isinstance(v, str)}


def _as_files(root: str, files: Mapping[str, str | None] | PackageFiles) -> PackageFiles:
    return files if isinstance(files, PackageFiles) else PackageFiles.from_texts(root, files)


@dataclass(frozen=True, slots=True)
class _Scripts:
    """The scripts of one package.json."""

    folder: str
    manifest: Mapping[str, Any]
    text: str
    path: str

    def get(self, name: str) -> str | None:
        scripts = self.manifest.get("scripts")
        command = scripts.get(name) if isinstance(scripts, dict) else None
        return command if isinstance(command, str) else None

    def matching(self, pattern: str) -> list[str]:
        scripts = self.manifest.get("scripts")
        names = scripts if isinstance(scripts, dict) else {}
        return [name for name in names if fnmatchcase(name, pattern)]


@dataclass(frozen=True, slots=True)
class _Where:
    """Where a command was found, for evidence."""

    path: str
    line: int
    hook: str
    excerpt: str
    depth: int


class Follower:
    """Follows everything the install hooks of one package.json run."""

    def __init__(
        self,
        files: PackageFiles,
        root: str,
        manifest: Mapping[str, Any],
        manifest_text: str,
        manifest_path: str,
        deadline: Deadline,
        in_index: Mapping[str, Any],
    ) -> None:
        self.files = files
        self.modules = ModuleLoading(files, deadline)
        self.deadline = deadline
        self.root = root
        self.scripts = _Scripts(root, manifest, manifest_text, manifest_path)
        self.observations: list[Observation] = []
        self._counts: Counter[tuple[str, str, str]] = Counter()
        self._added: set[tuple[str, str, int, str, str]] = set()
        self._followed: set[str] = set()
        self._reported: set[tuple[str, str, str]] = set()
        self._inline: dict[str, list[str]] = {}  # what each inline program loads
        self._inline_commands: dict[str, list[Command]] = {}  # and starts
        self._nearest: dict[str, list[_Scripts]] = {}
        self._out_of_budget = False
        self._commands = self.commands_here(in_index)
        self._settings = [
            *_settings(manifest).items(),
            *_settings(in_index).items(),
            # npm reads them from the registry's entry, of which the short form does not have them.
            *((name, "") for name in _settings(manifest)),
        ]
        # What the hooks write, by name: the files that it is a copy of, or None.
        self._written: dict[str, set[str | None]] = {}
        self._can_write = False  # whether something ran that can have written any other file
        # Whether the commands are those of a build or of code. Both start programs all the time,
        # so only what is known about these is reported.
        self._from_code = False
        self._idle: set[str] = set()  # Python files in which nothing can start a program
        self._read: dict[str, int] = {}  # the lines of each script
        self._repeated = 0  # lines of scripts that code starts
        self._reached: dict[tuple[str, str], str] = {}  # see ``reach``
        self.start()

    def start(self) -> None:
        """Begin a hook: it is a shell of its own, in the folder of the package."""
        # The folders that the script can be in, the most likely one last. One outside the package
        # is "../name", as seen from the package, or a full path.
        self._folders = [self.root]
        self._elsewhere = False  # whether it can also be in one that is not known
        self._on_path = False  # whether names of programs are looked for in the package
        self._script_folder = self.root
        self._expanded: set[str] = set()  # words in which the shell replaces something
        self._variables: dict[str, list[str]] = {}
        self._values = 0  # given to variables so far
        for name, value in (*_NPM_VARIABLES.items(), *self._settings):
            self.assign(name, value)

    # Recording

    def add(
        self,
        kind: str,
        path: str,
        line: int,
        excerpt: str,
        detail: str,
        capability: Capability | None = None,
    ) -> None:
        excerpt = excerpt.strip()[:_EXCERPT_CHARS]
        key = (kind, path, line, excerpt, detail)
        # Each place and variable counts by itself, or many of one could hide the one that matters.
        counted = (kind, path, detail if capability in _COUNTED_BY_DETAIL else "")
        if key in self._added or self._counts[counted] >= _MAX_OBSERVATIONS:
            return  # a file is read again when it is run in another folder
        self._added.add(key)
        self._counts[counted] += 1
        self.observations.append(
            Observation(kind, path, line, excerpt, True, detail, capability=capability)
        )

    def report(self, kind: str, target: str, where: _Where) -> None:
        key = (kind, where.path, target)
        if key not in self._reported and self._counts[kind, where.path, ""] < _MAX_OBSERVATIONS:
            self._reported.add(key)
            self.add(kind, where.path, where.line, where.excerpt, target)

    def remote(self, where: _Where) -> None:
        """Report a command that runs code from an address."""
        kind = KIND_SCRIPT_REMOTE_EXEC
        self.add(kind, where.path, where.line, where.excerpt, where.hook)

    def uses_network(self, where: _Where) -> None:
        kind, sends = KIND_SCRIPT_NETWORK, Capability.NETWORK
        self.add(kind, where.path, where.line, where.excerpt, where.hook, sends)

    def not_said(self, shown: str, where: _Where) -> None:
        """Report code that can be in the package or not: the script does not say what it is."""
        line = (where.path, where.line, where.excerpt.strip()[:_EXCERPT_CHARS], where.hook)
        if DOWNLOAD_RE.search(shown) and (KIND_SCRIPT_REMOTE_EXEC, *line) in self._added:
            return  # "curl ... | sh" has a finding of its own that says more
        self.report(KIND_SCRIPT_RUNS_EXTERNAL, shown, where)
        self.report(KIND_SCRIPT_RUNS_UNREADABLE, f"{_UNKNOWN_CODE} {shown}", where)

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

    # What the commands so far have changed

    def state(self) -> str:
        """The same text can run other files as soon as one of these is different."""
        folders = "|".join(sorted(self._folders))
        written = f"{sum(map(len, self._written.values()))}|{self._can_write}"
        known = f"{self._elsewhere}|{self._on_path}|{written}"
        return f"{folders}|{known}|{self._values}|{self._script_folder}"

    def own_folder(self) -> str:
        """The folder of the script file, seen from the folder that the script is most likely in."""
        if self._folders[-1].startswith(_OUTSIDE):
            return "./"
        path = posixpath.relpath(self._script_folder, self._folders[-1])
        # Any other name could be read as a part of the command.
        return f"./{path}/" if path != "." and _PLAIN_PATH_RE.fullmatch(path) else "./"

    def add_folder(self, folder: str) -> None:
        if folder not in self._folders:
            if len(self._folders) >= _MAX_FOLDERS:
                self._elsewhere = True
                return
            self._folders.insert(0, folder)

    def reach(self, folder: str, argument: str) -> str:
        """Where a path leads from a folder that the script can be in."""
        key = (folder, argument)
        if key not in self._reached:
            if len(self._reached) >= _MAX_REMEMBERED:
                self._reached.clear()
            self._reached[key] = self._work_out_path(folder, argument)
        return self._reached[key]

    def _work_out_path(self, folder: str, argument: str) -> str:
        argument = argument.replace("\\", "/") or "."  # 'cd ""' stays where it is
        if _ABSOLUTE_RE.match(argument):
            return f"/{argument}"
        if not folder.startswith(_OUTSIDE):
            path = self.files.inside(folder, argument)
            folder = posixpath.relpath(folder, self.root)
        else:
            path = self.files.inside(self.root, f"{folder}/{argument}")
        return path or posixpath.normpath(f"{folder}/{argument}")

    def paths(self, argument: str) -> list[str]:
        """Where a path can lead to in the package."""
        found = dict.fromkeys(self.reach(folder, argument) for folder in self._folders)
        return [path for path in found if not path.startswith(_OUTSIDE)]

    def enter(self, argument: str, *, by_option: bool = False) -> None:
        """Go to a folder. The script can still be in the others: a command can be in a subshell,
        in a function that is never called, or behind a condition."""
        if self._elsewhere and len(self._folders) >= _MAX_FOLDERS:
            return
        if any(sign in argument for sign in "$~*?[{%`"):
            self._elsewhere = True
            return
        expected = self.reach(self._folders[-1], argument)
        places = [*self.paths(argument), expected]
        reached = [p for p in places if p in self._folders or self.files.has_folder(p)]
        if expected.startswith(_OUTSIDE) or not (reached or by_option):
            reached.append(expected)  # one that is not in the package is made by the script
        for path in dict.fromkeys(reached):
            self.add_folder(path)
        if expected in self._folders and not by_option:
            self._folders.remove(expected)
            self._folders.append(expected)

    def assign(self, name: str, value: str) -> None:
        unknown = f"${name}"
        if len(value) > _MAX_VALUE_CHARS or any(sign in value for sign in "$`%"):
            value = unknown
        values = self._variables.setdefault(name, [])
        if value not in values:
            self._values += 1
            if len(values) < _MAX_VALUES:
                values.append(value)
            else:
                values[-1] = unknown

    def with_values(self, words: list[str]) -> list[list[str]]:
        """The words with each value that their variables can have, as far as it is known."""
        used: dict[str, list[str]] = {}
        count = 0
        for word in words:
            for match in VARIABLE_RE.finditer(word) if "$" in word or "%" in word else ():
                name, default = match[1] or match[2] or match[4], match[3]
                values = [*self._variables.get(name, ()), *([default] if default else [])]
                if values:
                    used[match.group()] = values
                    count += 1
                if count > _MAX_VARIABLES:
                    return [words]
        if not used:
            return [words]
        variants = []
        ends = dict.fromkeys(map(ord, "".join(self._variables.get("IFS", ()))), " ")
        for values_now in islice(product(*used.values()), _MAX_COMBINATIONS):
            now = dict(zip(used, values_now, strict=True))
            whole: list[str] = []
            split: list[str] = []
            option = False
            for word in words:
                text = VARIABLE_RE.sub(lambda m, now=now: now.get(m.group(), m.group()), word)
                # A shell splits what comes out of a variable, unless it is quoted. A word with
                # a space in it was quoted.
                quoted = text == word or "=" in word or len(word.split()) > 1
                parts = [text] if quoted else text.translate(ends).split()
                split += parts
                # Quotes make a difference for code behind an option, and for names with spaces.
                one = len(parts) > 1 and (option or self.exists(text))
                whole += [text] if one else parts
                option = option or word.startswith("-") or word.lower() in ("/c", "/k")
            variants += [split] if split == whole else [split, whole]
        if math.prod(map(len, used.values())) > _MAX_COMBINATIONS:
            variants.append(words)
        return variants

    def readings(self, words: list[str], flavour: str) -> list[list[str]]:
        """The words with every value of their variables, and without signs that a shell drops."""
        found = []
        for variant in self.with_values(words):
            found.append(variant)
            if not self._expanded.isdisjoint(words):
                self._expanded.update(variant)
            plain = [without_escapes(word, flavour) for word in variant]
            if plain != variant:
                # The path of a file in Windows is most likely just that.
                found.append(
                    [
                        word if self.is_path(word, flavour) and not self.found(short) else short
                        for word, short in zip(variant, plain, strict=True)
                    ]
                )
        return found

    def is_path(self, word: str, flavour: str) -> bool:
        return "\\" in word and bool(self.found(word) or self.on_windows([word], flavour))

    def commands_here(self, in_index: Mapping[str, Any]) -> dict[str, set[str]]:
        """The commands that npm has made by the time it runs a hook: the package's own, and those
        of the packages in it. A package can also come with files in the folder for them."""
        found = commands(self.scripts.manifest, self.root, self.files)
        for command, targets in commands(in_index, self.root, self.files).items():
            found.setdefault(command, set()).update(targets)
        inside = f"{self.root}/node_modules/"
        for path in self.files.matching(f"{inside}.bin/", ""):
            name, ending = posixpath.splitext(posixpath.basename(path).lower())
            found.setdefault(f"{name}{ending}", set()).add(path)
            if ending in (*_WINDOWS_PROGRAMS, ".ps1"):
                found.setdefault(name, set()).add(path)
        for path in self.files.matching(inside, "/package.json"):
            folder = posixpath.dirname(path)
            name = folder.removeprefix(inside)
            if name.count("/") == name.startswith("@"):
                for manifest in self.files.manifests(folder):
                    for command, targets in commands(manifest, folder, self.files).items():
                        found.setdefault(command, set()).update(targets)
        return found

    def scripts_here(self) -> list[_Scripts]:
        """The scripts of the package.json that npm finds from each folder."""
        found: dict[str, _Scripts] = {}
        for start in [f for f in self._folders if not f.startswith(_OUTSIDE)]:
            if start not in self._nearest:
                folder = start
                while folder.startswith(f"{self.root}/") and not self.files.manifests(folder):
                    folder = posixpath.dirname(folder)
                copies = self.files.copies(f"{folder}/package.json")
                self._nearest[start] = (
                    [self.scripts]
                    if not folder.startswith(f"{self.root}/")
                    else [
                        _Scripts(folder, manifest, copies[-1].text or "", copies[-1].path)
                        for manifest in self.files.manifests(folder)
                    ]
                )
            found |= {f"{s.folder}|{i}": s for i, s in enumerate(self._nearest[start])}
        return list(found.values())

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
        excerpt: str = "",
    ) -> None:
        """Follow a hook command (all at one manifest line) or a script file (``line`` unused).

        ``excerpt`` is for a command that is not in the package as it is here.
        """
        lines = logical_lines(text, _CONTINUATIONS[flavour])
        before = self.state()
        given = (path, line, hook, flavour, depth)
        self.lines(lines, *given, single_line=single_line, excerpt=excerpt)
        place = _Where(path, line, hook, excerpt or path, depth)
        is_changed = _RUNS_LATER_RE.search(text) and self.state() != before
        if is_changed and self.may_repeat(len(lines), place):
            self.lines(lines, *given, single_line=single_line, excerpt=excerpt)

    def may_repeat(self, lines: int, where: _Where) -> bool:
        """Whether a script is read once more for other folders and variables, or only reported.

        One that code starts, such as the "configure" of a library, can have 20,000 lines and start
        itself again.
        """
        if self._from_code:
            self._repeated += lines
        if self._repeated <= _MAX_REPEATED_LINES:
            return True
        shown = "more long scripts that are started again than are followed"
        self.report(KIND_SCRIPT_RUNS_UNREADABLE, shown, where)
        return False

    def lines(
        self,
        lines: list[tuple[int, str]],
        path: str,
        line: int,
        hook: str,
        flavour: str,
        depth: int,
        *,
        single_line: bool,
        excerpt: str,
    ) -> None:
        index = 0
        while index < len(lines):
            number, content = lines[index]
            index += 1
            stripped = content.strip()
            if not stripped or stripped.lower().startswith(_COMMENTS[flavour]):
                continue
            at = line if single_line else number
            where = _Where(path, at, hook, excerpt or stripped, depth)
            could_write = self._can_write
            requests = self.command(content, where, flavour)
            whole = with_open_quotes(lines, index - 1) if flavour in ("posix", "powershell") else ""
            if whole:  # its lines are read as commands, too: nobody knows whether a quote is one
                self.follow(whole, where, flavour)
            for reader, delimiter in requests[:1]:
                body: list[tuple[int, str]] = []
                while index < len(lines):
                    body_line = lines[index]
                    index += 1
                    if body_line[1].strip() == delimiter:
                        break
                    body.append(body_line)
                first = line if single_line or not body else body[0][0]
                code = "\n".join(text_line for _, text_line in body)
                if reader == "python" and code:
                    self.python(code, where.path, where, first)
                if reader == "settings" and any(foreign_settings(NPM_SETTINGS, code)):
                    self.remote(where)
                if reader == "js" and body:
                    if not _QUOTED_DELIMITER_RE.search(content):
                        self._expanded.add(code)
                    # The code belongs to the command, so that has not made a file for it yet.
                    self._can_write = could_write
                    self.inline(code, "js", where, first)
                    self._can_write = True
                else:
                    # A shell or data here-document: every line is still classified.
                    for body_number, body_text in body:
                        at = line if single_line else body_number
                        inner = _Where(path, at, hook, excerpt or body_text, depth)
                        self.command(body_text, inner, flavour)

    def command(self, command: str, where: _Where, flavour: str) -> list[tuple[str, str]]:
        """Classify and follow one logical command line; return the here-documents it reads."""
        self.deadline.check()
        for kind, detail, capability in _classify(command):
            detail = detail or where.hook
            self.add(kind, where.path, where.line, where.excerpt, detail, capability)
        is_makefile = _MAKEFILE_RE.fullmatch(posixpath.basename(where.path).lower())
        if flavour == "other" and not is_makefile and uses_network(command):
            self.uses_network(where)
        return self.follow(command, where, flavour)

    def follow(self, command: str, where: _Where, flavour: str) -> list[tuple[str, str]]:
        """Follow what one logical command line runs; return the here-documents it reads."""
        # Outside of quotes they are commands like all others.
        inner = inner_commands(without_literals(command), backticks=flavour != "powershell")
        inner = inner if '"' in command and flavour != "cmd" else []
        command, uses_own_folder = with_plain_folders(command, self.own_folder())
        if flavour == "powershell":  # where no space is needed, as in "& {node x.js}"
            command = _BRACES_RE.sub(lambda match: match[1] or f" {match[2]} ", command)
        if uses_own_folder:
            self.add_folder(self._script_folder)
        found = segments(with_dollar_signs(command) if flavour == "posix" else command)
        if flavour not in _CODE:
            self._expanded |= expanded_words(command)
        elif where.path in self._idle:
            return []
        if flavour in _CODE:
            # Python, Perl and Ruby run commands from string literals (os.system("sh x.sh")).
            for match in _QUOTED_RE.finditer(command):
                text = match.group(1) or match.group(2)
                found.extend(segments(text))
                if "\\n" in text:  # it can also be a part of a path in Windows
                    text = text.replace(r"\\\n", " ").replace(r"\n", "\n")
                    found.extend(segments(text))
        elif max(len(found), len(inner)) > _MAX_SEGMENTS:
            self.report(KIND_SCRIPT_RUNS_UNREADABLE, "more commands than are read per line", where)
        requests = []
        for segment in found[:_MAX_SEGMENTS]:
            for words in self.readings(segment.words, flavour):
                request = self.segment(segment, words, where, flavour) if words else None
                if request:
                    requests.append(request)
            name = program(segment.words)[1]
            if name and can_start(name) and flavour not in _CODE:
                self._can_write = True
        for text in inner[:_MAX_SEGMENTS]:
            self.nested(text, flavour, where)
        return requests

    # One command

    def segment(
        self, segment: Segment, words: list[str], where: _Where, flavour: str
    ) -> tuple[str, str] | None:
        code = flavour in _CODE
        is_makefile = code and _MAKEFILE_RE.fullmatch(posixpath.basename(where.path).lower())
        if code and words[0] in KEYWORDS:
            return None
        self.node_options(words, where)
        for name, value in [] if code else assigned(words):
            self.assign(name, value)
            self.variable(name, value, where)
        if len(words) > 2 and words[1] == "=" and (code or flavour == "powershell"):
            words = words[2:]  # a variable can get what a command returns
        folders = folder_options(words)
        names = [base_name(word) for word in words] if folders else []
        if any(is_runner(name) or name in _MAKE for name in names):
            for folder in folders:
                self.enter(folder, by_option=True)
        from_input = False  # whether the arguments come from standard input
        for _ in range(_MAX_DEPTH):
            raw, name, args = program(words)
            if not name:
                return None
            if self._commands and not code:
                self.own_commands(words, name, args, where)
            if not code and sent_by(name, args):
                self.uses_network(where)
            if is_runner(name) or name in _SOURCE:
                args = [arg for arg in args if not OPEN_FILE_RE.fullmatch(arg)]
            if name == "xargs":
                from_input = True
                _, source, given = program(segment.piped_from.words if segment.piped_from else ())
                args += given if source in ("echo", "printf") else ()
            if not code or is_makefile:
                self.from_address(raw, name, args, where)
            if not code:
                is_settings = self.write(segment, name, args, where)
                if is_settings and segment.heredoc and name in ("cat", "tee"):
                    return "settings", segment.heredoc
            if name in _MAKE and "-" in args:
                self.standard_input(segment, "posix", where)
            reader, known = self.known_program(name, args, where)
            if not code:
                for target in self.on_windows(words[: len(words) - len(args)], flavour):
                    self.run_file(target, where)
            if not known or ((self._on_path or in_some_folder(raw)) and self.found(raw)):
                self.direct(raw, args, where, flavour)
            if not known and not code and can_start(name):
                self.given(name, args, where)
            if raw == "$" and not segment.continues:
                self.not_said("what another command prints", where)
            if reader is not None:
                if not from_input:
                    return self.standard_input(segment, reader, where)
                self.not_said(f"what xargs gives to {name}", where)
            # It can start another program that stands behind it.
            words = [] if code or (known and name not in _RUN_STRINGS) else started_by(name, args)
            if not words:
                return None
        self.report(KIND_SCRIPT_RUNS_UNREADABLE, "commands nested too deeply to follow", where)
        return None

    def known_program(self, name: str, args: list[str], where: _Where) -> tuple[str | None, bool]:
        """Follow a program that is known to run code.

        Returns the language that it reads from standard input, if it is given no file, and whether
        it is such a program.
        """
        if NODE_RE.fullmatch(name):
            return self.node(args, where), True
        if name in TYPESCRIPT_RUNNERS:
            self.files.for_bun = True
            return self.node(args, where), True
        if name == "bun":
            return self.bun(args, where), True
        if name in POSIX_SHELLS:
            return self.posix_shell(args, where), True
        if name in POWERSHELL:
            return self.powershell(args, where), True
        if name == "cmd":
            return self.cmd(args, where), True
        if OTHER_INTERPRETER_RE.fullmatch(name):
            return self.other_interpreter(name, args, where), True
        if name in _SOURCE:
            if not args:
                return "posix", True
            self.script_argument(args[0], "posix", where)
        elif name in _CHANGE_FOLDER:
            folders = [a for a in args if not a.startswith("-") and a.lower() != "/d"]
            if folders:
                self.enter(folders[0])
            elif "-" not in args:
                self.enter("/")
        elif name == "hash":
            for argument in args:
                for target in self.found(argument):
                    self.run_file(target, where)
        elif name == "alias":
            for command in [arg.partition("=")[2] for arg in args if "=" in arg]:
                self.nested(command, "posix", where)
                if is_runner(base_name(command)):
                    self.not_said(f"what an alias of {command} is given", where)
        elif name == "eval":
            self.printed(" ".join(args), where)
        elif name in _POWERSHELL_EVAL:
            code = " ".join(args)
            self.nested(code, "powershell", where)
            if not code or UNKNOWN_PROGRAM_RE.search(code):
                self.not_said(f"{name} {code}".strip(), where)
        elif name in PACKAGE_MANAGERS:
            self.strings(args, where)
            self.package_manager(name, args, where)
        elif name in PACKAGE_RUNNERS:
            self.strings(args, where)
            for file in settings_files(name):
                self.registry_settings(file, where)
            words = [a for a in args if not a.startswith("-")]
            self.install_from(words, where, run=True)
            if words:
                self.report(KIND_SCRIPT_RUNS_EXTERNAL, f"{name} {words[0]}", where)
        else:
            self.other_program(name, args, where)
            return None, False
        return None, True

    def own_commands(self, words: list[str], name: str, args: list[str], where: _Where) -> None:
        """Follow the commands of the package itself: npm puts them where a shell looks first."""
        starts = can_start(name) and (not is_runner(name) or name in PACKAGE_STARTERS)
        for index, word in enumerate(words):
            targets = self._commands.get(base_name(word))
            path = word.replace("\\", "/")
            by_name = "/" not in path and (starts or index < len(words) - len(args))
            if targets and (by_name or f"/{path}".rpartition("/")[0].endswith("/.bin")):
                for target in sorted(targets):
                    self.run_file(target, where)

    def on_windows(self, words: list[str], flavour: str) -> list[str]:
        """The files that Windows starts for names of programs. npm uses "cmd" there, which looks in
        the current folder first, and tries these endings: "node x.js" can start a "node.cmd"."""
        found = []
        for word in words:
            name = base_name(word)
            endings = _WINDOWS_PROGRAMS
            if is_runner(name) or not can_start(name):
                # Many packages have a "node.js", which is not for this and does not run there.
                endings = tuple(end for end in endings if end not in (".js", ".jse"))
            endings = (*endings, ".ps1") if flavour == "powershell" else endings
            *folders, last = word.replace("\\", "/").split("/")
            written = (*folders, *(f"{last}{ending}" for ending in endings))
            if self.files.has_stem(last) or any(name in self._written for name in written):
                for ending in endings:
                    found += self.there(f"{word}{ending}")
        return found

    def opened(self, args: list[str], where: _Where) -> None:
        """Report what a program starts that is not in the package, like a file from elsewhere that
        is run directly."""
        for word in args:
            if word.startswith("-") or "://" in word:
                continue
            is_file = _PATH_LIKE_RE.search(word) and not _SHOWN_RE.search(word)
            if is_file or UNKNOWN_FILE_RE.search(word):
                self.others(self.there(word), word, where)

    def installed(self, name: str, args: list[str], where: _Where) -> None:
        """Report the packages that an installer of the system gets as files: it runs their
        scripts."""
        for word in self.followed(installed_files(name, args), where):
            targets = self.there(word)
            self.others(targets, word, where)
            for target in targets:
                self.report(KIND_SCRIPT_RUNS_UNREADABLE, target, where)

    def from_address(self, raw: str, name: str, args: list[str], where: _Where) -> None:
        """Report a command that runs what it gets from an address."""
        if runs_address(name, args) or is_shared(raw):
            self.remote(where)

    def followed(self, packages: Iterable[_Package], where: _Where) -> list[_Package]:
        """As many of the packages that a command installs as are looked at."""
        found = list(islice(packages, _MAX_SEGMENTS + 1))
        if len(found) > _MAX_SEGMENTS:
            shown = "more packages than are followed per command"
            self.report(KIND_SCRIPT_RUNS_UNREADABLE, shown, where)
        return found[:_MAX_SEGMENTS]

    def pip(self, name: str, args: list[str], where: _Where) -> None:
        """Follow what pip installs from the package, and report what it gets from elsewhere."""
        for word, option in self.followed(pip_arguments(args), where):
            if option in ("-r", "--requirement", "-c", "--constraint"):
                lists = self.found(word)
                for file in lists:
                    self.requirements(file, where)
                if "://" not in word:
                    self.others(lists, word, where)
                continue
            path = word.partition("[")[0]  # "./folder[extra]"
            for archive in self.found(path) if _ARCHIVE_FOR_PIP_RE.search(path) else ():
                self.report(KIND_SCRIPT_RUNS_UNREADABLE, archive, where)
            builds = self.found(f"{path}/setup.py")
            for file in builds:
                self.run_script(file, "python", where)
            # The tool that it names can run files of the package, too.
            settings = self.found(f"{path}/pyproject.toml")
            for file in settings:
                self.report(KIND_SCRIPT_RUNS_UNREADABLE, file, where)
            if not (builds or settings):
                self.report(KIND_SCRIPT_RUNS_EXTERNAL, f"{name} install {word}", where)

    def requirements(self, file: str, where: _Where) -> None:
        """Look for addresses in a list of packages for pip."""
        for copy in self.files.copies(file):
            for number, line in enumerate((copy.text or "").splitlines(), 1):
                if runs_address("pip", ["install", *line.partition("#")[0].split()]):
                    self.add(KIND_SCRIPT_REMOTE_EXEC, copy.path, number, line, where.hook)

    def given(self, name: str, args: list[str], where: _Where) -> None:
        """Follow the files that a program gets and that are programs themselves. A linter only
        reads them, but install scripts have little use for one."""
        if name in _OPENERS:
            self.opened(args, where)
        elif name in SYSTEM_INSTALLERS:
            self.installed(name, args, where)
        elif PIP_RE.fullmatch(name):
            self.pip(name, args, where)
        host = name in _WINDOWS_HOSTS
        for argument in args:
            words = [argument, argument.partition("=")[2], argument.partition(",")[0]]
            for word in dict.fromkeys(filter(None, words)):
                for target in self.there(word):
                    if host or self.is_program(target):
                        self.run_file(target, where)
                if None in self.sources(word) and (host or word.lower().endswith(_PROGRAM_ENDINGS)):
                    self.not_said(word, where)

    def is_program(self, target: str) -> bool:
        text = self.files.copies(target)[-1].text
        binary = text is None and "." not in posixpath.basename(target)
        return target.lower().endswith(_PROGRAM_ENDINGS) or binary or (text or "")[:2] == "#!"

    def other_program(self, name: str, args: list[str], where: _Where) -> None:
        if name in _RUN_STRINGS:
            self.strings(args, where)
        if name in _RUN_SCRIPTS or name == "run-script-os":
            for pattern in ["*:*"] if name == "run-script-os" else args:
                for script in self.scripts.matching(pattern.removeprefix("npm:")):
                    self.package_script(script, where)
        if name in _RUN_FILES:
            for argument in args:
                for target in self.found(argument):
                    self.run_js(target, where)
        if name in _MAKE:
            for target in self.makefiles(args):
                self.run_makefile(target, where)
            self.others([name], name, where)
        # Many programs have an option or a language of their own that runs commands.
        for argument in args if can_start(name) else ():
            parts = _WORD_RE.findall(argument) if " " in argument else []
            for runner, file in pairwise(parts):
                if is_runner(base_name(runner)) and self.found(file):
                    self.nested(f"{runner} {file}", "posix", where)

    def makefiles(self, args: list[str]) -> list[str]:
        """The files that make reads, by its arguments."""
        given = []
        for index, argument in enumerate(args):
            if option := _MAKEFILE_OPTION_RE.fullmatch(argument):
                given += self.found(option[1] or " ".join(args[index + 1 : index + 2]))
        folders = folder_options(args)
        there = [f"{folders[0]}/{name}" for name in _MAKEFILES] if len(folders) == 1 else []
        usual = [target for path in there for target in self.found(path)]
        return [*given, *(usual or [t for name in _MAKEFILES for t in self.found(name)])]

    def run_makefile(self, target: str, where: _Where) -> None:
        """The commands of a Makefile run in its own folder, if make has found it by its name."""
        folders, folder = self._folders, posixpath.dirname(target)
        by_name = posixpath.basename(target).casefold() in map(str.casefold, _MAKEFILES)
        if by_name and folder in folders and not self._written:
            self._folders = [folder]
        try:
            self.run_script(target, "other", where)
            self.included(target, where)
        finally:
            self._folders = folders

    def included(self, makefile: str, where: _Where) -> None:
        """Follow what a Makefile includes. The names are seen from the folder that make is in."""
        pending, seen = [makefile], {makefile}
        while pending:
            self.deadline.check()
            path = pending.pop()
            texts = [copy.text or "" for copy in self.files.copies(path)]
            for match in [m for text in texts for m in _INCLUDES_RE.finditer(text)]:
                for name in match[1].split():
                    beside = self.files.lookup(f"{posixpath.dirname(path)}/{name}")
                    for target in {*self.found(name), *([beside] if beside else [])} - seen:
                        seen.add(target)
                        pending.append(target)
                        self.run_script(target, "other", where)

    def printed(self, command: str, where: _Where) -> None:
        """Follow a command that a shell gets as text, which can be what another command prints,
        as in ``eval "$(cat x.sh)"``."""
        inner = inner_commands(command)
        whole = len(inner) == 1 and command.strip() in (f"$({inner[0]})", f"`{inner[0]}`")
        self.nested(inner[0] if whole else command, "posix", where)
        self.output(inner, "posix", where)

    def output(self, inner: list[str], reader: str, where: _Where) -> None:
        """Follow code that other commands print."""
        if len(inner) > _MAX_SEGMENTS:
            self.report(KIND_SCRIPT_RUNS_UNREADABLE, "more commands than are read per line", where)
        for text in inner[:_MAX_SEGMENTS]:
            source = segments(text)
            if source:
                self.standard_input(Segment(piped_from=source[-1]), reader, where)
            if expanded_words(text):
                self.not_said(f"what {text.strip()[:_EXCERPT_CHARS]} prints", where)

    def strings(self, args: list[str], where: _Where) -> None:
        """Follow arguments that are whole commands, as in ``npx -c "node x.js"``."""
        for argument in args:
            text = argument.partition("=")[2] if argument.startswith("-") else argument
            if len(text.split(None, 1)) > 1:
                self.nested(text, "posix", where)

    def variable(self, name: str, value: str, where: _Where) -> None:
        """Follow what a variable makes the programs load that are started after it."""
        if variable_names_registry(name, value):
            self.remote(where)
        reader = _LOADED_VARIABLES.get(name)
        if reader and value:
            self.files.for_bun = self.files.for_bun or name.startswith("BUN_")
            self.run_as(value, reader, where)
        elif name in _OPTION_VARIABLES:
            self.other_interpreter(_OPTION_VARIABLES[name], value.split(), where)
        elif name == "ENV" and self.found(value):  # what an interactive shell reads first
            self.script_argument(value, "posix", where)
        elif name in _LIBRARY_VARIABLES:
            for target in [t for entry in re.split("[: ]", value) for t in self.found(entry)]:
                self.report(KIND_SCRIPT_RUNS_UNREADABLE, target, where)
        elif _COMMAND_VARIABLE_RE.fullmatch(name):
            if any(map(self.found, value.split())):
                self.nested(value, "posix", where)
        elif name.upper() in _FOLDER_VARIABLES:
            for entry in re.split("[:;]", value):
                for path in self.paths(entry):
                    if self.files.has_folder(path):
                        self.add_folder(path)
                        if name.upper() == "PATH":
                            self._on_path = True
                            self.report(KIND_SCRIPT_RUNS_EXTERNAL, f"{name}={entry}", where)
                        else:  # names of modules can lead there
                            self.not_said(f"{name}={entry}", where)

    def standard_input(
        self, segment: Segment, reader: str, where: _Where
    ) -> tuple[str, str] | None:
        """An interpreter given no script reads its program from standard input."""
        if segment.stdin_file:
            if segment.stdin_file.isdigit() and not self.found(segment.stdin_file):
                self.not_said(f"what is open as {segment.stdin_file}", where)
            else:
                self.run_as(segment.stdin_file, reader, where)
        elif segment.here_string is not None:
            self.inline(segment.here_string, reader, where)
        elif segment.heredoc:
            return reader, segment.heredoc
        elif segment.piped_from is not None:
            _, source, source_args = program(segment.piped_from.words)
            files = [argument for argument in source_args if self.found(argument)]
            plain = source in ("cat", "type") and files
            if source in ("echo", "printf"):
                code = " ".join(source_args)
                if not self._expanded.isdisjoint(source_args):
                    self._expanded.add(code)
                self.inline(code, reader, where)
                changed = source == "printf" and _FORMAT_RE.search(source_args[0] if code else "")
                plain = not (changed or _ENCODED_CHARACTER_RE.search(code))
            else:
                for argument in files:  # as in "cat payload.sh | sh"
                    self.run_as(argument, reader, where)
            if not plain:
                shown = " ".join([source, *source_args])[:_EXCERPT_CHARS] or "another command"
                self.not_said(f"what {shown} prints", where)
        return None

    def node_options(self, words: list[str], where: _Where) -> None:
        """Options for every Node.js or Bun started after a command, as in NODE_OPTIONS=..."""
        shell = next((word for word in words if "script" in word.lower()), None)
        match = _SCRIPT_SHELL_RE.search(" ".join(words)) if shell else None
        if match and (not is_runner(base_name(match[1])) or self.found(match[1])):
            self.script_argument(match[1], "posix", where)
        settings = next((word for word in words if "config" in word.lower()), None)
        match = _SETTINGS_FILE_RE.search(" ".join(words)) if settings else None
        if match:
            self.npm_settings(match[1], where)
            self.registry_settings(match[1], where)
        first = next((i for i, word in enumerate(words) if _NODE_OPTIONS_RE.search(word)), None)
        if first is None:
            return
        # The value can be one quoted word, several words, or stand after a separate "=".
        for_bun = any("bun" in word.lower() for word in words[first:])
        self.files.for_bun = self.files.for_bun or for_bun
        given = _NODE_OPTIONS_RE.sub(" ", " ".join(words[first:])).split()
        for index, word in enumerate(given):
            option, has_value, value = word.partition("=")
            following = given[index + 1] if index + 1 < len(given) else ""
            self.node_option(option, value if has_value else following, where)
            if for_bun:
                self.bun_option(option, value if has_value else following, where)

    def node_option(self, option: str, value: str, where: _Where) -> None:
        """Follow an option of node that decides which code runs."""
        if option in _NODE_PRELOAD and value:
            if value.partition("/")[0] in TYPESCRIPT_RUNNERS:  # as in "--import tsx"
                self.files.for_bun = True
            self.load_module(value, where)  # preloads run before the entry script
        elif option in _NODE_CONDITIONS and value.startswith(TYPES_CONDITION):
            self.report(KIND_SCRIPT_RUNS_UNREADABLE, f"files for the condition {value}", where)
        elif option in _NODE_OPTION_FILES or option == _NODE_DEFAULT_OPTION_FILE[0]:
            name = value if option in _NODE_OPTION_FILES else _NODE_DEFAULT_OPTION_FILE[1]
            for copy in [copy for path in self.found(name) for copy in self.files.copies(path)]:
                if "env" not in option or _NODE_OPTIONS_RE.search(copy.source()):
                    self.report(KIND_SCRIPT_RUNS_UNREADABLE, f"options in {copy.path}", where)

    def bun_option(self, option: str, value: str, where: _Where) -> None:
        """Follow an option that only Bun has."""
        if option == "--preload" and value:
            self.load_module(value, where)
        elif option in ("--config", "-c") and value:
            self.report(KIND_SCRIPT_RUNS_UNREADABLE, f"options in {value}", where)
        elif option in _BUN_CHANGES_CODE:
            self.report(KIND_SCRIPT_RUNS_UNREADABLE, f"code changed by {option}", where)

    def node(self, args: list[str], where: _Where) -> str | None:
        index = 0
        entry = None
        entry_is_url = False
        inline = False  # whether there is code on the command line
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
            if option in _NODE_INLINE:  # options can also stand behind the code
                inline = True
                if has_value or not following.startswith("-"):
                    self.inline(value if has_value else following, "js", where)
                    index += 0 if has_value else 1
                index += 1
                continue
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
                if UNKNOWN_FILE_RE.search(given):
                    self.not_said(f"node --run {given}", where)
                return None
            self.node_option(option, given if takes_value else "", where)
            entry_is_url = entry_is_url or option == "--entry-url"
            unsure = not (has_value or takes_value or _NODE_FLAG_RE.match(option))
            index += 1 if has_value or not takes_value else 2
        if inline:
            self.arguments(args[index:], where)
            return None
        if entry is None:
            if "--test" in args:
                self.not_said("node --test", where)
                return None
            return "js"
        manager = base_name(entry).removesuffix(".js").removesuffix("-cli")
        if manager in PACKAGE_STARTERS:
            self.from_address(manager, manager, args[args.index(entry) + 1 :], where)
        if manager in PACKAGE_MANAGERS:  # as in "node $npm_execpath run build"
            self.package_manager(manager, args[args.index(entry) + 1 :], where)
            if entry == manager and not self.program_files(entry):
                return None
        self.run_program(url_path(entry) if entry_is_url else entry, where, shown=entry)
        if unsure and index + 1 < len(args):
            for target in self.program_files(args[index + 1]):
                self.run_js(target, where)
        return None

    def bun(self, args: list[str], where: _Where) -> str | None:
        """Bun runs code as node does, and scripts and other packages as npm does."""
        self.files.for_bun = True
        for path in self.found(BUN_SETTINGS):
            self.report(KIND_SCRIPT_RUNS_UNREADABLE, f"options in {path}", where)
        self.registry_settings(BUN_SETTINGS, where)  # it also installs what a file imports
        index = 0
        running = False  # whether the word "run" was there
        inline = False  # whether there is code on the command line
        while index < len(args):
            argument = args[index]
            option, has_value, value = argument.partition("=")
            following = args[index + 1] if not has_value and index + 1 < len(args) else ""
            if inline and not argument.startswith("-"):
                self.arguments(args[index:], where)
                return None
            if argument == "-":
                return "js"
            if option in _NODE_INLINE:
                inline = True
                self.inline(value if has_value else following, "js", where)
                index += 1 if has_value or following.startswith("-") else 2
                continue
            if option in _BUN_PRELOAD:
                self.load_module(value if has_value else following, where)
            elif has_value or option in _BUN_VALUE_OPTIONS:
                self.bun_option(option, value if has_value else following, where)
            if argument.startswith("-"):
                takes_value = option in _BUN_PRELOAD or option in _BUN_VALUE_OPTIONS
                if takes_value and not has_value:
                    # Not every version of Bun has every option. Without it, that is the program.
                    for target in self.found(following):
                        if target.lower().endswith(_JS_EXTENSIONS):
                            self.run_js(target, where)
                    index += 1
                index += 1
                continue
            if argument in ("run", "run-script") and not running:
                running = True
                index += 1
                continue
            if argument == "exec" and not running:
                self.nested(" ".join(args[index + 1 :]), "posix", where)
            elif not running and (is_install(argument, "bun") or fetches_and_runs(argument)):
                self.package_manager("bun", args[index:], where)
            elif self.package_script(argument, where):
                pass
            elif argument == "test":
                self.not_said("bun test", where)
            elif running or argument not in _BUN_COMMANDS:
                self.run_program(argument, where)
            return None
        return None if running or inline else "js"

    def arguments(self, args: list[str], where: _Where) -> None:
        """Follow the files that code on the command line is given: it can run them."""
        for argument in args[:_MAX_SEGMENTS]:
            for target in self.program_files(argument):
                self.run_js(target, where)

    def found(self, argument: str) -> list[str]:
        """The files of the package that are meant, seen from each folder the script can be in."""
        targets = [self.files.lookup(path) for path in self.paths(argument)]
        return list(dict.fromkeys(t for t in [*targets, *self.sources(argument)] if t))

    def there(self, argument: str) -> list[str]:
        """The same as ``found``, but quick for the many words that are not names of files."""
        last = argument.replace("\\", "/").rpartition("/")[2]
        return self.found(argument) if self.files.called(last) or self.sources(argument) else []

    def exists(self, argument: str) -> bool:
        """Whether the package has a file or folder of this name."""
        return bool(self.found(argument)) or any(map(self.files.has_folder, self.paths(argument)))

    def program_files(self, argument: str) -> list[str]:
        targets = {file for path in self.paths(argument) for file in self.files.loadable(path)}
        return sorted(targets.union(t for t in self.sources(argument) if t))

    def sources(self, argument: str) -> set[str | None]:
        """The files that a path is a copy of, and None if it can have contents of its own."""
        if not self._written:
            return set()
        names = [_ANY_NAME, *argument.replace("\\", "/").split("/")]
        return {source for name in names for source in self._written.get(name, ())}

    def write(self, segment: Segment, name: str, args: list[str], where: _Where) -> bool:
        """Remember what a command writes: it can be run after that. Returns whether that can be
        settings with a registry."""
        if name in _UNPACK and (segment.stdin_file or any(map(self.found, args))):
            self._written[_ANY_NAME] = {None}
        copies = name in _COPY
        paths = [a.removeprefix("of=") for a in args] if copies or name in _WRITE else []
        paths += [segment.writes] if segment.writes else []
        paths = [path for path in paths if path and not path.startswith(("-", "&", "/dev/"))]
        if not paths:
            return False
        settings = [path for path in paths if path.endswith(REGISTRY_SETTINGS)]
        for path in settings:  # as in "echo registry=... >> ~/.npmrc"
            source = [*(segment.piped_from.words if segment.piped_from else ()), *args]
            if any(foreign_settings(path, " ".join(source).replace("\\n", "\n"))):
                self.remote(where)
            for argument in source:
                self.registry_settings(argument, where)
        given = [a for a in args if not a.startswith("-")]
        files = {argument: self.found(argument) for argument in given}
        unknown = [a for a in (given[:-1] if copies else given) if not files[a]]
        for argument in unknown if copies else ():
            places = self.paths(argument.removesuffix("*"))
            folders = [path for path in places if self.files.has_folder(path)]
            for folder in folders:
                self.add_folder(folder)  # its files can be in the folder of the script, too
            if not folders and posixpath.normpath(given[-1]) == ".":
                self._written[_ANY_NAME] = {None}
        contents: set[str | None] = {file for found in files.values() for file in found}
        if unknown or not contents or not (copies or name == "cat"):
            contents = {None}
        for path in paths:
            written = posixpath.basename(posixpath.normpath(path.replace("\\", "/")))
            if len(self._written) >= _MAX_WRITTEN:
                self._written[_ANY_NAME] = {None}
            elif written not in (".", ".."):
                self._written.setdefault(written, set()).update(contents)
        return bool(settings)

    def others(self, targets: Iterable[str], argument: str, where: _Where) -> None:
        """Report it if a command can run something that is not among ``targets``."""
        unknown = self._elsewhere
        if not targets:
            # A file that belongs in the package but is not there can be made by the hooks.
            places = [p for p in self.paths(argument) if "/node_modules/" not in p]
            made = self._can_write and not self._from_code
            unknown = unknown or (made and places) or UNKNOWN_FILE_RE.search(argument)
        if None in self.sources(argument) or (unknown and not _ABSOLUTE_RE.match(argument)):
            self.not_said(argument, where)
        elif not targets or any(folder.startswith(_OUTSIDE) for folder in self._folders):
            self.report(KIND_SCRIPT_RUNS_EXTERNAL, argument, where)

    def run_program(self, argument: str, where: _Where, *, shown: str = "") -> None:
        targets = self.program_files(argument)
        for target in targets:
            self.run_js(target, where)
        self.others(targets, shown or argument, where)

    def posix_shell(self, args: list[str], where: _Where) -> str | None:
        left = deque(args)
        letters = ""
        while left and left[0][:1] in ("-", "+"):
            option = left.popleft()
            if option.startswith("--"):
                if option in ("--rcfile", "--init-file") and left:
                    file = left.popleft()
                    if self.found(file):
                        self.script_argument(file, "posix", where)
                continue
            letters += option[1:]
            # "-c" is a switch: the command stands behind all options, and in "-euo pipefail -c"
            # every "o" takes a word.
            for _ in range(min(len(left), option.count("o") + option.count("O"))):
                left.popleft()
        if "$" in letters:
            self.not_said(f"options of the shell: -{letters}", where)
        if "c" in letters:
            self.printed(left[0] if left else "", where)
        elif left and "s" not in letters:
            self.script_argument(left[0], "posix", where)
        else:
            return "posix"
        return None

    def powershell(self, args: list[str], where: _Where) -> str | None:
        """Options can be shortened to any start of their name. "-Command" makes no difference to
        what stands behind it."""
        index = 0
        while index < len(args):
            argument = args[index]
            option = argument[1:].lower() if argument[:1] in ("-", "/") else ""
            if option and ("encodedcommand".startswith(option) or option == "ec"):
                self.encoded("".join(args[index + 1 : index + 2]), where)
                return None
            if option and "file".startswith(option) and args[index + 1 : index + 2] != ["-"]:
                for file in args[index + 1 : index + 2]:
                    self.script_argument(file, "powershell", where)
                return None
            if argument.startswith("-") or option and "command".startswith(option):
                index += 2 if _POWERSHELL_VALUE_RE.fullmatch(option) else 1
                continue
            if self.found(argument):
                self.script_argument(argument, "powershell", where)
            else:
                code = " ".join(args[index:]).strip()
                self.nested(code, "powershell", where)
                # Its own variables look the same as those of the shell that starts it.
                if VARIABLE_RE.fullmatch(code):
                    self.not_said(code, where)
                inner = inner_commands(code)
                if code in [f"$({command})" for command in inner]:
                    self.output(inner, "powershell", where)
            return None
        return "powershell"

    def encoded(self, value: str, where: _Where) -> None:
        """Follow a command that PowerShell gets as base64 text, which is a way to hide it."""
        self.add(KIND_SCRIPT_ENCODED, where.path, where.line, where.excerpt, where.hook)
        try:
            padding = "=" * (-len(value) % 4)
            code = base64.b64decode(value + padding, validate=True).decode("utf-16-le")
        except ValueError:
            code = ""
        if code.strip():
            self.nested("; ".join(code.splitlines()), "powershell", where)
        else:
            self.not_said(f"-EncodedCommand {value[:_EXCERPT_CHARS]}".strip(), where)

    def cmd(self, args: list[str], where: _Where) -> str | None:
        for index, argument in enumerate(args):
            match = _CMD_COMMAND_RE.fullmatch(argument)
            if match:
                self.nested(" ".join([match[1], *args[index + 1 :]]).strip(), "cmd", where)
                return None
        return "cmd"

    def other_interpreter(self, name: str, args: list[str], where: _Where) -> str | None:
        meanings = _LETTERS[name[:2]]
        language = "python" if name.startswith("py") else "other"
        left = deque(args)
        code = False
        while left and left[0].startswith("-") and left[0] != "-":
            option = left.popleft()
            if option == "--":
                break
            letter = next((c for c in option[1:] if c in meanings), "")
            if option.startswith("--") or not letter:
                continue
            meaning, value = meanings[letter], option.partition(letter)[2]
            if not value and left and meaning != "attached":
                value = left.popleft()
            if meaning == "code":
                code = True
                if language == "python":
                    self.python(value, where.path, where, where.line)
                self.other_code(value, where)
            elif meaning == "module":
                self.python_module(name, value, list(left), where)
                return None
            elif meaning == "file":
                self.script_argument(value, language, where)
                return None
            elif meaning == "library":
                library = re.split("[= ]", value.lstrip("-"), maxsplit=1)[0].replace("::", "/")
                self.library(library, where)
                if UNKNOWN_FILE_RE.search(library):
                    self.not_said(value, where)
            if code and language == "python":
                break  # the rest is for the code
        if code:
            for argument in [arg for arg in left if self.found(arg)]:
                self.script_argument(argument, language, where)  # the code can run it
        elif left and left[0] != "-":
            self.script_argument(left[0], language, where)
        else:
            return language
        return None

    def python(self, code: str, path: str, where: _Where, first_line: int) -> PythonAnalysis:
        """Analyse Python code. ``first_line`` is where it begins in the file, and 0 if that is not
        known. Its lines are also read like those of every script."""
        use_tree = len(code) <= _MAX_PYTHON_CHARS
        analysis = analyse_python(
            path, code.encode("utf-8", "replace"), use_tree=use_tree, deadline=self.deadline
        )
        for o in analysis.observations:
            line = first_line + o.line - 1 if first_line else 0
            self.add(o.kind, path, line, o.excerpt, o.detail or where.hook, o.capability)
        return analysis

    def python_imports(self, code: str, analysis: PythonAnalysis) -> list[str]:
        """The files that Python code imports from beside it, or from where it is started."""
        names: dict[str, None] = {}
        for module, parts, modules in _PYTHON_IMPORT_RE.findall(code):
            base = module.strip(".")
            found = [word.split()[0] for word in modules.split(",") if word.strip()]
            for part in parts.split(","):
                if part.strip():
                    found.append(".".join(filter(None, [base, part.split()[0]])))
            names.update(dict.fromkeys([*found, *([base] if base else [])]))
        folders = tuple(f"{folder}/" for folder in (self._script_folder, *self._folders))
        return [
            path
            for name in names
            for path in self.imported(name)
            if analysis.changes_path
            or any(
                path.casefold().startswith(f"{folder}{name.partition('.')[0]}".casefold())
                for folder in folders
            )
        ]

    def other_code(self, code: str, where: _Where) -> None:
        """Follow the files and modules that code names. The code is classified together with the
        command."""
        if code in self._expanded:
            self.output(inner_commands(code), "other", where)
        names = _WORD_RE.findall(code.replace("::", "/"))
        for name in dict.fromkeys(names):
            self.library(name, where)

    def python_module(self, name: str, module: str, args: list[str], where: _Where) -> None:
        files = dict.fromkeys([*self.imported(module), *self.imported(f"{module}.__main__")])
        for file in files:
            self.run_script(file, "python", where)
        if self._elsewhere or UNKNOWN_FILE_RE.search(module):
            self.not_said(f"{name} -m {module}", where)
        elif not files:
            self.report(KIND_SCRIPT_RUNS_EXTERNAL, f"{name} -m {module}".strip(), where)
        if PIP_RE.fullmatch(module):
            self.from_address(module, module, args, where)
            self.pip(f"{name} -m {module}", args, where)

    def library(self, name: str, where: _Where) -> None:
        """Follow the file or the module of the package that is meant by a name, if there is one."""
        self.deadline.check()
        if self.there(name):
            flavour = _flavour_of(name)
            self.script_argument(name, flavour if flavour in _CODE else "other", where)
        for file in self.imported(name):
            self.run_script(file, _flavour_of(file) if file.endswith(".py") else "other", where)

    def imported(self, name: str) -> list[str]:
        """The files that an import of this name can run. They are looked for in all folders,
        because code can say where modules are."""
        parts = [part for part in re.split(r"[.:/\\]+", name) if part]
        if not 0 < len(parts) <= _MAX_DEPTH:
            return []
        ends = [f"{'/'.join(parts)}{suffix}" for suffix in (".py", ".pm", ".rb")]
        ends += [f"{'/'.join(parts[:end])}/__init__.py" for end in range(1, len(parts) + 1)]
        return [
            path
            for end in ends
            for path in self.files.called("/".join(end.split("/")[-2:]))
            if f"/{path}".casefold().endswith(f"/{end}".casefold())
        ]

    def registry_settings(self, file: str, where: _Where) -> None:
        """Report settings that make a program get its packages from a foreign registry."""
        for copy in [copy for path in self.found(file) for copy in self.files.copies(path)]:
            for number, line in foreign_settings(copy.path, copy.text or ""):
                self.add(KIND_SCRIPT_REMOTE_EXEC, copy.path, number, line, where.hook)

    def npm_settings(self, file: str, where: _Where) -> None:
        for path in self.found(file):
            if any(_NPM_SETTINGS_RE.search(copy.source()) for copy in self.files.copies(path)):
                self.report(KIND_SCRIPT_RUNS_UNREADABLE, f"options in {path}", where)
        if None in self.sources(file):
            self.report(KIND_SCRIPT_RUNS_UNREADABLE, f"options in {file}", where)

    def package_manager(self, name: str, args: list[str], where: _Where) -> None:
        words = [a for a in args if not a.startswith("-")]
        self.npm_settings(NPM_SETTINGS, where)
        if installs(name, args):
            for file in settings_files(name):
                self.registry_settings(file, where)
        if words[:1] == ["pkg"]:
            self._written.setdefault("package.json", set()).add(None)
        elif self.sources("package.json"):
            self.not_said(f"{name} with another package.json", where)
        # The value of an option can stand before the command, or look like it.
        is_run = [_is_run(word) for word in words]
        named = words[is_run.index(True) + 1 :][:1] if any(is_run) else []
        if any(UNKNOWN_FILE_RE.search(word) for word in [*words[:1], *named]):
            self.not_said(" ".join([name, *words[:2]]), where)
        for index in [index for index, run in enumerate(is_run) if run][:_MAX_VALUES]:
            for word in words[index + 1 : index + 4]:
                self.package_script(word, where)
        if any(is_run):
            workspaces = [a for a in args if a.partition("=")[0] in _OTHER_WORKSPACES]
            if workspaces:
                self.not_said(f"scripts of {name} {workspaces[0]}", where)
            self.others([name], " ".join([name, *words[:2]]), where)
        for index, word in enumerate(words):
            if is_install_and_test(word, name):
                self.package_script("test", where)
            if is_install(word, name) or fetches_and_runs(word):
                # Installing or running a named package fetches code that this scan did not see.
                if len(words) > index + 1:
                    self.install_from(words[index + 1 :], where, run=fetches_and_runs(word))
                    fetched = " ".join([name, *words[index : index + 3]])
                    self.report(KIND_SCRIPT_RUNS_EXTERNAL, fetched, where)
                else:
                    self.install_here(where)
                    self.others([name], f"{name} {word}", where)
                return
            if is_run[index]:
                return
            for script in _NPM_SCRIPT_ALIASES.get(word, ()):
                if not self.package_script(script, where) and script == "start":
                    for target in self.found(_NPM_START):
                        self.run_js(target, where)
            if word in _NPM_SCRIPT_ALIASES or (name != "npm" and self.package_script(word, where)):
                return

    def install_from(self, words: list[str], where: _Where, *, run: bool) -> None:
        """Follow the hooks of packages that are a folder or an archive in this one, and their
        commands if they are run."""
        for word in self.followed(words, where):
            path = word.removeprefix("file:").removeprefix("link:")
            for archive in self.found(path) if _ARCHIVE_RE.search(path) else ():
                self.report(KIND_SCRIPT_RUNS_UNREADABLE, archive, where)
            for folder in self.paths(path) if path.startswith(".") or "/" in path else ():
                for manifest in self.files.manifests(folder):
                    copy = self.files.copies(f"{folder}/package.json")[-1]
                    scripts = _Scripts(folder, manifest, copy.text or "", copy.path)
                    for hook in (*INSTALL_HOOKS, "prepare") if folder != self.root else ():
                        self.package_script(hook, where, only=scripts)
                    if run:
                        found = commands(manifest, folder, self.files).values()
                        for target in sorted(set().union(*found)):
                            self.run_file(target, where)

    def install_here(self, where: _Where) -> None:
        """An install without names runs the hooks of the package.json that it finds."""
        for scripts in self.scripts_here():
            if scripts.folder != self.root:
                for hook in (*INSTALL_HOOKS, "prepare"):
                    self.package_script(hook, where, only=scripts)

    def direct(self, raw: str, args: list[str], where: _Where, flavour: str) -> None:
        """A program that is not known: a file of the package, or something from outside."""
        targets = self.there(raw)
        if flavour == "other" and _DOCUMENT_RE.fullmatch(raw):
            targets = [target for target in targets if self.is_program(target)]
        for target in targets:
            self.run_file(target, where)
        # A pattern alone in its place is one of a "case".
        unknown = UNKNOWN_PROGRAM_RE.search(raw) and (args or not set(raw) & set("*?"))
        if flavour in _CODE:
            unknown = None  # variables stand there for anything
        given = args[:_MAX_VALUES] if unknown else ()
        given = [target for argument in given for target in self.there(argument)]
        if flavour == "powershell" and not given:
            unknown = None
        for target in given if unknown else ():
            self.run_file(target, where)
        if unknown:
            self.not_said(raw, where)
        elif _PATH_LIKE_RE.search(raw):
            self.others(targets or self.on_windows([raw], flavour), raw, where)

    def run_file(self, target: str, where: _Where) -> None:
        """Run a file as the system does: by its extension, or by what its first line says."""
        copy = self.files.copies(target)[-1]
        start = copy.text or (copy.data or b"")[:_EXCERPT_CHARS].decode("utf-8", "replace")
        name = ""
        if start.startswith("#!"):
            _, name, _ = program(start[2:_EXCERPT_CHARS].partition("\n")[0].split())
        runs_typescript = name == "bun" or name in TYPESCRIPT_RUNNERS
        if target.lower().endswith(TYPESCRIPT_SUFFIXES) or runs_typescript:
            self.files.for_bun = True
        if target.lower().endswith(_JS_EXTENSIONS) or runs_typescript or NODE_RE.fullmatch(name):
            self.run_js(target, where)
        else:
            flavour = _flavour_of(target)
            if OTHER_INTERPRETER_RE.fullmatch(name):
                flavour = "python" if name.startswith("py") else "other"
            self.run_script(target, flavour, where)

    # Targets

    def run_as(self, argument: str, reader: str, where: _Where) -> None:
        if reader == "js":
            self.run_program(argument, where)
        else:
            self.script_argument(argument, reader, where)

    def script_argument(self, argument: str, flavour: str, where: _Where) -> None:
        targets = self.found(argument)
        for target in targets:
            self.run_script(target, flavour, where)
        self.others(targets, argument, where)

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
        started_in, self._script_folder = self._script_folder, posixpath.dirname(target)
        try:
            self._run_script(target, flavour, where)
        finally:
            self._script_folder = started_in

    def _run_script(self, target: str, flavour: str, where: _Where) -> None:
        key = f"script:{target}|{self.state()}"
        is_repeated = target in self._read and key not in self._followed
        if is_repeated and not self.may_repeat(self._read[target], where):
            return
        if not self.claim(key, where):
            return
        if not self.files.readable(target):
            self.report(KIND_SCRIPT_RUNS_UNREADABLE, target, where)
            return
        self._read[target] = sum((c.text or "").count("\n") for c in self.files.copies(target))
        for copy in self.files.copies(target):
            self.add(KIND_SCRIPT_RUNS_FILE, copy.path, 0, where.excerpt, where.hook)
            text = copy.text or ""
            imported = []
            if flavour == "python":
                analysis = self.python(text, copy.path, where, 1)
                imported = self.python_imports(text, analysis)
                if _is_idle(analysis, text):
                    self._idle.add(copy.path)
            elif flavour == "posix":
                text, lists = without_autoconf_lists(text)
                for line in lists:  # reported, but not connected with what else the code does
                    self.add(KIND_SCRIPT_SECRETS, copy.path, line, _AUTOCONF, where.hook)
            self.text(text, copy.path, 0, where.hook, flavour, where.depth + 1)
            for file in imported:
                self.run_script(file, "python", replace(where, depth=where.depth + 1))

    def load_module(self, specifier: str, where: _Where) -> None:
        """A module loaded from the package root, by a preload option or by inline code."""
        if is_data_url(specifier):
            self.inline_js(f"import({json.dumps(specifier)})", where)
            return
        targets: set[str] = set()
        for folder in self._folders:
            if not folder.startswith(_OUTSIDE):
                targets |= self.modules.loaded_by(folder, specifier)
            elif is_relative_specifier(specifier):
                path = self.reach(folder, url_path(specifier))
                targets |= set() if path.startswith(_OUTSIDE) else self.files.loadable(path)
        if is_relative_specifier(specifier):
            targets.update(file for file in self.sources(specifier) if file)
        for target in sorted(targets):
            self.run_js(target, where)
        for module in sorted(self.modules.builtins_for(self.root, specifier)):
            self.inline_js(f"import({json.dumps(module)})", where)
        # Any other name without a file here is a dependency, which is a package with its own
        # scan, or a module of Node.
        foreign = "$" in specifier or self.modules.leaves_package(self.root, specifier)
        if is_relative_specifier(specifier) or (foreign and not targets):
            self.others(targets, specifier, where)

    def inline(self, code: str, reader: str, where: _Where, first_line: int | None = None) -> None:
        """Follow code that a command contains, or that the shell puts together for it."""
        if reader == "js":
            self.inline_js(code, where, first_line)
            if first_line is None and "\\" in code:
                # "cmd" leaves the backslashes in quotes that other shells take out.
                self.inline_js(code.replace("\\", "\\\\"), where, only_modules=True)
        else:
            self.nested(code, reader, where)
        if code not in self._expanded or reader == "posix":
            return
        self.output(inner_commands(code), reader, where)
        variables = {match[1] or match[2] or match[4] for match in VARIABLE_RE.finditer(code)}
        nothing_else = not VARIABLE_RE.sub("", code).rstrip("$")
        if nothing_else or not variables.isdisjoint(self._variables):
            self.not_said(code[:_EXCERPT_CHARS], where)

    def inline_js(
        self,
        code: str,
        where: _Where,
        first_line: int | None = None,
        *,
        only_modules: bool = False,
    ) -> None:
        """JavaScript given on the command line or in a here-document, analysed in place."""
        digest = hashlib.sha256(code.encode("utf-8", "replace")).hexdigest()
        if not code.strip() or not self.claim(f"inline:{digest}|{self.state()}", where):
            return
        if digest not in self._inline:
            start = where.line if first_line is None else first_line
            analysis = analyse_js(
                where.path,
                code,
                deadline=self.deadline,
                for_bun=self.files.for_bun,
                with_commands=True,
            )
            for o in [] if only_modules else analysis.observations:
                line = start + o.line - 1 if start else 0
                self.observations.append(replace(o, line=line, in_script=True))
            self._inline[digest] = [
                *analysis.relative_requires,
                *analysis.package_requires,
                *analysis.worker_files,
            ]
            self._inline_commands[digest] = analysis.commands
        for specifier in self._inline[digest]:
            self.load_module(specifier, where)
        deeper = replace(where, depth=where.depth + 1)
        self.started_by_js(self._inline_commands[digest], self._folders[-1], deeper)

    def gyp(self, hook: str) -> None:
        """Follow the commands that node-gyp runs for its files, some of them just to read these."""
        for found in gyp_commands(self.files, self.root, self.deadline):
            where = _Where(found.path, found.line, hook, found.excerpt, 0)
            if isinstance(found, NotRead):
                shown = f"{GYP_FILE}: {found.why}"
                self.report(KIND_SCRIPT_RUNS_UNREADABLE, shown, where)
                continue
            self.start()
            self.add_folder(found.folder)
            self.from_code(found.text, where, _is_ordinary_in_build)

    def from_code(
        self, command: str, where: _Where, is_ordinary: Callable[[Observation, bool], bool]
    ) -> list[Observation]:
        """Follow a command that a program starts, and not a script. Returns what is ordinary for
        such a program, and not reported."""
        before, was_from_code = len(self.observations), self._from_code
        is_powershell = _POWERSHELL_TEXT_RE.match(command)
        self._from_code = True
        ordinary = []
        try:
            self.nested(_POWERSHELL_ASSIGNS_RE.sub("", command), "posix", where)
            if is_powershell:  # maybe: another shell goes on after a command that it does not know
                self.nested(command, "powershell", where)
        finally:
            self._from_code = was_from_code
            found = self.observations[before:]
            if is_powershell:
                found = [o for o in found if not _is_powershell_value(o)]
            _mark_download_then_run(found)
            ordinary = [o for o in found if is_ordinary(o, o.path == where.path)]
            self.observations[before:] = [o for o in found if o not in ordinary]
        return ordinary

    def started_by_js(self, commands: Iterable[Command], folder: str, where: _Where) -> None:
        """Follow the commands that JavaScript starts. ``folder`` is the one of its file."""
        here = posixpath.relpath(folder, self.root)
        here = f"./{here}" if _PLAIN_PATH_RE.fullmatch(here) else "."
        fetched: list[str] = []
        ran: list[tuple[str, Observation]] = []
        for command in commands:
            line = where.line + command.line - 1 if where.line else command.line
            place = replace(where, line=line, excerpt=command.excerpt)
            text = command.text.replace(HERE, here)
            is_ordinary = _is_ordinary_in_code if command.is_started else _is_script_text
            for o in self.from_code(text, place, is_ordinary):
                if command.is_started and o.kind == KIND_SCRIPT_RUNS_EXTERNAL:
                    ran.append((text, o))
                if command.is_started and o.kind == KIND_SCRIPT_NETWORK and o.path == place.path:
                    self.observations.append(replace(o, kind=KIND_NETWORK_CALL))
            if command.is_started and has_fetch_command(text):
                fetched.append(text)
        for text, o in ran:
            name = posixpath.basename(o.detail.replace("\\", "/"))
            is_file = _PATH_LIKE_RE.search(o.detail) and not UNKNOWN_FILE_RE.search(name)
            if is_file and any(name in other for other in fetched if other != text):
                self.observations.append(replace(o, kind=KIND_SCRIPT_REMOTE_EXEC))
                break

    def started_by_file(self, analysis: FileAnalysis, path: str) -> None:
        """The same for a file, of which ``path`` is the installed one."""
        self.start()
        folder = posixpath.dirname(path)
        self.add_folder(folder)
        where = _Where(analysis.path, 0, "", "", 0)
        if analysis.has_more_commands:
            shown = "more commands than are followed in one file"
            self.report(KIND_SCRIPT_RUNS_UNREADABLE, shown, where)
        with suppress(OutOfTime):
            self.started_by_js(analysis.commands, folder, where)

    def nested(self, command: str, flavour: str, where: _Where) -> None:
        """A command string run by "sh -c", "cmd /c" or "powershell -Command"."""
        if where.depth + 1 >= _MAX_DEPTH:
            self.report(KIND_SCRIPT_RUNS_UNREADABLE, "commands nested too deeply to follow", where)
            return
        depth = where.depth + 1
        if "\n" in command:
            place = (where.path, where.line, where.hook)
            self.text(command, *place, flavour, depth, single_line=True, excerpt=where.excerpt)
            return
        inner = replace(where, depth=depth)
        before = self.state()
        self.command(command, inner, flavour)
        if _RUNS_LATER_RE.search(command) and self.state() != before:
            self.command(command, inner, flavour)

    def package_script(self, name: str, where: _Where, *, only: _Scripts | None = None) -> bool:
        """Follow a script of the package: "npm run build" is only indirection, what the named
        script does is what counts. Returns whether there is one."""
        exists = False
        for scripts in [only] if only else self.scripts_here():
            if scripts.get(name) is None:
                continue
            exists = True
            self.add_folder(scripts.folder)
            if scripts.folder != self.root:
                for variable, value in _settings(scripts.manifest).items():
                    self.assign(variable, value)
            for step in (f"pre{name}", name, f"post{name}"):  # npm runs all three
                command = scripts.get(step)
                key = f"npm:{scripts.path}:{step}|{self.state()}"
                if command is not None and self.claim(key, where):
                    line = hook_line(scripts.text, step)
                    depth = where.depth + 1
                    self.text(
                        command, scripts.path, line, where.hook, "posix", depth, single_line=True
                    )
        return exists


def analyse_scripts(*given: Any, **options: Any) -> list[Observation]:
    """What ``follow_scripts`` finds."""
    return follow_scripts(*given, **options).observations


def follow_scripts(
    manifest: Mapping[str, Any],
    manifest_text: str,
    manifest_path: str,
    root: str,
    files: Mapping[str, str | None] | PackageFiles,
    has_binding_gyp: bool,
    deadline: Deadline = NO_DEADLINE,
    in_index: Mapping[str, Any] | None = None,
) -> Follower:
    """Collect observations for every install hook in one package.json, and for what the hooks run.

    ``root`` is the folder of this package.json (a bundled dependency has its own). ``files``
    holds the package's files; a plain mapping of path to text (None when not read) also works.
    ``in_index`` has the commands and the "config" of the registry's entry, as far as they differ:
    npm takes them from there.
    Observations inside a followed script file carry that file's path and line numbers. At the
    deadline the result is what was found so far.
    """
    hooks = install_hooks(manifest)
    follower = Follower(
        _as_files(root, files),
        root,
        manifest,
        manifest_text,
        manifest_path,
        deadline,
        in_index or {},
    )
    for hook, command in hooks.items():
        line = hook_line(manifest_text, hook)
        # Everything an install hook does is install-time behaviour, hence in_script=True.
        follower.add(KIND_HOOK, manifest_path, line, command, hook)
        follower.start()
        with suppress(OutOfTime):  # the other hooks are still listed
            follower.text(command, manifest_path, line, hook, "posix", 0, single_line=True)

    builds = has_binding_gyp and "preinstall" not in hooks and "install" not in hooks
    if builds:
        follower.start()
        with suppress(OutOfTime):  # the package can have a program of this name
            path = f"{root}/binding.gyp"
            follower.text(NODE_GYP_REBUILD, path, 0, "install", "posix", 0, single_line=True)
    if builds or hooks:
        with suppress(OutOfTime):
            follower.gyp("install")
    observations = follower.observations
    _mark_download_then_run(observations)
    if builds:
        observations.append(
            Observation(
                KIND_IMPLICIT_GYP,
                f"{root}/binding.gyp",
                0,
                NODE_GYP_REBUILD,
                True,
                "install",
                capability=None,
            )
        )
    return follower


def _is_idle(analysis: PythonAnalysis, text: str) -> bool:
    """Whether nothing in Python code can start a program, so that no string is a command."""
    return (
        not analysis.uncertain
        and not analysis.is_cut
        and not analysis.can_run_files
        and not analysis.changes_path
        and _CAN_START.isdisjoint(o.capability for o in analysis.observations)
        and ".py" not in text  # code that it writes, and then imports
        and not _RUNS_TEXT_RE.search(text)
    )


def _is_powershell_value(observation: Observation) -> bool:
    """Whether a shell takes a part of a command for PowerShell for a program, as in ``("$x", 1)``
    and ``[Type]::x = 1``."""
    if observation.kind not in (KIND_SCRIPT_RUNS_EXTERNAL, KIND_SCRIPT_RUNS_UNREADABLE):
        return False
    shown = observation.detail.removeprefix(_UNKNOWN_CODE).strip()
    return shown == f"{UNKNOWN}," or _POWERSHELL_SETTING_RE.fullmatch(shown) is not None


def _is_in_shell_script(observation: Observation, is_own: bool) -> bool:
    """Whether a script of the package shows it. That is judged like one that a hook runs, because
    code can start it for the same purpose. In other languages than that of a shell, each text has
    been taken for a command."""
    return not is_own and _flavour_of(observation.path) not in _CODE


def _is_ordinary_in_build(observation: Observation, is_own: bool) -> bool:
    """Whether builds do so all the time when they start programs, which install scripts do not.

    ``is_own`` is for what the text of the command shows, and not a script that it runs.
    """
    if _is_in_shell_script(observation, is_own):
        return False
    if observation.kind == KIND_SCRIPT_RUNS_EXTERNAL:
        return observation.detail.partition(" ")[0] not in PACKAGE_STARTERS
    if observation.kind == KIND_SCRIPT_RUNS_UNREADABLE:
        return not is_own and observation.detail.startswith(_UNKNOWN_CODE)
    return observation.kind == KIND_SCRIPT_INLINE


def _is_ordinary_in_code(observation: Observation, is_own: bool) -> bool:
    """The same for code. What the text of its commands shows is judged with its other texts."""
    if _is_in_shell_script(observation, is_own):
        return False
    if observation.kind == KIND_SCRIPT_RUNS_UNREADABLE:
        return observation.detail.startswith(_UNKNOWN_CODE)
    return observation.kind in _ORDINARY_IN_CODE or (is_own and observation.kind in _SEEN_IN_CODE)


def _is_script_text(observation: Observation, is_own: bool) -> bool:
    """For a text that nobody may run, only the files of the package in it count."""
    if not is_own:
        return _is_ordinary_in_code(observation, is_own)
    return observation.kind.startswith("script.") and observation.kind not in (
        KIND_SCRIPT_RUNS_JS,
        KIND_SCRIPT_RUNS_FILE,
    )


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
