"""What programs that install packages are told to install: an address, a file, or only a name.

A package brings scripts of its own, or is code that is started right away. So an install script
that gives one of these programs an address runs code from there, as "curl ... | sh" does, and
nothing of it is in the package that is scanned. A name is something else: it stands for a package
in the registry or the distribution that the computer is set up for, unless the script names another
registry with it.

Everything here only reads the words of a command, which come from a package that nobody trusts.
Which program accepts an address, and in what form, was tried with the programs themselves: apt,
dpkg and apk do not. For zypper, flatpak, snap, conda, cargo, brew and what Windows has, it comes
from their documentation.
"""

from __future__ import annotations

import re
from collections.abc import Container, Iterable, Iterator, Sequence
from itertools import islice

from .registries import is_npm_option, is_pip_option, names_npm_registry, names_pip_index
from .shell_words import PACKAGE_MANAGERS, PACKAGE_RUNNERS, base_name, can_start


def _beginnings(command: str, shortest: str) -> set[str]:
    """npm takes any beginning of a command that no other command has."""
    return {command[:end] for end in range(len(shortest), len(command) + 1)}


# Commands of npm and the programs like it, with the other names that npm has for them.
_INSTALL_AND_TEST = frozenset(
    {"it", "cit", "si", "sit"}
    | _beginnings("install-test", "install-t")
    | _beginnings("install-ci-test", "install-ci")
    | _beginnings("clean-install-test", "clean-install-")
)
_INSTALL = frozenset(
    {"i", "in", "ins", "inst", "insta", "instal", "install", "add", "a", "ci", "ic"}
    | {"isnt", "isnta", "isntal", "isntall", "clean-install"}
    | _beginnings("install-clean", "install-cl")
    | _beginnings("isntall-clean", "isntall-")
    | _INSTALL_AND_TEST
)
# The others have fewer names for it. What npm takes for one can be a script of the package there.
_INSTALL_ELSEWHERE = frozenset({"i", "install", "add", "ci", "install-test"})
_RUN = frozenset({"exe", "exec", "x", "dlx"})
# They fetch a package that is not there, but without an address they mostly do not.
_LINK_OR_CREATE = frozenset(
    {"lin", "link", "ln", "innit"} | _beginnings("init", "ini") | _beginnings("create", "cr")
)

# What only asks a registry, or sends it something. Only the first word counts: behind an option, a
# word can be its value.
_ONLY_ASK = frozenset(
    {
        "access",
        "adduser",
        "dist-tag",
        "help",
        "info",
        "login",
        "logout",
        "outdated",
        "owner",
        "ping",
    }
    | {"publish", "s", "search", "show", "token", "unpublish", "v", "view", "whoami"}
)
_RUN_SCRIPT = frozenset({"run", "run-script"})
# With these, yarn, pnpm and Bun read all options themselves. npm does that with every command.
_READ_ALL_OPTIONS = _INSTALL_ELSEWHERE | {
    *("a", "c", "config", "create", "dedupe", "deploy", "fetch", "global", "import", "link"),
    *("recursive", "set", "up", "update", "upgrade"),
}

PIP_RE = re.compile(r"(?:pip|pipx|uv|uvx)[\d.]*")
_PIP_COMMANDS = frozenset({"install", "download", "wheel", "add", "inject"})
# They stand in front of the code that uv, pipx and deno run.
_BEFORE_CODE = frozenset({"run", "tool", "install", "i", "x", "test", "serve", "bench", "compile"})
_RPM_FAMILY = frozenset({"dnf", "dnf5", "microdnf", "yum", "zypper"})
_PACMAN_FAMILY = frozenset({"pacman", "yay", "paru"})
_BY_COMMAND = _RPM_FAMILY | {"flatpak", "brew", "cargo", "conda", "mamba"}
_COMMANDS = frozenset({"install", "in", "reinstall", "localinstall", "localupdate"})
_COMMANDS |= {"upgrade", "update", "up", "downgrade", "swap"}
# They run what stands at an address without installing it.
_SCRIPT_HOSTS = frozenset({"mshta", "regsvr32"})
SYSTEM_INSTALLERS = frozenset(
    {"dpkg", "rpm", "apt", "apt-get", "apk", "snap", "installer", "msiexec"}
    | _BY_COMMAND
    | _PACMAN_FAMILY
)
_OTHERS = SYSTEM_INSTALLERS | _SCRIPT_HOSTS | {"deno", "rundll32"}
_SYSTEM_PACKAGE_RE = re.compile(
    r"\.(?:deb|rpm|apk|snap|flatpak|flatpakref|m?pkg|msi|msix|appimage|pkg\.tar(?:\.\w{1,4})?)",
    re.IGNORECASE,
)

# The options that make these programs install something, alone or with other letters: "-Uvh".
_RPM_INSTALLS_RE = re.compile(r"-(?![A-Za-z]*[qVKe])[A-Za-z]*[iUF]|--(?:install|upgrade|freshen)$")
_RPM_INSTALLS_AGAIN = "--reinstall"
_DPKG_INSTALLS_RE = re.compile(r"-[A-Za-z]*[iR]|--(?:install|unpack|recursive)$")
_PACMAN_INSTALLS_RE = re.compile(r"-[A-Za-z]*U|--upgrade$")
# The file can stand in the same word, but "/passive" is another option.
_MSI_INSTALLS_RE = re.compile(
    r"[/-](?:package|update|j[um]?|i|a|p)(?=$|[\\/.]|[A-Za-z]:)", re.IGNORECASE
)

_SCHEME = r"(?:(?:git|hg|svn|bzr)\+)?(?:https?|ftps?|git|ssh)://"
# With what can stand in front of it in one word: "name @ https://..." and "/i:https://...".
_ADDRESS_RE = re.compile(
    rf"(?:[\w.-]+(?:\[[^\]]*\])?\s*@\s*|[/-][A-Za-z]{{1,10}}:?)?{_SCHEME}", re.IGNORECASE
)
# A folder that another computer shares, which Windows also reaches over the internet.
_SHARE_RE = re.compile(r"(?:[/-][A-Za-z]{1,10}:?)?\\\\[\w.-]+(?:@\w+)*\\")
# npm also takes "name@address", an address without its slashes, and short forms for repositories:
# "user/project" is on GitHub, even if the package has a folder of that name.
_NPM_ALIAS = r"(?:(?:@[^/@\s]+/)?[^/@:\s]+@)?"
_NPM_ADDRESS_RE = re.compile(
    rf"{_NPM_ALIAS}(?:(?:git\+)?(?:https?|ssh|git|github|gitlab|bitbucket|gist):)|[^@/\s]+@[^:.\s]+\.[^:\s]+:.",
    re.IGNORECASE | re.DOTALL,
)
_ON_GITHUB_RE = re.compile(rf"{_NPM_ALIAS}[A-Za-z0-9_][\w.%-]*/[\w.%-]+(?:#.*)?", re.DOTALL)
_CAPITAL_RE = re.compile(r"[A-Z]")
_IMPORTS_RE = re.compile(rf"(?:import|from)\s*\(?\s*['\"]{_SCHEME}", re.IGNORECASE)

# The address behind these, and behind the options for a registry, is not one of a package.
_PROXY = frozenset({"--proxy", "--https-proxy", "--trusted-host"})
# Behind these, "client/app" is a folder or the like and no repository.
_HAS_VALUE = frozenset(
    {"-C", "-F", "-L", "-c", "-w", "--cache", "--cache-dir", "--cache-folder", "--cafile"}
    | {"--config", "--cwd", "--dir", "--directory", "--env-file", "--filter", "--global-folder"}
    | {"--globalconfig", "--link-folder", "--location", "--lockfile-dir", "--modules-folder"}
    | {"--node-gyp", "--prefix", "--project", "--scope", "--script-shell", "--store-dir", "--tag"}
    | {"--userconfig", "--virtual-store-dir", "--workspace"}
)
# Their value is a package or code, and not a setting. A list of constraints for pip can also say at
# which address a package is.
_NAME_CODE = frozenset(
    {"-p", "--package", "--from", "--spec", "--with", "--with-editable", "--with-requirements"}
    | {"-r", "--requirement", "-c", "--constraint", "-e", "--editable", "--preload", "--import"}
)
_ATTACHED_RE = re.compile(rf"-[rce]{_SCHEME}", re.IGNORECASE)
# Options without a value, so that the next word is what the program runs.
_FLAG_RE = re.compile(
    r"-[AfgnqrsvyBN]+|--(?:yes|quiet|silent|verbose|force|global|offline|isolated|reload|"
    r"no-[\w-]+|prefer-[\w-]+|allow-[\w-]+|unstable[\w-]*|ignore-existing|refresh|cached-only)?"
)
# Programs of PowerShell that start another one, with its arguments in one text.
_STARTS_TEXT = frozenset({"start-process", "saps"})
_MAX_INSTALLERS = 4  # in one command, behind programs that start another one


def is_install(word: str, manager: str) -> bool:
    """Whether npm or a program like it takes a word for "install"."""
    if manager == "npm":
        return _npm_command(word) in _INSTALL
    return word in _INSTALL_ELSEWHERE or (manager, word) in (("bun", "a"), ("pnpm", "it"))


def installs(manager: str, args: Sequence[str]) -> bool:
    """Whether npm or a program like it gets packages from a registry."""
    if manager == "yarn" and all(arg.startswith("-") for arg in args):
        return True
    known = _INSTALL if manager == "npm" else _INSTALL_ELSEWHERE | {"a"}
    known |= _RUN | _LINK_OR_CREATE | {"up", "update", "upgrade"}
    return any(_npm_command(arg) in known for arg in args)


def is_install_and_test(word: str, manager: str) -> bool:
    """Whether the "test" script of the package runs after that installation."""
    return manager in ("npm", "pnpm") and _npm_command(word) in _INSTALL_AND_TEST


def fetches_and_runs(word: str) -> bool:
    """Whether the word behind this one is a package to fetch and run."""
    return _npm_command(word) in _RUN


def _npm_command(word: str) -> str:
    """npm also reads "installTest" as "install-test"."""
    return _CAPITAL_RE.sub(lambda match: f"-{match[0].lower()}", word)


def runs_address(name: str, args: Sequence[str]) -> bool:
    """Whether a program, or one that it starts, gets code from an address in its arguments and
    runs it."""
    if _is_installer(name):
        return _takes_address(name, args)
    if not can_start(name):
        return False
    words = list(args)
    if name in _STARTS_TEXT:  # "Start-Process msiexec -ArgumentList '/i ...'"
        words = [part for arg in args for part in re.split(r"[\s,]+", arg) if part]
    starts = (n for n, word in enumerate(words) if _is_installer(base_name(word)))
    return any(
        _takes_address(base_name(words[start]), words[start + 1 :])
        for start in islice(starts, _MAX_INSTALLERS)
    )


def is_shared(program: str) -> bool:
    """Whether a program is a file of another computer."""
    return _SHARE_RE.match(program) is not None


def _is_installer(name: str) -> bool:
    return (
        name in _OTHERS
        or name in PACKAGE_MANAGERS
        or name in PACKAGE_RUNNERS
        or PIP_RE.fullmatch(name) is not None
    )


def _takes_address(name: str, args: Sequence[str]) -> bool:
    if name in PACKAGE_RUNNERS:
        found = any(_is_npm_address(word, option) for word, option in _first(args))
        return found or names_npm_registry(_own_arguments(args))
    if name in PACKAGE_MANAGERS:
        return _npm_takes_address(args) or _names_registry(name, args)
    if PIP_RE.fullmatch(name):
        return _pip_takes_address(name, args) or _names_index(name, args)
    if name == "deno":
        return _runs_first(args) or any(map(_IMPORTS_RE.search, args))
    if name == "rundll32":  # with an address, it only opens a browser
        return any(map(_SHARE_RE.match, args))
    if name in _SCRIPT_HOSTS or name == "msiexec":
        return any(_ADDRESS_RE.match(arg) or _SHARE_RE.match(arg) for arg in args)
    installs = (
        (name == "rpm" and _rpm_installs(args))
        or (name in _PACMAN_FAMILY and any(map(_PACMAN_INSTALLS_RE.match, args)))
        or (name in _BY_COMMAND and not _COMMANDS.isdisjoint(args))
    )
    return installs and any(map(_ADDRESS_RE.match, args))


def _rpm_installs(args: Sequence[str]) -> bool:
    return _RPM_INSTALLS_AGAIN in args or any(map(_RPM_INSTALLS_RE.match, args))


def _is_npm_address(word: str, option: str) -> bool:
    """``option`` is the one in front of the word, if the word can be its value."""
    if _NPM_ADDRESS_RE.match(word):
        return option not in _PROXY and not is_npm_option(option)
    return option not in _HAS_VALUE and _ON_GITHUB_RE.fullmatch(word) is not None


def _npm_takes_address(args: Sequence[str]) -> bool:
    """A word that is the value of an option can look like the command, so each is tried."""
    commands = {arg: _npm_command(arg) for arg in args}
    if not (_INSTALL | _LINK_OR_CREATE).isdisjoint(commands.values()):
        found = _words(args)
    else:
        runs = frozenset(arg for arg, command in commands.items() if command in _RUN)
        found = _first(args, runs) if runs else ()
    return any(_is_npm_address(word, option) for word, option in found)


def _pip_takes_address(name: str, args: Sequence[str]) -> bool:
    if name.startswith("uvx"):
        return any(_ADDRESS_RE.match(word) for word, _ in _pip_words(_first(args)))
    if _PIP_COMMANDS.isdisjoint(args):
        return "run" in args and _runs_first(args)
    return any(_ADDRESS_RE.match(word) for word, _ in _pip_words(_words(args)))


def _names_registry(name: str, args: Sequence[str]) -> bool:
    if not args or _npm_command(args[0]) in _ONLY_ASK:
        return False
    if name == "npm":
        # Behind "--" are the arguments of what it runs. Of an installation, they are packages.
        end = args.index("--") if "--" in args else len(args)
        runs = not (_RUN | _RUN_SCRIPT).isdisjoint(map(_npm_command, args[:end]))
        return names_npm_registry(args[:end] if runs else args)
    return names_npm_registry(_own_arguments(args, _RUN, _READ_ALL_OPTIONS))


def _names_index(name: str, args: Sequence[str]) -> bool:
    if not args or args[0] in _ONLY_ASK | {"index", "list"}:
        return False
    runs_code = name.startswith("uvx") or ("run" in args and _PIP_COMMANDS.isdisjoint(args))
    return names_pip_index(_own_arguments(args, _BEFORE_CODE) if runs_code else args)


def _own_arguments(
    args: Sequence[str], commands: Container[str] = (), read_all: Container[str] = ()
) -> Sequence[str]:
    """The arguments in front of the code that a program runs: those behind it are for the code.
    ``commands`` can stand between them, and with ``read_all`` the program reads all arguments."""
    before = ""
    for index, arg in enumerate(args):
        if arg.startswith("-") and arg != "-":
            option, _, value = arg.partition("=")
            before = "" if value or _FLAG_RE.fullmatch(option) else option
            continue
        if arg in read_all:
            return args
        if not before and arg not in commands:
            return args[:index]
        before = ""
    return args


def _words(args: Sequence[str]) -> Iterator[tuple[str, str]]:
    """Each word with the option in front of it, and the values of options that name code."""
    before = ""
    for arg in args:
        option, _, value = arg.partition("=")
        if not arg.startswith("-"):
            yield arg, before
            before = ""
            continue
        before = arg
        if value and option in _NAME_CODE:
            yield value, option
        elif _ATTACHED_RE.match(arg):
            yield arg, ""


def _first(args: Sequence[str], commands: Container[str] = ()) -> Iterator[tuple[str, str]]:
    """What a program runs: the first word, and the values of options that name a package. The
    words behind that are for the code that runs. After one of ``commands`` it starts again."""
    before, is_open = "", True
    for arg in args:
        if arg.startswith("-") and arg != "-":
            option, _, value = arg.partition("=")
            if value and option in _NAME_CODE and is_open:
                yield value, option
            before = "" if value or _FLAG_RE.fullmatch(option) else option
            continue
        if is_open:
            yield arg, before
        # Nothing says that an unknown option has no value, so the word can be that.
        is_open = arg in commands or (is_open and bool(before))
        before = ""


def _runs_first(args: Sequence[str]) -> bool:
    words = [arg for arg in args if arg not in _BEFORE_CODE]
    return any(_ADDRESS_RE.match(word) for word, _ in _pip_words(_first(words)))


def _pip_words(words: Iterable[tuple[str, str]]) -> Iterator[tuple[str, str]]:
    """Without the values of options that say where packages come from."""
    return (
        (word, option)
        for word, option in words
        if option not in _PROXY and not is_pip_option(option)
    )


def pip_arguments(args: Sequence[str]) -> Iterator[tuple[str, str]]:
    """What pip is told to install, each with the option in front of it."""
    for index, arg in enumerate(args):
        if arg in _PIP_COMMANDS:
            yield from _pip_words(_words(args[index + 1 :]))
            return


def installed_files(name: str, args: Sequence[str]) -> list[str]:
    """The arguments of an installer of the system that are files, whatever they are called."""
    words = [arg for arg in args if not arg.startswith("-") and not _ADDRESS_RE.match(arg)]
    named = [word for word in words if name in SYSTEM_INSTALLERS and is_system_package(word)]
    if name == "msiexec":
        for index, arg in enumerate(args):
            if option := _MSI_INSTALLS_RE.match(arg):
                named += (
                    [arg[option.end() :]]
                    if option.end() < len(arg)
                    else args[index + 1 : index + 2]
                )
        return [file for file in dict.fromkeys(named) if not _ADDRESS_RE.match(file)]
    if (
        (name == "dpkg" and any(map(_DPKG_INSTALLS_RE.match, args)))
        or (name == "rpm" and _rpm_installs(args))
        or (name in _PACMAN_FAMILY and any(map(_PACMAN_INSTALLS_RE.match, args)))
    ):
        return words
    return named


def is_system_package(word: str) -> bool:
    ending = word[-20:]
    return any(match.end() == len(ending) for match in _SYSTEM_PACKAGE_RE.finditer(ending))
