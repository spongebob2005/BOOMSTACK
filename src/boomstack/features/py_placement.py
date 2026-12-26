"""Find files that take the place of something that is not theirs.

An installer copies the files of a wheel wherever the wheel says, over files that other packages
have there. A package can so replace the ``pip`` command, a module of another project or the
settings of the Python installation itself, and none of that shows in what its own code does.

Names of commands are compared without case and suffix, as on Windows ``GIT.exe`` is ``git``.
"""

from __future__ import annotations

import posixpath
import re
import sys
from collections.abc import Iterator, Mapping
from typing import Any

from ..models import ArchiveContents
from .py_build import SETUPTOOLS_GROUPS, read_entry_points
from .python_files import COMPILED_SUFFIXES, SOURCE_SUFFIXES, PythonFiles
from .schema import (
    KIND_PY_HIDDEN_FILE,
    KIND_PY_LOADED_BY,
    KIND_PY_REPLACES,
    Observation,
)

# The two folders of a wheel from which files go to the folder for commands.
_COMMAND_RE = re.compile(
    r"[^/]+\.data/(?:scripts|data/(?:bin|scripts))/(?P<name>[^/]+)", re.IGNORECASE
)
_DATA_RE = re.compile(r"[^/]+\.data/data/(?P<path>.+)", re.IGNORECASE)
# Windows looks for a program in the current folder first, which is this one when pip builds the
# package. A "make.bat" is there to be called by its name.
_PROGRAM_RE = re.compile(r"(?!make\.bat\Z)[^/]+\.(?:exe|com|bat|cmd)", re.IGNORECASE)
_COMMAND_SUFFIX_RE = re.compile(r"\.(?:exe|com|bat|cmd|ps1|pyw?|sh|fish|csh|nu)\Z")
_LIBRARY_RE = re.compile(r"lib(?:64)?/python[0-9.]+t?/(?!(?:site|dist)-packages/)(?P<path>.+)")
_SETTINGS_RE = re.compile(r"pyvenv\.cfg|python[^/]*\._pth|python[^/]*\.(?:dll|zip)|dlls/.+")
# On Windows, "python.exe" is in the folder for commands and looks for these beside it, for any
# library before it looks in the folders of Windows.
_BESIDE_PYTHON_RE = re.compile(r"pyvenv\.cfg|python[^/]*\.(?:_pth|zip)|[^/]+\.dll")
# With the first line of this file, pip takes every package from another server.
_PIP_SETTINGS = frozenset({"pip.ini", "pip.conf"})
_COMMAND_GROUPS = ("console_scripts", "gui_scripts")
_MAX_PER_KIND = 50
_MAX_EXCERPT = 160

# Commands that people and other programs run without thinking of a Python package, with the
# projects that may bring them.
_COMMANDS: Mapping[str, frozenset[str]] = {
    name: frozenset(owners.split())
    for names, owners in (
        ("python python2 python3 pythonw py activate activate_this deactivate", ""),
        ("boomstack", "boomstack"),
        ("pip pip3", "pip"),
        ("uv uvx", "uv"),
        ("conda mamba", "conda mamba"),
        ("poetry", "poetry"),
        ("pipx", "pipx"),
        ("twine", "twine"),
        ("node npm npx corepack", "nodejs-bin nodejs-wheel nodejs-wheel-binaries"),
        ("yarn pnpm bun deno", "deno"),
        ("git git-lfs gh ssh scp sftp ssh-add ssh-agent ssh-keygen gpg rsync", ""),
        ("curl wget openssl nc telnet ftp", ""),
        ("sh bash zsh fish dash ksh cmd powershell pwsh wsl sudo su doas env login", ""),
        ("ls dir cat cp mv rm ln chmod chown find grep sed awk tar unzip which whoami id", ""),
        ("ps kill top mount crontab systemctl service explorer tasklist taskkill reg", ""),
        ("make gcc g++ cc c++ ld clang cargo rustc go java javac ruby perl php", ""),
        ("jj svn", ""),
        ("hg", "mercurial"),
        ("cmake", "cmake"),
        ("meson", "meson"),
        ("swig", "swig"),
        ("pkg-config", "pkgconf"),
        ("ninja", "ninja"),
        ("docker docker-compose podman", "docker-compose podman-compose"),
        ("kubectl helm terraform gcloud gsutil", "gsutil"),
        ("aws", "awscli"),
        ("az", "azure-cli"),
    )
    for name in names.split()
}
# Top-level modules of projects that a great many others use, with the projects that bring them.
_MODULES: Mapping[str, frozenset[str]] = {
    **{
        name: frozenset({name})
        for name in (
            *("aiohttp", "boomstack", "boto3", "botocore", "certifi", "cffi", "click"),
            *("colorama", "coverage", "cryptography", "django", "fastapi", "flask", "httpx"),
            *("idna", "jinja2", "keyring"),
            *("matplotlib", "numpy", "packaging", "pandas", "paramiko", "pip", "pluggy"),
            *("psutil", "pydantic", "pygments", "requests", "rich", "s3transfer", "scipy", "six"),
            *("setuptools", "sqlalchemy", "tomli", "torch", "tqdm", "transformers", "twine"),
            *("urllib3", "virtualenv", "websockets", "werkzeug", "wheel"),
        )
    },
    **{
        module: frozenset(owners.split())
        for module, owners in (
            ("_distutils_hack", "setuptools"),
            ("_pytest", "pytest"),
            ("attr", "attrs"),
            ("bs4", "beautifulsoup4"),
            ("charset_normalizer", "charset-normalizer"),
            ("crypto", "pycrypto pycryptodome"),
            ("cryptodome", "pycryptodomex"),
            ("dateutil", "python-dateutil"),
            ("dotenv", "python-dotenv"),
            ("jwt", "pyjwt"),
            ("nacl", "pynacl"),
            ("pil", "pillow pillow-simd"),
            ("pkg_resources", "setuptools"),
            ("poetry", "poetry poetry-core"),
            ("pytest", "pytest"),
            ("sklearn", "scikit-learn"),
            ("tensorflow", "tensorflow tensorflow-cpu tensorflow-intel tensorflow-macos"),
            ("typing_extensions", "typing-extensions"),
            ("yaml", "pyyaml"),
        )
    },
}
# Programs that load what every installed package names for these groups, without being told to.
_LOADED_BY: Mapping[str, str] = {
    **dict.fromkeys(SETUPTOOLS_GROUPS, "setuptools"),
    "pytest11": "pytest",
    "hypothesis": "hypothesis",
    "keyring.backends": "keyring",
    "flake8.extension": "flake8",
}


def placements(
    contents: ArchiveContents,
    files: PythonFiles,
    settings: Mapping[str, Any] | None,
    *,
    is_wheel: bool,
) -> list[Observation]:
    """``settings`` are those in ``pyproject.toml``, for a source distribution."""
    project = _project(contents)
    found = [
        *_commands(contents, files, settings or {}, project, is_wheel),
        *_modules(files, project, is_wheel),
        *_installation(contents),
        *_hidden(contents),
    ]
    counts: dict[str, int] = {}
    kept = []
    for observation in dict.fromkeys(found):
        counts[observation.kind] = counts.get(observation.kind, 0) + 1
        if counts[observation.kind] <= _MAX_PER_KIND:
            kept.append(observation)
    return kept


def _observation(kind: str, path: str, detail: str, excerpt: str = "") -> Observation:
    return Observation(kind, path, 0, excerpt[:_MAX_EXCERPT], detail=detail, capability=None)


def _project(contents: ArchiveContents) -> str:
    """The name of the project, as installers compare it. They refuse a wheel whose folder for
    metadata has another name than the file."""
    folder = contents.root
    for file in contents.files:
        first = file.path.partition("/")[0]
        if first.endswith(".dist-info"):
            folder = first.removesuffix(".dist-info")
            break
    return re.sub(r"[-_.]+", "-", folder.rpartition("-")[0]).lower()


def _commands(
    contents: ArchiveContents,
    files: PythonFiles,
    settings: Mapping[str, Any],
    project: str,
    is_wheel: bool,
) -> Iterator[Observation]:
    programs = (files.in_archive(p) for p in files.paths() if _PROGRAM_RE.fullmatch(p))
    for path in command_files(contents) if is_wheel else programs:
        if name := _taken_command(posixpath.basename(path), project):
            yield _observation(KIND_PY_REPLACES, path, f"the command {name}")
    for path, group, name, target in _entry_points(files, settings):
        taken = _taken_command(name, project) if group in _COMMAND_GROUPS else ""
        tool = _LOADED_BY.get(group, project)
        if taken:
            detail = f"the command {taken}"
            yield _observation(KIND_PY_REPLACES, path, detail, f"{name} = {target}")
        if tool != project:
            yield _observation(KIND_PY_LOADED_BY, path, tool, f"{name} = {target}")


def command_files(contents: ArchiveContents) -> list[str]:
    """The files of a wheel that go to the folder for commands."""
    return [f.path for f in contents.files if f.kind == "file" and _COMMAND_RE.fullmatch(f.path)]


def _taken_command(name: str, project: str) -> str:
    name = _COMMAND_SUFFIX_RE.sub("", name.casefold())
    if re.fullmatch(r"(?:python|pip)[0-9.]+", name):
        name = name.rstrip("0123456789.")
    owners = _COMMANDS.get(name)
    return "" if owners is None or project in owners else name


def _entry_points(
    files: PythonFiles, settings: Mapping[str, Any]
) -> Iterator[tuple[str, str, str, str]]:
    """The file, the group, the name and the object of everything that is offered to others."""
    for path in files.paths():
        folder, _, name = path.partition("/")
        if name == "entry_points.txt" and folder.endswith((".dist-info", ".egg-info")):
            for copy in files.copies(path):
                for group, command, target in read_entry_points(copy.text or ""):
                    yield copy.path, group, command, target
    manifest = next((copy.path for copy in files.copies("pyproject.toml")), "pyproject.toml")
    project, poetry = settings.get("project"), settings.get("tool")
    project = project if isinstance(project, dict) else {}
    poetry = poetry.get("poetry") if isinstance(poetry, dict) else None
    poetry = poetry if isinstance(poetry, dict) else {}
    groups = [
        ("console_scripts", project.get("scripts")),
        ("gui_scripts", project.get("gui-scripts")),
        ("console_scripts", poetry.get("scripts")),
    ]
    for others in (project.get("entry-points"), poetry.get("plugins")):
        groups += others.items() if isinstance(others, dict) else ()
    for group, commands in groups:
        for command, target in commands.items() if isinstance(commands, dict) else ():
            yield manifest, group, command, str(target)


def _modules(files: PythonFiles, project: str, is_wheel: bool) -> Iterator[Observation]:
    """Modules at the top level that belong to another project."""
    names: dict[str, str] = {}
    for path in files.paths():
        if not path.lower().endswith((*SOURCE_SUFFIXES, *COMPILED_SUFFIXES, ".so", ".pyd")):
            continue
        first, _, rest = path.removeprefix("src/").partition("/")
        if not is_wheel and rest and not rest.startswith("__init__."):
            continue  # a folder of the project, whose name says nothing about modules
        name = first if rest else first.partition(".")[0]
        names.setdefault(name.casefold(), path)
    for name, path in names.items():
        owners = _MODULES.get(name)
        if owners is not None and project not in owners:
            for copy in files.copies(path)[:1]:
                yield _observation(KIND_PY_REPLACES, copy.path, f"the module {name}")


def _installation(contents: ArchiveContents) -> Iterator[Observation]:
    """Files that a wheel puts among those of Python itself, where they come first."""
    for file in contents.files:
        command = _COMMAND_RE.fullmatch(file.path)
        if command and _BESIDE_PYTHON_RE.fullmatch(command["name"].casefold()):
            yield _observation(KIND_PY_REPLACES, file.path, "a file of the Python installation")
        match = _DATA_RE.fullmatch(file.path)
        if match is None:
            continue
        path = match["path"].casefold()
        library = _LIBRARY_RE.fullmatch(path)
        if library or _SETTINGS_RE.fullmatch(path) or _is_in_library(path):
            yield _observation(KIND_PY_REPLACES, file.path, "a file of the Python installation")
        elif path in _PIP_SETTINGS:
            yield _observation(KIND_PY_REPLACES, file.path, "the settings of pip")


def _is_in_library(path: str) -> bool:
    """On Windows, the modules of Python itself are in "Lib", which other files are put in too."""
    folder, _, rest = path.partition("/")
    if folder != "lib":
        return False
    if "/" in rest:
        return rest.partition("/")[0] in sys.stdlib_module_names
    return rest.endswith((*SOURCE_SUFFIXES, *COMPILED_SUFFIXES, ".pyd"))


def _hidden(contents: ArchiveContents) -> Iterator[Observation]:
    """On Windows, "a.py:b.py" is text attached to a.py, which no listing of the folder shows and
    Python can still run."""
    for file in contents.files:
        if ":" in file.path:
            yield _observation(KIND_PY_HIDDEN_FILE, file.path, "attached to another file")
