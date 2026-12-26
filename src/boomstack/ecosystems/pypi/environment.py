"""Find the Python that packages are installed into, and ask it what it can install.

The Python is the one the person names, or that of the virtual environment they activated. It is
never guessed from the current folder: a project can bring a ``.venv`` of its own, and to use a
Python means to run it. For the same reason a bare word such as ``python`` is refused rather than
looked up, as a project can contain a file of that name.

Asking runs the Python, but nothing that is installed in it. ``-I`` keeps out the ``PYTHON*``
variables, the current folder and the packages of the user; ``-S`` keeps out ``site-packages``,
whose ``.pth`` files would run code.
"""

from __future__ import annotations

import os
import subprocess
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import packaging
from packaging.tags import Tag

from ...untrusted import parse_json
from .target import PythonTarget

_TIMEOUT_S = 30
# CPython on Linux supports the most, about 1,500.
_MAX_TAGS = 20_000
_MAX_TEXT = 200
_OLDEST = (3, 10)  # what BoomStack's copy of ``packaging`` needs
_WINDOWS = os.name == "nt"
# A virtual environment, then an installation.
_IN_FOLDER = ("Scripts/python.exe", "python.exe") if _WINDOWS else ("bin/python", "bin/python3")

# The other Python need not have ``packaging``, so it loads the copy that BoomStack uses. Only
# that folder is loaded, not the site-packages around it, which are for BoomStack's own Python.
_QUESTION = """
import importlib.util, json, os, platform, sys, sysconfig
answer = {
    "executable": sys.executable,
    "implementation": platform.python_implementation(),
    "full_version": platform.python_version(),
    "version": list(sys.version_info[:3]),
    "platform": sysconfig.get_platform(),
    "tags": [],
}
if sys.version_info >= (int(sys.argv[2]), int(sys.argv[3])):
    folder = sys.argv[1]
    spec = importlib.util.spec_from_file_location(
        "packaging", os.path.join(folder, "__init__.py"), submodule_search_locations=[folder]
    )
    sys.modules["packaging"] = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sys.modules["packaging"])
    from packaging.tags import sys_tags
    answer["tags"] = [[t.interpreter, t.abi, t.platform] for t in sys_tags()]
print(json.dumps(answer))
"""


class PythonNotUsable(ValueError):
    """There is no Python to install into, or it cannot be used."""


@dataclass(frozen=True, slots=True)
class PythonEnvironment:
    python: Path  # absolute; a link is not followed, as its place is what makes an environment
    root: Path | None  # the folder of the virtual environment; None for any other Python
    target: PythonTarget


def find_environment(python: str | None, environ: Mapping[str, str]) -> PythonEnvironment:
    """The Python to install into: ``python`` as typed, else the active virtual environment."""
    return inspect_python(_typed(python) if python is not None else _active(environ), environ)


def _typed(text: str) -> Path:
    if not text.strip() or "\0" in text:
        raise PythonNotUsable("--python needs the path of a Python or of a virtual environment")
    if os.path.basename(text) == text and text not in (os.curdir, os.pardir):
        raise PythonNotUsable(
            f"--python takes a path, not a name to look up: write ./{text} for the one in this "
            "folder, or give the full path"
        )
    try:
        path = Path(text).expanduser()
    except RuntimeError as exc:  # "~name" of a user this system does not have
        raise PythonNotUsable(f"cannot find {text}: no such home directory") from exc
    return _interpreter(Path(os.path.abspath(path)))


def _active(environ: Mapping[str, str]) -> Path:
    value = environ.get("VIRTUAL_ENV", "")
    if not value:
        raise PythonNotUsable(
            "no virtual environment is active: activate one, or name the Python to install into "
            "with --python PATH"
        )
    folder = Path(value)
    # Activation always sets an absolute path. A relative one would mean the current folder.
    if not folder.is_absolute() or not (folder / "pyvenv.cfg").is_file():
        raise PythonNotUsable(
            f"VIRTUAL_ENV is {value}, which is not a virtual environment: activate one, or name "
            "the Python to install into with --python PATH"
        )
    return _interpreter(folder)


def _interpreter(path: Path) -> Path:
    if path.is_dir():
        found = next((path / name for name in _IN_FOLDER if (path / name).is_file()), None)
        if found is None:
            raise PythonNotUsable(f"there is no Python in {path}")
        path = found
    elif not path.exists():
        raise PythonNotUsable(f"there is no Python at {path}")
    # Windows runs a batch file, such as the ones pyenv puts in place of Python, through cmd.exe,
    # which gives characters in arguments a meaning.
    if _WINDOWS and path.suffix.lower() != ".exe":
        raise PythonNotUsable(f"{path} is not a python.exe")
    return path


def inspect_python(python: Path, environ: Mapping[str, str]) -> PythonEnvironment:
    """Run ``python`` to learn its version and the files it can install."""
    answer = _ask(python, environ)
    try:
        version = _version(answer["version"])
        # A launcher or a shim starts another Python, and which one can depend on the folder it
        # is started in. The Python that answered is the one to use from here on.
        executable = Path(_text(answer["executable"], limit=32_767))
        if not executable.is_absolute() or not executable.is_file():
            raise ValueError("no path of its own")
        label = PythonTarget.describe(
            *(_text(answer[key]) for key in ("implementation", "full_version", "platform"))
        )
        tags = _tags(answer["tags"])
    except (KeyError, TypeError, ValueError) as exc:
        raise PythonNotUsable(f"{python} did not answer as a Python does") from exc
    if version < _OLDEST:
        oldest = ".".join(map(str, _OLDEST))
        raise PythonNotUsable(f"{python} is {label}; Python {oldest} or later is needed")
    if not tags:
        raise PythonNotUsable(f"{python} did not say which files it can install")
    return PythonEnvironment(
        executable, _environment_root(executable), PythonTarget.of(label, version, tags)
    )


def python_variables(environ: Mapping[str, str]) -> dict[str, str]:
    """The variables to start another Python with."""
    # Set by the python.exe of a virtual environment for the Python it starts. Passed on, it would
    # make another Python take itself for the one in BoomStack's own environment.
    return {k: v for k, v in environ.items() if k.upper() != "__PYVENV_LAUNCHER__"}


def _ask(python: Path, environ: Mapping[str, str]) -> dict[str, Any]:
    folder = os.path.dirname(os.path.abspath(packaging.__file__))
    try:
        completed = subprocess.run(  # noqa: S603 - fixed arguments, a Python the person chose
            [str(python), "-I", "-S", "-B", "-c", _QUESTION, folder, *map(str, _OLDEST)],
            cwd=python.parent,  # not the project, which could change what a shim starts
            env=python_variables(environ),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=_TIMEOUT_S,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise PythonNotUsable(f"{python} did not answer within {_TIMEOUT_S} seconds") from exc
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        raise PythonNotUsable(f"{python} could not be started: {reason}") from exc
    if completed.returncode != 0:
        raise PythonNotUsable(
            f"{python} is not a Python that can be used (exit code {completed.returncode})"
        )
    try:
        answer = parse_json(completed.stdout)
    except ValueError as exc:
        raise PythonNotUsable(f"{python} did not answer as a Python does") from exc
    if not isinstance(answer, dict):
        raise PythonNotUsable(f"{python} did not answer as a Python does")
    return answer


def _environment_root(executable: Path) -> Path | None:
    """The folder with ``pyvenv.cfg``, where Python itself looks for it."""
    for folder in (executable.parent, executable.parent.parent):
        if (folder / "pyvenv.cfg").is_file():
            return folder
    return None


def _text(value: Any, limit: int = _MAX_TEXT) -> str:
    if not isinstance(value, str) or not value or len(value) > limit:
        raise ValueError("not a short text")
    return value


def _version(value: Any) -> tuple[int, int, int]:
    if (
        not isinstance(value, list)
        or len(value) != 3
        or not all(type(part) is int and 0 <= part < 1000 for part in value)
    ):
        raise ValueError("not a version")
    major, minor, micro = value
    return major, minor, micro


def _tags(value: Any) -> list[Tag]:
    if not isinstance(value, list) or len(value) > _MAX_TAGS:
        raise ValueError("not a list of tags")
    tags = []
    for item in value:
        interpreter, abi, platform = item
        tags.append(Tag(_text(interpreter), _text(abi), _text(platform)))
    return tags
