"""Find the files of a source distribution that run when pip builds it.

pip hands the build to the tool that ``pyproject.toml`` names, or to setuptools if it names none.
Apart from ``setup.py``, each of these tools has settings that make it load code of the package.
What is listed here was observed by building packages with each tool.
"""

from __future__ import annotations

import configparser
import posixpath
import re
import sys
import tomllib
from collections import defaultdict
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field, replace
from typing import Any

from ..models import ArchiveFile
from .other_builds import NATIVE_BACKENDS, PYTHON_BACKENDS
from .py_settings import (
    SettingCode,
    call_in,
    commands_in,
    commands_of_repository,
    objects_in,
    repositories,
    tables_of_hatch,
    tables_that_call,
)
from .python_files import PythonFiles

_SETUPTOOLS = "setuptools.build_meta"
_LEGACY = f"{_SETUPTOOLS}:__legacy__"
# Tools that do not run setup.py. Any other one may use setuptools underneath.
_RUN_NO_SETUP = (PYTHON_BACKENDS | NATIVE_BACKENDS) - {_SETUPTOOLS}
# setuptools loads what installed packages name for these, and takes the metadata that lies in the
# folder it builds in for such a package.
SETUPTOOLS_GROUPS = frozenset(
    {
        *("setuptools.finalize_distribution_options", "setuptools.file_finders"),
        *("distutils.commands", "distutils.setup_keywords", "egg_info.writers"),
    }
)
# Nothing imports the package with Python's own tests, and folders with that name are common.
_USED_BY_SETUPTOOLS = (sys.stdlib_module_names - {"test"}) | {
    *("setuptools", "pkg_resources", "wheel", "packaging")
}
_METADATA_FOLDERS = (".egg-info", ".dist-info")
_ADDRESS_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{1,20}:/")  # "name @ https://...", "git+ssh://..."
_INI_SECTIONS = ("options", "metadata", "global", "easy_install")
_REFERENCE_RE = re.compile(r"%\(([^()]*+)\)s")
_MAX_FOLDERS = 50  # to look in one by one
_MAX_REFERENCE_DEPTH = 10  # as in configparser
_MAX_FILLED_CHARS = 1_000_000
# Their "root" is the folder in which they call git.
_TABLES_WITH_ROOT = (
    *(("setuptools_scm",), ("setuptools-scm",), ("vcs-versioning",)),
    ("hatch", "version", "raw-options"),
)


@dataclass(frozen=True, slots=True)
class BuildStep:
    """Code of the package that the build runs."""

    what: str  # what makes it run
    source: str  # the archive path of the file that says so
    excerpt: str
    files: tuple[str, ...]  # installed paths; none if the package does not have them
    runs: tuple[str, ...] = ()  # what is loaded on the way
    name: str = ""  # of the function or class in it that is used
    is_only_loaded: bool = False  # apart from that name, nothing in it is used
    # The tool reads this name without running the file if it is given a constant.
    constant: str = ""
    needs_documentation: bool = False  # and only if the file has a text that describes it


@dataclass(slots=True)
class BuildPlan:
    steps: list[BuildStep] = field(default_factory=list)
    folders: list[str] = field(default_factory=list)  # that modules are loaded from
    pyproject: Mapping[str, Any] | None = None
    unread: list[str] = field(default_factory=list)  # settings that a tool may still read
    # What the build fetches from somewhere else than the package index, by the file that says so.
    external: list[tuple[str, str]] = field(default_factory=list)
    code: list[SettingCode] = field(default_factory=list)  # that no Python file shows
    repositories: list[str] = field(default_factory=list)  # folders with their settings
    # What runs files that are not in Python, or is not known, by the file that says so.
    other_tools: list[tuple[str, str]] = field(default_factory=list)
    uses_setuptools: bool = False


def build_plan(files: PythonFiles) -> BuildPlan:
    plan = BuildPlan(folders=["", "src"])
    for settings, path in _tomls(files, "pyproject.toml", plan):
        plan.pyproject = settings  # of copies in one archive, an installer keeps the last
        _add_settings(plan, files, settings, path)
        _add_calls(plan, files, tables_that_call(settings), path)
    for settings, path in _tomls(files, "hatch.toml", plan):
        _hatch(plan, files, settings, path)
        _add_calls(plan, files, tables_of_hatch(settings), path)
    if plan.uses_setuptools:
        _setuptools_files(plan, files)
    _add_repositories(plan, files)
    plan.code = list(dict.fromkeys(plan.code))
    plan.steps = list(dict.fromkeys(plan.steps))
    return plan


def _add_settings(
    plan: BuildPlan, files: PythonFiles, settings: Mapping[str, Any], path: str
) -> None:
    build = _table(settings, "build-system")
    backend = build.get("build-backend", _LEGACY)
    backend = backend if isinstance(backend, str) else ""
    _add_external(plan, path, build.get("requires"))
    folders = build.get("backend-path")
    if isinstance(folders, list):
        inside = [_inside(folder) for folder in folders if isinstance(folder, str)]
        _add_folders(plan, files, inside)
        _add_object(plan, files, "build-backend", path, backend, inside)
    if backend == _LEGACY:
        _taken_modules(plan, files)
    module = backend.partition(":")[0].strip()
    if module not in PYTHON_BACKENDS and not isinstance(folders, list):
        plan.other_tools.append((path, module))
    if _table(settings, "tool", "setuptools-rust"):
        plan.other_tools.append((path, "setuptools_rust"))
    if module not in _RUN_NO_SETUP:
        _setuptools(plan, files, _table(settings, "tool", "setuptools"), path)
    _hatch(plan, files, _table(settings, "tool", "hatch"), path)
    _other_tools(plan, files, settings, path)


def _add_folders(plan: BuildPlan, files: PythonFiles, folders: Iterable[str]) -> None:
    """Settings can name any number of folders. Keep those that the package has."""
    found = files.existing(map(_inside, folders))
    plan.folders = list(dict.fromkeys([*plan.folders, *found]))


def _inside(folder: str) -> str:
    folder = posixpath.normpath(folder.replace("\\", "/"))
    return "" if folder == "." else folder


def _add_calls(plan: BuildPlan, files: PythonFiles, tables: list[object], path: str) -> None:
    for table in tables:
        for found in objects_in(table):
            folders = plan.folders if found.folder is None else [_inside(found.folder)]
            _add_object(plan, files, "function in the settings", path, found.name, folders)
        plan.code += commands_in(table, path)


def _add_repositories(plan: BuildPlan, files: PythonFiles) -> None:
    tool = _table(plan.pyproject or {}, "tool")
    folders = (_table(tool, *name).get("root") for name in _TABLES_WITH_ROOT)
    named = frozenset(_inside(folder) for folder in folders if isinstance(folder, str))
    plan.repositories = repositories(files, named)
    for folder in plan.repositories:
        plan.code += commands_of_repository(files, folder)


def _taken_modules(plan: BuildPlan, files: PythonFiles) -> None:
    """With this backend, Python looks for modules in the folder of the package first. What
    setuptools itself imports can then come from there, such as ``tomllib`` or ``wheel``."""
    for name in sorted(_USED_BY_SETUPTOOLS):
        module = files.module("", (name,))
        if module and module.files:
            source = files.copies(module.files[0])[0].path
            step = BuildStep("module that setuptools can import", source, name, module.files)
            plan.steps.append(replace(step, is_only_loaded=True))


def _hatch(plan: BuildPlan, files: PythonFiles, settings: Mapping[str, Any], path: str) -> None:
    for hook in _values_of(settings, "custom"):
        script = hook.get("path") if isinstance(hook, dict) else None
        script = script if isinstance(script, str) else "hatch_build.py"
        _add_file(plan, files, "hatch build hook", path, script)
    for needed in _values_of(_table(settings, "build"), "dependencies"):
        _add_external(plan, path, needed)
    version = _table(settings, "version")
    if version.get("source") == "code" and isinstance(version.get("path"), str):
        _add_file(plan, files, "hatch version", path, version["path"])
        search_paths = version.get("search-paths")
        if isinstance(search_paths, list):
            _add_folders(plan, files, (f for f in search_paths if isinstance(f, str)))
        if isinstance(expression := version.get("expression"), str):
            plan.code.append(SettingCode("hatch version", path, "expression", expression))


def _other_tools(
    plan: BuildPlan, files: PythonFiles, settings: Mapping[str, Any], path: str
) -> None:
    pdm = _table(settings, "tool", "pdm")
    if pdm or _backend_is(settings, "pdm."):
        hook = _table(pdm, "build").get("custom-hook", "pdm_build.py")
        if isinstance(hook, str) and (hook != "pdm_build.py" or files.spelled(hook)):
            _add_file(plan, files, "pdm build hook", path, hook)
        if _table(pdm, "build").get("run-setuptools"):
            plan.uses_setuptools = True
        getter = _table(pdm, "version").get("getter")
        if isinstance(getter, str) and (call := call_in(getter, path)):
            plan.code.append(call)
            _add_object(plan, files, "pdm version", path, getter.partition("(")[0], plan.folders)

    script = _table(settings, "tool", "poetry").get("build")
    if isinstance(script, dict):
        script = script.get("script")
    if isinstance(script, str):
        _add_file(plan, files, "poetry build script", path, script)

    if _backend_is(settings, "flit"):
        project = _table(settings, "project")
        module = _table(settings, "tool", "flit", "module").get("name", project.get("name"))
        # Without that table, the settings are in an older form that leaves both to the module.
        dynamic = project.get("dynamic", [] if project else ["version", "description"])
        if isinstance(module, str) and isinstance(dynamic, list) and dynamic:
            parts = tuple(module.replace("-", "_").split("."))
            _add_module(
                plan,
                files,
                BuildStep(
                    "flit version",
                    path,
                    module,
                    (),
                    is_only_loaded=True,
                    constant="__version__" if "version" in dynamic else "",
                    needs_documentation="description" in dynamic,
                ),
                parts,
                plan.folders,
            )


def _setuptools(
    plan: BuildPlan, files: PythonFiles, settings: Mapping[str, Any], path: str
) -> None:
    plan.uses_setuptools = True
    _add_folders(plan, files, _strings_in(settings.get("package-dir")))
    for command in _strings_in(settings.get("cmdclass")):
        _add_object(plan, files, "setuptools command", path, command, plan.folders)
    for name in _values_of(_table(settings, "dynamic"), "attr"):
        if isinstance(name, str):
            _add_attribute(plan, files, path, name)


def _setuptools_files(plan: BuildPlan, files: PythonFiles) -> None:
    """What setuptools reads besides ``pyproject.toml``."""
    for copy in files.copies("setup.py")[:1]:
        _add_file(plan, files, "setup.py", copy.path, "setup.py")
    for copy in files.copies("setup.cfg"):
        config = _ini(copy)
        if config is None:
            plan.unread.append(copy.path)
            continue
        for needed in config["options", "setup_requires"]:
            _add_external(plan, copy.path, re.split(r"[\n;]", needed))
        for name in ("index_url", "find_links"):  # setuptools passes these on to pip
            for addresses in config["easy_install", name]:
                _add_external(plan, copy.path, addresses.split())
        for folders in config["options", "package_dir"]:
            _add_folders(plan, files, _pairs(folders))
        for commands in config["options", "cmdclass"]:
            for command in _pairs(commands):
                _add_object(plan, files, "setuptools command", copy.path, command, plan.folders)
        for packages in config["global", "command_packages"]:
            _add_command_packages(plan, files, copy.path, packages.split(","))
        for name in ("setup_hooks", "commands"):  # read by pbr, which adds them to setuptools
            for objects in config["global", name]:
                for line in filter(None, map(str.strip, objects.splitlines())):
                    _add_object(plan, files, "pbr setting", copy.path, line, plan.folders)
        for version in config["metadata", "version"]:
            if version.strip().startswith("attr:"):
                _add_attribute(plan, files, copy.path, version.partition(":")[2].strip())

    for installed in files.paths():
        folder, _, name = installed.partition("/")
        if name == "entry_points.txt" and folder.lower().endswith(_METADATA_FOLDERS):
            for copy in files.copies(installed):
                for group, _, target in read_entry_points(copy.text or ""):
                    if group in SETUPTOOLS_GROUPS:
                        _add_object(plan, files, group, copy.path, target, plan.folders)


def _add_external(plan: BuildPlan, source: str, needed: object) -> None:
    for item in needed if isinstance(needed, list) else ():
        if isinstance(item, str) and _ADDRESS_RE.search(item):
            plan.external.append((source, item.strip()))


def _add_file(plan: BuildPlan, files: PythonFiles, what: str, source: str, script: str) -> None:
    found = files.spelled(posixpath.normpath(script.replace("\\", "/")))
    plan.steps.append(BuildStep(what, source, script, (found,) if found else ()))


def _add_command_packages(
    plan: BuildPlan, files: PythonFiles, source: str, packages: list[str]
) -> None:
    """Any module in one of these packages can be a command, which an alias can make the build
    run."""
    names = {
        posixpath.normpath(name.strip().replace(".", "/")).casefold(): name.strip()
        for name in packages
        if name.strip()
    }
    folders = {folder.casefold() for folder in plan.folders}
    for path in filter(files.is_source, files.paths()):
        folder = posixpath.dirname(path).casefold()
        starts = [0, *(at + 1 for at, char in enumerate(folder) if char == "/")]
        for start in starts:
            package = names.get(folder[start:])
            if package and folder[: max(start - 1, 0)] in folders:
                step = BuildStep("setuptools command package", source, package, (path,))
                plan.steps.append(step)


def _add_attribute(plan: BuildPlan, files: PythonFiles, source: str, name: str) -> None:
    module, _, attribute = name.rpartition(".")
    # If it is a function, it is called.
    step = BuildStep(
        "setuptools attr", source, name, (), (), attribute, is_only_loaded=True, constant=attribute
    )
    _add_module(plan, files, step, tuple((module or "__init__").split(".")), plan.folders)


def _add_object(
    plan: BuildPlan, files: PythonFiles, what: str, source: str, name: str, folders: list[str]
) -> None:
    """``package.module:Class`` or ``package.module.Class``"""
    module, _, attribute = name.partition("[")[0].strip().partition(":")
    step = BuildStep(what, source, name, (), name=attribute.split(".")[0].strip())
    _add_module(plan, files, step, tuple(module.strip().split(".")), folders)


def _add_module(
    plan: BuildPlan,
    files: PythonFiles,
    step: BuildStep,
    parts: tuple[str, ...],
    folders: list[str],
) -> None:
    is_many = len(folders) > _MAX_FOLDERS
    found = files.find_module(parts, folders[:_MAX_FOLDERS], anywhere=is_many) if all(parts) else []
    if not found and step.what != "build-backend":
        return  # it is in a package that the build installs first
    plan.steps.append(
        BuildStep(
            step.what,
            step.source,
            step.excerpt,
            tuple(dict.fromkeys(path for module in found for path in module.files)),
            tuple(dict.fromkeys(path for module in found for path in module.runs)),
            step.name or next((module.rest[0] for module in found if module.rest), ""),
            step.is_only_loaded,
            step.constant,
            step.needs_documentation,
        )
    )


def read_entry_points(text: str) -> Iterator[tuple[str, str, str]]:
    """The group, the name and the object of each line of an ``entry_points.txt``."""
    group = ""
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("[") and line.endswith("]"):
            group = line[1:-1].strip()
        elif not line.startswith(("#", ";")) and "=" in line:
            name, _, target = line.partition("=")
            yield group, name.strip(), target.strip()


def _tomls(files: PythonFiles, path: str, plan: BuildPlan) -> list[tuple[dict[str, Any], str]]:
    """The settings in every copy and where they are, or none at all if there is no such file.

    "PyProject.toml" replaces "pyproject.toml" on some systems and is ignored on others.
    """
    found = []
    for copy in files.copies(path):
        settings = {}
        try:
            settings = tomllib.loads((copy.text or "").removeprefix("\ufeff"))
        except (ValueError, RecursionError):
            plan.unread.append(copy.path)
        found.append((settings, copy.path))
    return found or [({}, path)]


def _ini(copy: ArchiveFile) -> Mapping[tuple[str, str], list[str]] | None:
    """The values in "setup.cfg" by section and name, or None if they cannot be read.

    setuptools fills in ``%(name)s`` and takes "Package-Dir" for "package_dir", so a name can have
    more than one value.
    """
    parser = configparser.RawConfigParser(strict=False, allow_no_value=True)
    parser.optionxform = str
    try:
        parser.read_string((copy.text or "").removeprefix("\ufeff"))
    except (configparser.Error, AttributeError):
        # Up to Python 3.12, the second is raised for a line that continues an option without a
        # value.
        return None
    found: dict[tuple[str, str], list[str]] = defaultdict(list)
    room = _MAX_FILLED_CHARS
    for section in filter(parser.has_section, _INI_SECTIONS):
        values = {name: value or "" for name, value in parser.items(section)}
        for name, value in values.items():
            filled = _filled(value, values, room)
            if filled is None:
                return None
            room -= len(filled) if filled != value else 0
            found[section, name.lower().replace("-", "_")].append(filled)
    return found


def _filled(value: str, values: Mapping[str, str], room: int) -> str | None:
    """``value`` with the other values it refers to, or None if it gets too long. References can
    grow without end, as each of ten can hold the next one a thousand times."""
    if "%" not in value:
        return value
    for _ in range(_MAX_REFERENCE_DEPTH):
        names = _REFERENCE_RE.findall(value)
        if not names:
            break
        if len(value) + sum(len(values.get(name, "")) for name in names) > room:
            return None
        value = _REFERENCE_RE.sub(lambda match: values.get(match[1], ""), value)
    return value.replace("%%", "%")


def _table(settings: Mapping[str, Any], *names: str) -> Mapping[str, Any]:
    for name in names:
        settings = settings.get(name, {})
        if not isinstance(settings, dict):
            return {}
    return settings


def _backend_is(settings: Mapping[str, Any], start: str) -> bool:
    return str(_table(settings, "build-system").get("build-backend", "")).startswith(start)


def _values_of(settings: Mapping[str, Any], name: str) -> Iterator[Any]:
    """Every value with this name, however deep it is in the tables."""
    pending: list[Mapping[str, Any]] = [settings]
    while pending:
        for key, value in pending.pop().items():
            if key == name:
                yield value
            if isinstance(value, dict):
                pending.append(value)


def _strings_in(value: object) -> list[str]:
    return [v for v in value.values() if isinstance(v, str)] if isinstance(value, dict) else []


def _pairs(value: str | None) -> list[str]:
    """The right sides of ``name = value`` lines, or of a list with commas."""
    lines = (value or "").replace(",", "\n").splitlines()
    return [line.partition("=")[2].strip() for line in lines]
