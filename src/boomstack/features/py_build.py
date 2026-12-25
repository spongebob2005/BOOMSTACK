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
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field, replace
from typing import Any

from ..models import ArchiveFile
from .python_files import PythonFiles

_LEGACY = "setuptools.build_meta:__legacy__"
# Tools that do not run setup.py. Any other one may use setuptools underneath.
_RUN_NO_SETUP = frozenset(
    {
        *("hatchling.build", "flit_core.buildapi", "flit.buildapi", "pdm.backend", "uv_build"),
        *("poetry.core.masonry.api", "poetry.masonry.api"),
        *("maturin", "mesonpy", "scikit_build_core.build"),
    }
)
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
_MAX_TABLES = 10_000
_ADDRESS_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{1,20}:/")  # "name @ https://...", "git+ssh://..."
_INDEX_OPTIONS = ("index_url", "index-url", "find_links", "find-links")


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
    uses_setuptools: bool = False


def build_plan(files: PythonFiles) -> BuildPlan:
    plan = BuildPlan(folders=["", "src"])
    for settings, path in _tomls(files, "pyproject.toml", plan):
        plan.pyproject = settings  # of copies in one archive, an installer keeps the last
        _add_settings(plan, files, settings, path)
    for settings, path in _tomls(files, "hatch.toml", plan):
        _hatch(plan, files, settings, path)
    if plan.uses_setuptools:
        _setuptools_files(plan, files)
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
        inside = [posixpath.normpath(f) for f in folders if isinstance(f, str)]
        inside = ["" if folder == "." else folder for folder in inside]
        plan.folders += inside
        _add_object(plan, files, "build-backend", path, backend, inside)
    if backend == _LEGACY:
        _taken_modules(plan, files)
    if backend.partition(":")[0] not in _RUN_NO_SETUP:
        _setuptools(plan, files, _table(settings, "tool", "setuptools"), path)
    _hatch(plan, files, _table(settings, "tool", "hatch"), path)
    _other_tools(plan, files, settings, path)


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
        if isinstance(getter, str):
            _add_object(plan, files, "pdm version", path, getter, plan.folders)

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
    for folder in _strings_in(settings.get("package-dir")):
        plan.folders.append(folder)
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
        options = config["options"] if config.has_section("options") else {}
        _add_external(plan, copy.path, re.split(r"[\n;]", options.get("setup_requires") or ""))
        for name in _INDEX_OPTIONS:  # setuptools passes these on to pip
            addresses = config.get("easy_install", name, fallback="") or ""
            _add_external(plan, copy.path, addresses.split())
        for line in _pairs(options.get("package_dir")):
            plan.folders.append(line)
        for command in _pairs(options.get("cmdclass")):
            _add_object(plan, files, "setuptools command", copy.path, command, plan.folders)
        version = config.get("metadata", "version", fallback="") or ""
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
    found = files.find_module(parts, folders) if all(parts) else []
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


def _ini(copy: ArchiveFile) -> configparser.RawConfigParser | None:
    parser = configparser.RawConfigParser(strict=False, allow_no_value=True)
    try:
        parser.read_string((copy.text or "").removeprefix("\ufeff"))
    except configparser.Error:
        return None
    return parser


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
    for _ in range(_MAX_TABLES):
        if not pending:
            return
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
