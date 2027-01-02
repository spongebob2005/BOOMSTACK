"""Find out what the Python code of one package does, and when it runs.

Every Python file is analysed, and so is any other file that analysed code runs, whatever it is
called. Three moments are told apart, because code that nobody has to call reaches every user:

- installation: what a source distribution makes pip run to build it (``in_script``);
- every start of Python: ``.pth`` and ``.start`` files, ``sitecustomize`` (``at_start``);
- loading a file: what is outside of functions, and the functions that this calls (``at_import``,
  and ``called_at_import`` for those it plainly calls).

What has none of these marks runs when something calls it, as far as the code shows. Code that runs
by itself but cannot be read, such as compiled Python, is reported.

The code that runs at installation and at the start is analysed first, so that it is the last to be
missed if the time for the scan runs out. Whatever was not finished is listed.
"""

from __future__ import annotations

import posixpath
import re
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import replace
from itertools import chain, islice

from ..config import Limits
from ..deadline import NO_DEADLINE, Deadline, OutOfTime
from ..ecosystems.pypi.unpack import STARTUP_EXTENSIONS
from ..ecosystems.pypi.wheel import installed_path
from ..models import ArchiveContents, ArchiveFile, FeatureSet
from .extraction import Extraction
from .other_builds import BUILD_TOOLS, OTHER_SCRIPTS, downloads_in, tool_called, used_files
from .pickles import harmful_call
from .py_ast import PythonAnalysis, analyse_python
from .py_build import BuildPlan, BuildStep, build_plan
from .py_placement import command_files, placements
from .py_reach import Loaded, Reach, Source, Start
from .py_source import file_bytes
from .py_startup import read_pth, read_start
from .python_files import COMPILED_SUFFIXES, SOURCE_SUFFIXES, Module, PythonFiles
from .schema import (
    CHANGED_AND_RUN,
    KIND_PY_ARCHIVED_CODE,
    KIND_PY_AT_START,
    KIND_PY_BUILD_DOWNLOAD,
    KIND_PY_COMPILED,
    KIND_PY_COMPILED_COPY,
    KIND_PY_NAME,
    KIND_PY_OTHER_BUILD,
    KIND_PY_PAYLOAD,
    KIND_PY_REPOSITORY,
    KIND_PY_UNREAD_CODE,
    KIND_SCRIPT_RUNS_NATIVE,
    KIND_SCRIPT_RUNS_PYTHON,
    KIND_SCRIPT_RUNS_UNREADABLE,
    Capability,
    Observation,
)

_NO_FEATURES = FeatureSet("none", "none")
_BUILD_FILES = ("setup.py", "setup.cfg", "pyproject.toml", "hatch.toml", "MANIFEST.in")
_STARTUP_MODULES = ("sitecustomize", "usercustomize")
_ARCHIVE_MAGIC = b"PK\x03\x04"
_PYTHON_LINE_RE = re.compile(rb"#![^\n]*python")
# From Python 3.7 on, the first two bytes of a compiled file are a number in this range, and bit 0
# of the fifth says that the file does not depend on when its source was changed.
_COMPILED_VERSIONS = range(3390, 20000)
_NATIVE_SUFFIXES = (".so", ".pyd")
# Not "at_import", which is true for nearly all functions of a large library.
_RUNS_BY_ITSELF = ("in_script", "at_start", "called_at_import")
_MAX_STARTUP_LINES = 1000
_MAX_SETTINGS_WITH_CODE = 1000
_MAX_FOLDERS = 50  # that modules are loaded from
_MANY_LINES = "more lines of code than are read"
_WORD_RE = re.compile(r"[\w-]+")
_LOADS_RE = re.compile(r"pickle|dill|shelve|\bload")
_MAX_OBSERVATIONS_PER_KIND = 50
_MAX_EXCERPT = 160


def extract(
    contents: ArchiveContents, limits: Limits, deadline: Deadline = NO_DEADLINE
) -> Extraction:
    # The folder of a source distribution can have any name, but a wheel has no such folder.
    is_wheel = not contents.root and any(
        file.path.partition("/")[0].endswith(".dist-info") and file.path.endswith("/WHEEL")
        for file in contents.files
    )
    prefix = f"{contents.root}/" if contents.root else ""
    files = PythonFiles(
        contents.files, installed_path if is_wheel else lambda path: path.removeprefix(prefix)
    )
    plan = BuildPlan() if is_wheel else build_plan(files)
    package = _Package(files, plan, limits.max_file_mb * 1024 * 1024, deadline, is_wheel=is_wheel)
    package.add_startup()
    package.add_build()
    package.analyse_rest()
    package.add_commands(command_files(contents) if is_wheel else ())
    package.connect()
    analyses = package.analyses()
    return Extraction(
        language="Python",
        features=_NO_FEATURES,
        observations=(
            *package.observations(),
            *placements(contents, files, plan.pyproject, is_wheel=is_wheel),
        ),
        script_files=frozenset(package.script_files),
        manifest=plan.pyproject,
        parse_errors=_paths(a for a in analyses if a.had_errors),
        regex_only=_paths(a for a in analyses if a.method == "regex"),
        files_analysed=len(set(_paths(analyses)) - package.unfinished),
        files_without_text=tuple(dict.fromkeys(package.unread)),
        unread_encodings=_paths(a for a in analyses if a.unread_encoding),
        unread_manifests=tuple(sorted(set(plan.unread))),
        unfinished=tuple(sorted(package.unfinished)),
        startup_files=frozenset(package.startup_files),
    )


def _paths(analyses: Iterable[PythonAnalysis]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(analysis.path for analysis in analyses))


class _Package:
    def __init__(
        self,
        files: PythonFiles,
        plan: BuildPlan,
        max_tree_bytes: int,
        deadline: Deadline,
        *,
        is_wheel: bool = True,
    ) -> None:
        self.files = files
        self.plan = plan
        self.max_tree_bytes = max_tree_bytes
        self.deadline = deadline
        self.is_wheel = is_wheel
        self.unread: list[str] = []
        self.unfinished: set[str] = set()  # archive paths
        self.script_files: set[str] = set()
        self.startup_files: set[str] = set()
        self._sources: dict[str, list[Source]] = {}
        self._modules: dict[tuple, list[Module]] = {}
        self._extra: list[Observation] = []
        self._install: list[Start] = []
        self._loaded: list[Start] = []  # the same, by a tool that does not use what is in there
        self._startup: list[Start] = []
        self._lines: list[Source] = []  # of ".pth" files
        # Tools with files of their own that the build starts, with where it does.
        self._tools = [(tool, path, 0) for path, tool in plan.other_tools]
        self._named_tools: set[str] = set()  # by such code, which may start them
        # Files that such code may give to other programs, by the mark of the code.
        self._scripts: dict[str, list[str]] = {}
        # Whether code that runs by itself changes where modules are looked for.
        self._is_moved = False
        self._folders: list[str] = []
        self._add_folders(plan.folders or [""])
        self._build_words: set[str] | None = None  # in the files that say how to build
        self._python: dict[str, bool] = {}  # what is known about files with other names
        self._first_lines: dict[str, dict[str, int]] = {}  # of the words in files with settings

    def _all(self) -> Iterator[Source]:
        yield from self._lines
        for path in sorted(self._sources):
            yield from self._sources[path]

    def analyses(self) -> list[PythonAnalysis]:
        """One for each copy of a file, and for each line that runs on its own."""
        return [source.analysis for source in self._all()]

    def _add_folders(self, folders: Iterable[str]) -> None:
        found = self.files.existing([*self._folders, *folders])
        self._folders = found[:_MAX_FOLDERS]
        self._modules.clear()
        self._is_moved |= len(found) > _MAX_FOLDERS  # then a module can be in any folder

    # Where code starts

    def add_startup(self) -> None:
        """What runs every time Python starts, once the package is installed."""
        folders = []
        for path in self.files.paths():
            if not path.endswith(STARTUP_EXTENSIONS):
                continue
            is_used = self._is_startup_file(path)
            for copy in self.files.copies(path) if is_used or not self.is_wheel else ():
                if is_used:
                    folders += self._add_startup_file(path, copy)
                else:
                    self._starts(copy.path, 0, "", "in another folder", is_certain=False)
        # Folders that a ".pth" file adds count when Python looks for these.
        for name in _STARTUP_MODULES:
            for folder in self.files.existing([*self._folders, *folders]):
                module = self.files.module(folder, (name,))
                for path in module.runs if module else ():
                    self._startup.append(Start(path))
                    for copy in self.files.copies(path):
                        self._starts(copy.path, 0, name, name)
        self._add_folders(folders)
        led_to = [path for line in self._lines for path in self._leads_to(line)]
        self._follow([start.path for start in self._startup] + led_to)

    def _is_startup_file(self, path: str) -> bool:
        """Python only looks at those in the folder for modules. A build can put one there from any
        folder, for which it has to name the file or the folder."""
        folder, name = posixpath.split(path)
        if self.is_wheel or folder in self._folders:
            return not folder
        if self._build_words is None:
            of_steps = (file for step in self.plan.steps for file in step.files)
            files = [raw for p in (*_BUILD_FILES, *of_steps) for raw in self._bytes_of(p)]
            text = b"\n".join(files).decode("latin-1")
            self._build_words = {
                *re.findall(r"[\w.-]+", text),
                *(suffix for suffix in STARTUP_EXTENSIONS if suffix[1:] in text),
            }
        stem, suffix = posixpath.splitext(name)
        return not self._build_words.isdisjoint((name, stem, suffix, posixpath.basename(folder)))

    def _bytes_of(self, path: str) -> list[bytes]:
        found = (file_bytes(copy) for copy in self.files.copies(path))
        return [raw for raw in found if raw is not None]

    def _add_startup_file(self, path: str, copy: ArchiveFile) -> list[str]:
        raw = file_bytes(copy)
        if raw is None:
            self.unread.append(copy.path)
            return []
        if path.endswith(".start"):
            named = read_start(raw)
            if len(named) > _MAX_STARTUP_LINES:
                self._extra.append(_unread(copy.path, _MANY_LINES))
            for name, line in islice(named.items(), _MAX_STARTUP_LINES):
                self._starts(copy.path, line, name, "entry point")
                module, _, function = name.partition(":")
                for found in self.files.find_module(tuple(module.split(".")), self._folders):
                    for file in found.runs:
                        self._startup.append(Start(file))
                    for file in found.files:
                        self._startup.append(Start(file, name=function.split(".")[0]))
            return []
        found = read_pth(raw)
        for line, number in list(found.imports.items())[:_MAX_STARTUP_LINES]:
            self._starts(copy.path, number, line, "import line")
            if self.deadline.expired:
                self.unfinished.add(copy.path)
                break
            analysis = analyse_python(copy.path, line.encode(), deadline=self.deadline)
            key = f"{path}\0{len(self._lines)}"  # no archive entry can have this name
            self._lines.append(Source(key, analysis, number))
            self._startup.append(Start(key, is_whole=True))
        if len(found.imports) > _MAX_STARTUP_LINES:
            self._extra.append(_unread(copy.path, _MANY_LINES))
        return list(found.folders)

    def _starts(
        self, path: str, line: int, excerpt: str, what: str, *, is_certain: bool = True
    ) -> None:
        self._extra.append(
            Observation(
                KIND_PY_AT_START,
                path,
                line,
                excerpt[:_MAX_EXCERPT],
                detail=what,
                at_start=is_certain,
                capability=None,
            )
        )

    def add_build(self) -> None:
        """What runs when pip builds the package, which the startup files also do."""
        self._add_settings()
        self._follow(path for step in self.plan.steps for path in step.files)
        self._is_moved |= any(source.analysis.changes_path for source in self._all())
        for path, needed in self.plan.external:
            self._extra.append(
                Observation(
                    KIND_PY_BUILD_DOWNLOAD,
                    path,
                    0,
                    needed[:_MAX_EXCERPT],
                    True,
                    needed[:_MAX_EXCERPT],
                    capability=None,
                )
            )
        for step in self.plan.steps:
            if step.constant and self._is_readable(step):
                continue
            self._add_step(step)

    def _add_settings(self) -> None:
        """Code in files with settings, and folders that hold the settings of a repository."""
        for found in self.plan.code[:_MAX_SETTINGS_WITH_CODE]:
            if self.deadline.expired:
                self.unfinished.add(found.source)
                break
            analysis = analyse_python(
                found.source,
                found.code.encode("utf-8", "replace"),
                deadline=self.deadline,
                has_module=self._has_module,
            )
            line = self._line_of(found.source, found.key)
            source = Source(f"\0{len(self._lines)}", analysis, line)
            self._lines.append(source)
            self._install.append(Start(source.path, is_whole=True))
            self._extra.append(
                Observation(
                    KIND_SCRIPT_RUNS_PYTHON,
                    found.source,
                    line,
                    found.code[:_MAX_EXCERPT],
                    True,
                    found.what,
                    capability=None,
                )
            )
            self._follow(self._leads_to(source))
        if len(self.plan.code) > _MAX_SETTINGS_WITH_CODE:
            source = self.plan.code[-1].source
            self._extra.append(replace(_unread(source, _MANY_LINES), in_script=True))
        for folder in self.plan.repositories:
            settings = (posixpath.join(folder, name) for name in ("config", "HEAD", "hgrc"))
            start = f"{folder}/".casefold() if folder else ""
            inside = (p for p in self.files.paths() if p.casefold().startswith(start))
            path = next(chain(filter(None, map(self.files.spelled, settings)), inside), folder)
            path = self.files.in_archive(path)
            self._extra.append(Observation(KIND_PY_REPOSITORY, path, 0, "", True, capability=None))

    def _line_of(self, path: str, key: str) -> int:
        """Where a setting is, for a reader who looks for it."""
        if path not in self._first_lines:
            first = self._first_lines[path] = {}
            for copy in self.files.archived(path):
                for number, line in enumerate((copy.text or "").splitlines(), 1):
                    for word in _WORD_RE.findall(line):
                        first.setdefault(word, number)
        return self._first_lines[path].get(key, 1)

    def _is_readable(self, step: BuildStep) -> bool:
        """Whether the build finds what it looks for without running the file."""
        analyses = [s.analysis for path in step.files for s in self._sources.get(path, ())]
        return bool(analyses) and all(
            step.constant in a.outline.constants
            and (a.outline.has_documentation or not step.needs_documentation)
            and not a.had_errors
            for a in analyses
        )

    def _add_step(self, step: BuildStep) -> None:
        def runs(kind: str, path: str) -> Observation:
            excerpt = step.excerpt[:_MAX_EXCERPT]
            return Observation(kind, path, 0, excerpt, True, step.what, capability=None)

        if not step.files:
            self._extra.append(runs(KIND_SCRIPT_RUNS_UNREADABLE, step.source))
        starts = self._loaded if step.is_only_loaded else self._install
        # setuptools loads such a file by its path, and the packages it is in only if it asks for
        # something in them.
        sources = [source for path in step.files for source in self._sources.get(path, ())]
        is_alone = step.what == "setuptools attr" and not any(
            load.level for source in sources for load, _ in source.analysis.outline.loads
        )
        starts += [Start(path) for path in (() if is_alone else step.runs)]
        for path in step.files:
            is_whole = not (step.name or step.is_only_loaded)
            starts.append(Start(path, is_whole=is_whole, name=step.name))
            for copy in self.files.copies(path):
                self._extra.append(runs(KIND_SCRIPT_RUNS_PYTHON, copy.path))

    # Reading files

    def analyse_rest(self) -> None:
        self._follow(p for p in self.files.paths() if p.lower().endswith(SOURCE_SUFFIXES))

    def add_commands(self, paths: Iterable[str]) -> None:
        """Programs that a wheel puts in the folder for commands, whatever they are called."""
        for path in paths:
            is_python = self._is_python(path)
            if is_python:
                self._follow([path])
            for copy in self.files.copies(path):
                raw = file_bytes(copy) or b""
                if is_python and not (raw.startswith(b"#!") and not _PYTHON_LINE_RE.match(raw)):
                    continue
                if not copy.is_binary:  # those are reported for what they are
                    self._extra.append(_unread(copy.path, "a command in another language"))

    def _follow(self, paths: Iterable[str]) -> None:
        """Analyse the files, and everything they lead to in turn, except what already is."""
        pending = [p for p in map(self.files.spelled, paths) if p is not None][::-1]
        while pending:
            path = pending.pop()
            if path in self._sources:
                continue
            self._sources[path] = []
            for copy in self.files.copies(path):
                self._analyse(path, copy)
            for source in self._sources[path]:
                pending += [p for p in self._leads_to(source) if p not in self._sources]

    def _analyse(self, path: str, copy: ArchiveFile) -> None:
        raw = file_bytes(copy)
        if raw is None:
            if copy.may_be_code and not path.lower().endswith(COMPILED_SUFFIXES):
                self.unread.append(copy.path)
            return
        if path.lower().endswith(COMPILED_SUFFIXES):
            return
        if self.deadline.expired:
            self.unfinished.add(copy.path)
            return
        use_tree = len(raw) <= self.max_tree_bytes
        analysis = analyse_python(
            copy.path,
            raw,
            use_tree=use_tree,
            deadline=self.deadline,
            has_module=self._has_module,
        )
        if self.deadline.expired:
            self.unfinished.add(copy.path)
        self._sources[path].append(Source(path, analysis))

    def _leads_to(self, source: Source) -> list[str]:
        found = [
            path
            for loaded in self._loaded_by(source)
            for path in loaded.runs
            if self.files.is_source(path)
        ]
        source.names_files = tuple(self._named_files(source))
        folder = posixpath.dirname(source.path)
        run = {p for r in source.analysis.file_runs for p in self.files.named(r.path, folder)}
        return found + [p for p in source.names_files if self._is_python(p, is_run=p in run)]

    def _loaded_by(self, source: Source) -> list[Loaded]:
        anywhere = source.analysis.changes_path
        folder = posixpath.dirname(source.path)
        found = []
        for load, blocks in source.analysis.outline.loads:
            if load.level:
                above = folder
                for _ in range(load.level - 1):
                    above = posixpath.dirname(above)
                module = self.files.module(above, load.module)
                if module is None:  # "from . import name", with the name in __init__.py
                    init = self.files.module(above, ("__init__",))
                    files = init.files if init else ()
                    found.append(Loaded(blocks, load.name, files, files, load.module))
                    continue
                modules = [module]
            elif load.module:
                modules = self._find_module(load.module, anywhere)
            else:
                continue
            found += [Loaded(blocks, load.name, m.runs, m.files, m.rest) for m in modules]
        return found

    def _find_module(self, parts: tuple[str, ...], anywhere: bool) -> list[Module]:
        """All that the name can mean. Hundreds of files can ask for the same one, which hundreds of
        folders can have."""
        key = (parts, anywhere, self._is_moved)
        if key not in self._modules:
            by_rest: dict[tuple[str, ...], list[Module]] = {}
            for module in self.files.find_module(
                parts, self._folders, anywhere=anywhere, in_packages=self._is_moved
            ):
                by_rest.setdefault(module.rest, []).append(module)
            self._modules[key] = [
                Module(
                    tuple(dict.fromkeys(path for module in same for path in module.runs)),
                    tuple(dict.fromkeys(path for module in same for path in module.files)),
                    rest,
                )
                for rest, same in by_rest.items()
            ]
        return self._modules[key]

    def _has_module(self, name: str) -> bool:
        found = self._find_module(tuple(name.split(".")), anywhere=False)
        return any(module.files and not module.rest for module in found)

    def _named_files(self, source: Source) -> list[str]:
        folder = posixpath.dirname(source.path)
        names = {*source.analysis.named_files, *(run.path for run in source.analysis.file_runs)}
        return list(
            dict.fromkeys(path for name in sorted(names) for path in self.files.named(name, folder))
        )

    def _is_python(self, path: str, *, is_run: bool = False) -> bool:
        """Whether a file that is not named like one can be Python code. With ``is_run``, some code
        runs it as such for certain."""
        if is_run or self.files.is_source(path):
            return True
        if path not in self._python:
            copies = [file_bytes(copy) for copy in self.files.copies(path)]
            self._python[path] = any(self._parses(path, raw) for raw in copies if raw is not None)
        return self._python[path]

    def _parses(self, path: str, raw: bytes) -> bool:
        if len(raw) > self.max_tree_bytes or path.lower().endswith(OTHER_SCRIPTS):
            return False
        if _PYTHON_LINE_RE.match(raw):
            return True
        analysis = analyse_python(path, raw, deadline=self.deadline)
        if analysis.unread_encoding:
            return True  # what looks like nonsense can be code in that encoding
        if analysis.uncertain:
            return False
        # A list of names or a sentence without punctuation is valid Python, too.
        outline = analysis.outline
        return bool(analysis.observations or outline.loads or outline.blocks[1:])

    # What runs when

    def connect(self) -> None:
        sources = list(self._all())
        for source in sources:
            source.loaded = self._loaded_by(source)
            self._check_file_runs(source)
            self._check_pickles(source)
        marks: dict[int, dict[str, set[int]]] = {}
        try:
            reach = Reach(sources, self.deadline)
            runs = [
                ("in_script", reach.run(self._install, by_framework=True)),
                ("in_script", reach.run(self._loaded)),
                ("at_start", reach.run(self._startup, by_framework=True)),
                ("at_import", reach.on_import()),
                ("called_at_import", reach.called_on_import()),
            ]
        except OutOfTime:
            self.unfinished |= {source.analysis.path for source in sources}
            runs = []
        for mark, run in runs:
            for source, blocks in run.reached():
                marks.setdefault(id(source), {}).setdefault(mark, set()).update(blocks)
        for source in sources:
            self._mark(source, marks.get(id(source), {}))
        try:
            self._add_other_languages()
        except OutOfTime:
            self.unfinished |= {path for _, path, _ in self._tools}

    def _add_other_languages(self) -> None:
        """What the build or the start of Python hands over to other programs than Python."""
        for tool, path, line in dict.fromkeys(self._tools):
            self._extra.append(
                Observation(
                    KIND_PY_OTHER_BUILD,
                    path,
                    line,
                    tool[:_MAX_EXCERPT],
                    True,
                    tool,
                    capability=None,
                )
            )
        tools = {tool.partition(".")[0] for tool, _, _ in self._tools} | self._named_tools
        for mark in ("in_script", "at_start"):
            of_tools = tools if mark == "in_script" else ()
            used = used_files(self.files, of_tools, self._scripts.get(mark, ()), self.deadline)
            copies = [copy for path in used for copy in self.files.copies(path)]
            self.unread += [c.path for c in copies if c.may_be_code and file_bytes(c) is None]
            for found in downloads_in(self.files, used, self.deadline):
                self._extra.append(replace(found, **{mark: True}))

    def _check_file_runs(self, source: Source) -> None:
        analysis = source.analysis
        folder = posixpath.dirname(source.path)
        for run in analysis.file_runs:
            found = self.files.named(run.path, folder)
            if not found or not all(self._sources.get(path) for path in found):
                analysis.leave_unread(run)

    def _check_pickles(self, source: Source) -> None:
        """Pickles in files of their own. Those of a library name its classes, so one only counts
        if it calls something that no data needs."""
        analysis = source.analysis
        loads = next((o for o in analysis.observations if _LOADS_RE.search(o.detail)), None)
        for path in source.names_files if loads else ():
            for raw in self._bytes_of(path):
                if called := harmful_call(raw):
                    detail = f"{path} calls {called}"[:_MAX_EXCERPT]
                    capability = Capability.ENCODED_PAYLOAD
                    analysis.observations.append(
                        replace(loads, kind=KIND_PY_PAYLOAD, detail=detail, capability=capability)
                    )
                    break

    def _mark(self, source: Source, marks: dict[str, set[int]]) -> None:
        analysis = source.analysis
        outline = analysis.outline
        for mark, files in (("in_script", self.script_files), ("at_start", self.startup_files)):
            if mark in marks:
                files.add(analysis.path)
                self._extra += self._unread_from(source, mark)
        if "in_script" in marks:
            self._tools += self._tools_started_by(source, marks["in_script"])
        idle = analysis.only_name
        makes_client = analysis.makes_client
        if makes_client and not analysis.can_use_client(marks.get("called_at_import", ())):
            idle |= makes_client
        marked = []
        for found in analysis.observations:
            block = outline.block_of(max(found.line - 1, 0))
            # Something that is not shown may run by itself, so what is shown stands for it.
            runs = {
                mark: block in blocks or (analysis.is_cut and mark in ("in_script", "at_start"))
                for mark, blocks in marks.items()
            }
            if found.kind == KIND_PY_NAME and found.line - 1 in idle:
                runs["called_at_import"] = False
            if (
                found.detail == CHANGED_AND_RUN
                and not (analysis.is_cut or analysis.path in self.unfinished)
                and not any(map(runs.get, _RUNS_BY_ITSELF))
            ):
                # Nothing is hidden from a reader, and it only runs for those who call it.
                found = replace(found, capability=None)
            marked.append(replace(found, line=source.line or found.line, **runs))
        analysis.observations = marked

    def _tools_started_by(self, source: Source, blocks: set[int]) -> Iterator[tuple[str, str, int]]:
        path = source.analysis.path
        outline = source.analysis.outline
        for tool, rows in sorted(source.analysis.build_tools.items()):
            row = min((row for row in rows if outline.block_of(row) in blocks), default=None)
            if row is not None:
                yield tool, path, source.line or row + 1
        for load, places in outline.loads:
            module = "" if load.level else ".".join(load.module[:1])
            if module in BUILD_TOOLS and not places.isdisjoint(blocks):
                yield module, path, 0

    def _unread_from(self, source: Source, mark: str) -> list[Observation]:
        """What code that runs by itself leads to, but nobody can read."""
        analysis = source.analysis
        targets: dict[str, str] = {}
        if analysis.uncertain:
            targets[analysis.path] = (
                "got only a pattern search, as its syntax could not be followed"
            )
        for loaded in source.loaded:
            for path in loaded.runs:
                if not self.files.is_source(path):
                    targets.setdefault(path, f"loads {path}")
        folder = posixpath.dirname(source.path)
        given, started = (
            {found for path in paths for found in self.files.named(path, folder)}
            for paths in (analysis.shell_scripts, analysis.started_files)
        )
        for path in source.names_files:
            copies = self._bytes_of(path)
            is_archive = any(raw.startswith(_ARCHIVE_MAGIC) for raw in copies)
            is_script = path in given or (
                path not in self._sources
                and (
                    path in started
                    or path.lower().endswith(OTHER_SCRIPTS)
                    or any(raw.startswith(b"#!") for raw in copies)
                )
            )
            if is_archive or (is_script and analysis.can_run_files):
                targets.setdefault(path, f"names {path}")
        if analysis.can_run_files:
            # There are more ways to give a file to a program than can be followed.
            self._scripts.setdefault(mark, []).extend(source.names_files)
            if mark == "in_script":
                self._named_tools |= {*map(tool_called, analysis.named_files)} - {""}
        return [
            replace(
                Observation(
                    KIND_SCRIPT_RUNS_NATIVE
                    if path.lower().endswith(_NATIVE_SUFFIXES)
                    else KIND_SCRIPT_RUNS_UNREADABLE,
                    analysis.path,
                    0,
                    text[:_MAX_EXCERPT],
                    detail=path,
                    capability=None,
                ),
                **{mark: True},
            )
            for path, text in targets.items()
        ]

    # Results

    def observations(self) -> list[Observation]:
        found = _some_of_each([*self._extra, *self._unread_code()])
        for analysis in self.analyses():
            found += analysis.observations
        return found

    def _unread_code(self) -> list[Observation]:
        """Code in a form that Python runs and nobody can read, wherever it is used."""
        found = []
        for compiled in self.files.compiled:
            what = "beside its source" if compiled.source else "without its source"
            for copy in self.files.copies(compiled.path):
                kind = KIND_PY_COMPILED_COPY
                if compiled.in_cache:
                    if compiled.source and _ignores_source(file_bytes(copy)):
                        kind, what = KIND_PY_COMPILED, "used instead of its source"
                elif not compiled.source and compiled.path.lower().endswith(".pyc"):
                    kind = KIND_PY_COMPILED  # Python 3 takes no notice of ".pyo" files
                found.append(Observation(kind, copy.path, 0, "", detail=what, capability=None))
        archives: dict[tuple[str, str], str] = {}
        for source in self._all():
            for path in source.names_files:
                for copy in self.files.copies(path):
                    if (copy.data or b"").startswith(_ARCHIVE_MAGIC):
                        analysis = source.analysis
                        kind = KIND_PY_UNREAD_CODE
                        if analysis.changes_path and _can_hold_modules(copy.data):
                            kind = KIND_PY_ARCHIVED_CODE
                        archives.setdefault((kind, copy.path), analysis.path)
        for (kind, path), user in sorted(archives.items()):
            found.append(replace(_unread(user, f"names the archive {path}", path), kind=kind))
        return found


def _some_of_each(observations: Iterable[Observation]) -> list[Observation]:
    """Leave out what only repeats. Whatever makes a difference to the findings is counted apart, or
    fifty harmless files could keep the one that matters out of the report."""
    counts: Counter[tuple[str, bool, bool]] = Counter()
    kept = []
    for found in observations:
        key = (found.kind, found.in_script, found.at_start)
        counts[key] += 1
        if counts[key] <= _MAX_OBSERVATIONS_PER_KIND:
            kept.append(found)
    return kept


def _can_hold_modules(archive: bytes) -> bool:
    """Whether modules can be loaded from a zip file. Documents of office programs are zip files as
    well. The names inside are not compressed, and Python takes ".py" and ".pyc" files only."""
    return b".py" in archive.lower()


def _ignores_source(raw: bytes | None) -> bool:
    """Whether Python uses this file without asking if it is older than the source.

    If the file has a hash of the source instead of a time, nothing shows that it does the same as
    that source. pip makes compiled files again after an installation, but not every tool does.
    """
    if raw is None or len(raw) < 8:
        return raw is None  # it is not known what is in a file that was too large to keep
    return int.from_bytes(raw[:2], "little") in _COMPILED_VERSIONS and bool(raw[4] & 1)


def _unread(path: str, excerpt: str, detail: str = "") -> Observation:
    return Observation(
        KIND_PY_UNREAD_CODE, path, 0, excerpt[:_MAX_EXCERPT], detail=detail, capability=None
    )
