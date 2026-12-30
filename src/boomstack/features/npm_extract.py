"""Build the feature set for one npm package from its archive contents.

Every JavaScript file in the archive is analysed, bundled ``node_modules`` included, because npm
installs bundled dependencies too, and runs their install scripts. When a path appears more than
once in the archive, every copy is analysed: which copy an installer keeps is not something a
scanner should bet on.

Files that package.json names as entry points or commands, and files that analysed code loads, are
analysed under any name, because Node runs them under any name.

A scan for Bun also reads the TypeScript and JSX files, which Bun runs in installed packages and
Node refuses there. So does the scan of a package with an install script that uses Bun.
Type declarations (``.d.ts``) hold no code as a rule and there are many of them, so they only count
if something loads one: Bun runs whatever is in it then.

A file counts as install-time code ("in script") when an install hook runs it with ``node``
(directly, through ``npm run`` or from a shell script the hook runs), or when such a file reaches
it through ``require``/``import`` calls. This follows the paper's InScript features, extended
through what a file loads because a hook that runs a small loader which requires the payload is the
common shape.

Install-time code is analysed first: it runs on every machine that installs the package, so it is
the part that must not be missed if the time for the scan runs out. The results are in archive
order all the same, and what was not finished is listed.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, replace
from typing import Any

from ..config import Limits
from ..deadline import NO_DEADLINE, Deadline, OutOfTime
from ..ecosystems.npm.spec import is_valid_name
from ..models import ArchiveContents, Evidence, FeatureSet, FeatureValue, Manifest
from ..untrusted import parse_json
from .entry_points import entry_points
from .extraction import Extraction
from .js_ast import FileAnalysis, analyse_js
from .module_loading import ModuleLoading
from .npm_dependencies import dependency_addresses
from .package_files import PackageFiles, installed_path
from .schema import (
    BASE64_MODULES,
    CRYPTO_MODULES,
    DOMAIN_OTHER,
    EXTRACTOR_VERSION,
    FEATURE_KEYS,
    FEATURE_SCHEMA_ID,
    FILE_SYSTEM_MODULES,
    KIND_BASE64_LITERAL,
    KIND_BASE64_STRING,
    KIND_BUFFER,
    KIND_BYTE_STRING,
    KIND_DYNAMIC_FUNCTION,
    KIND_ENV,
    KIND_EVAL,
    KIND_HOOK,
    KIND_IMPLICIT_GYP,
    KIND_IP,
    KIND_MANGLED,
    KIND_MODULE,
    KIND_OS_CALL,
    KIND_SCRIPT_INLINE,
    KIND_SCRIPT_IP,
    KIND_SCRIPT_NETWORK,
    KIND_SCRIPT_REMOTE_EXEC,
    KIND_SCRIPT_RUNS_EXTERNAL,
    KIND_SCRIPT_RUNS_JS,
    KIND_SCRIPT_RUNS_UNREADABLE,
    KIND_SCRIPT_SECRETS,
    KIND_SCRIPT_SENSITIVE_PATH,
    KIND_SCRIPT_URL,
    KIND_SENSITIVE_PATH,
    KIND_URL,
    NETWORK_MODULES,
    PROCESS_MODULES,
    Observation,
)
from .scripts import INSTALL_HOOKS, Follower, follow_scripts

JS_SUFFIXES = (".js", ".cjs", ".mjs")
_BUN_SUFFIXES = (*JS_SUFFIXES, ".ts", ".tsx", ".mts", ".cts", ".jsx")
_DECLARATION_SUFFIXES = (".d.ts", ".d.mts", ".d.cts")
_BUNDLED_MANIFEST_RE = re.compile(
    r"^([^/]+)/(?:node_modules/(?:@[^/]+/)?[^/]+/)+package\.json$", re.IGNORECASE
)
_MAX_EVIDENCE_PER_FEATURE = 5


@dataclass(slots=True)
class _Manifest:
    """An installable package.json, and what its install scripts do."""

    content: Mapping[str, Any]
    text: str
    path: str
    package_root: str
    observations: list[Observation] = field(default_factory=list)
    from_index: bool = False
    follower: Follower | None = None


def extract(
    contents: ArchiveContents,
    limits: Limits,
    deadline: Deadline = NO_DEADLINE,
    *,
    for_bun: bool = False,
    only_in_index: Manifest | None = None,
) -> Extraction:
    """``only_in_index`` has what the registry's entry says about scripts and commands, as far as
    the file does not say the same."""
    root = contents.root
    manifests: list[_Manifest] = []
    unread_manifests: set[str] = set()
    for entry in contents.files:
        if entry.kind != "file" or "/" not in entry.path:
            continue
        package_root = _package_root(installed_path(root, entry.path), root)
        if package_root is None:
            continue
        try:
            parsed = parse_json(entry.text or "")
        except ValueError:
            # npm reads manifests that are longer or nested deeper than what is read here, and
            # runs the install scripts in them.
            unread_manifests.add(entry.path)
            continue
        if isinstance(parsed, dict):
            manifests.append(_Manifest(parsed, entry.text or "", entry.path, package_root))

    # The last readable copy, as an installer would keep it.
    own = [item.content for item in manifests if item.package_root == root]
    name = own[-1].get("name") if own else None
    files = PackageFiles.from_entries(
        root,
        contents.files,
        name if isinstance(name, str) and is_valid_name(name) else None,
        for_bun=for_bun,
    )

    in_index: Mapping[str, Any] = {}
    if only_in_index is not None:
        in_index = _fields_of(only_in_index)
        if only_in_index.install_scripts:
            manifests.append(_as_in_index(own[-1] if own else {}, only_in_index, root))

    unfinished: set[str] = set()
    for item in sorted(manifests, key=lambda m: m.package_root != root):
        has_gyp = files.lookup(f"{item.package_root}/binding.gyp") is not None
        has_gyp = has_gyp and not item.from_index  # the package.json says it already
        item.follower = follow_scripts(
            item.content,
            item.text,
            item.path,
            item.package_root,
            files,
            has_gyp,
            deadline,
            in_index if item.package_root == root else {},
        )
        item.observations = item.follower.observations
        if item.from_index:
            item.observations = [
                replace(o, from_index=o.path == item.path) for o in item.observations
            ]
        if deadline.expired:
            unfinished.add(item.path)
    script_observations = [o for item in manifests for o in item.observations]

    graph = _CodeGraph(files, limits.max_file_mb * 1024 * 1024, deadline)
    # Every file with the extension of code is analysed, and so is any other file a hook runs with
    # node: node runs it as JavaScript whatever its extension. A .js file with executable magic
    # bytes is still analysed as text; the archive reader reports the disguise separately.
    hooked = _run_by_node(script_observations, files)
    graph.follow(sorted(hooked), at_install=True)
    # They can start other files of the package, which are then install-time code too.
    followed: set[str] = set()
    while new := graph.reachable(hooked)[0] - followed:
        followed |= new
        started = _started_by(sorted(new), graph, manifests)
        script_observations += started
        hooked |= _run_by_node(started, files)
        graph.follow(sorted(hooked), at_install=True)
    for_bun = files.for_bun
    code_files = dict.fromkeys(
        files.spelled(installed_path(root, entry.path))
        for entry in contents.files
        if entry.kind == "file" and "/" in entry.path and _is_code_name(entry.path, for_bun)
    )
    for item in manifests:
        try:
            graph.follow(sorted(entry_points(item.content, item.package_root, files, deadline)))
        except OutOfTime:
            unfinished.add(item.path)
    graph.follow(code_files)
    reached, unscanned = graph.reachable(hooked)
    analyses = graph.analyses(code_files)

    script_files = {copy.path for path in reached for copy in files.copies(path)}
    observations = list(script_observations)
    # npm also installs what a bundled package asks for and the archive does not hold.
    for item in manifests:
        observations.extend(dependency_addresses(item.content, item.text, item.path))
    observations.extend(unscanned)
    for analysis in analyses:
        in_script = analysis.path in script_files
        observations.extend(replace(o, in_script=in_script) for o in analysis.observations)
        if in_script and analysis.uncertain:
            observations.append(
                Observation(
                    KIND_SCRIPT_RUNS_UNREADABLE,
                    analysis.path,
                    0,
                    "got only a pattern search, as its syntax could not be followed",
                    True,
                    analysis.path,
                    capability=None,
                )
            )

    unfinished |= graph.unfinished
    return Extraction(
        language="JavaScript or TypeScript" if for_bun else "JavaScript",
        features=_feature_set(observations),
        observations=tuple(observations),
        script_files=frozenset(script_files),
        manifest=own[-1] if own else None,
        # A stylesheet that a bundler loads is not JavaScript, and that is nothing to report.
        parse_errors=tuple(
            a.path
            for a in analyses
            if a.had_errors and (a.path in script_files or _is_code_name(a.path, for_bun))
        ),
        regex_only=tuple(a.path for a in analyses if a.method == "regex"),
        files_analysed=sum(a.path not in unfinished for a in analyses),
        files_without_text=graph.files_without_text(),
        unread_manifests=tuple(sorted(unread_manifests | files.unread_manifests)),
        unfinished=tuple(sorted(unfinished)),
    )


def extract_for_bun(
    contents: ArchiveContents,
    limits: Limits,
    deadline: Deadline,
    *,
    only_in_index: Manifest | None = None,
) -> Extraction:
    return extract(contents, limits, deadline, for_bun=True, only_in_index=only_in_index)


def _as_in_index(own: Mapping[str, Any], listed: Manifest, root: str) -> _Manifest:
    """The package.json with the install scripts of the registry's entry instead of its own.

    npm runs those if the entry has any. They can use other scripts and files of the package.
    """
    scripts = own.get("scripts")
    others = scripts.items() if isinstance(scripts, dict) else ()
    kept = {name: script for name, script in others if name not in INSTALL_HOOKS}
    content = {**own, "scripts": {**kept, **(listed.install_scripts or {})}}
    return _Manifest(content, "", listed.source, root, from_index=True)


def _fields_of(listed: Manifest) -> Mapping[str, Any]:
    """What scripts can use of ``listed``, as a package.json says it."""
    commands = (listed.commands or {}).items()
    folders = [target for name, target in commands if name.endswith("/*")]  # all files in it
    return {
        "bin": {name: target for name, target in commands if not name.endswith("/*")},
        "directories": {"bin": folders[0]} if folders else {},
        "config": dict(listed.settings or {}),
    }


def _run_by_node(observations: Iterable[Observation], files: PackageFiles) -> set[str]:
    return {
        files.spelled(installed_path(files.root, o.path))
        for o in observations
        if o.kind == KIND_SCRIPT_RUNS_JS
    }


def _started_by(
    paths: Iterable[str], graph: _CodeGraph, manifests: Iterable[_Manifest]
) -> list[Observation]:
    """What the commands show that install-time code starts."""
    # The one with the longest path is that of the package which the file belongs to.
    by_folder = sorted(manifests, key=lambda item: len(item.package_root), reverse=True)
    found: list[Observation] = []
    for path in paths:
        follower = next(
            (i.follower for i in by_folder if path.startswith(f"{i.package_root}/") and i.follower),
            None,
        )
        for analysis in graph.analyses([path], only=True) if follower else ():
            before = len(follower.observations)
            follower.started_by_file(analysis, path)
            found += follower.observations[before:]
    return found


def _is_code_name(path: str, for_bun: bool) -> bool:
    path = path.lower()
    if not for_bun:
        return path.endswith(JS_SUFFIXES)
    return path.endswith(_BUN_SUFFIXES) and not path.endswith(_DECLARATION_SUFFIXES)


def _package_root(path: str, root: str) -> str | None:
    """Folder of an installable package.json: the root one, or a bundled dependency's.

    npm runs the install scripts of bundled dependencies too, so their manifests are analysed
    with the same rules. Other package.json files (test fixtures, examples) are never installed.
    """
    if path.casefold() == f"{root}/package.json".casefold():
        return root
    match = _BUNDLED_MANIFEST_RE.match(path)
    if match is None or match.group(1) != root:
        return None
    return path.rpartition("/")[0]


class _CodeGraph:
    """JavaScript files, analysed once per installed path, and what each one loads.

    A file loaded by analysed code is analysed too, whatever its name: require('./payload') runs
    an extensionless file, and require('helper') runs a bundled dependency.
    """

    def __init__(self, files: PackageFiles, max_tree_bytes: int, deadline: Deadline) -> None:
        self.files = files
        self.max_tree_bytes = max_tree_bytes
        self.deadline = deadline
        self.unread: list[str] = []
        self.run_as_code: set[str] = set()  # by the word of what loads them, also "x.json"
        self.unfinished: set[str] = set()  # archive paths
        self.modules = ModuleLoading(files, deadline)
        self._by_path: dict[str, list[FileAnalysis]] = {}
        self._edges: dict[str, set[str]] = {}
        self._outside: dict[str, dict[str, None]] = {}  # files loaded from outside the package

    def follow(self, paths: Iterable[str], *, at_install: bool = False) -> None:
        """Analyse the files, and everything they load in turn, except what already is.

        ``at_install`` is for code that runs then: the commands that it starts are collected.
        """
        pending = list(paths)[::-1]
        while pending:
            path = pending.pop()
            if path in self._edges:
                continue
            self._analyse(path, at_install)
            targets = self._edges[path] = self._loaded_by(path)
            pending.extend(t for t in targets if t not in self._edges)

    def analyses(self, first: Iterable[str], *, only: bool = False) -> list[FileAnalysis]:
        """The results for the paths in ``first``, then the others by name."""
        ordered = dict.fromkeys([*first, *(() if only else sorted(self._by_path))])
        return [analysis for path in ordered for analysis in self._by_path.get(path, ())]

    def _analyse(self, path: str, with_commands: bool) -> None:
        found = self._by_path[path] = []
        for copy in self.files.copies(path):
            if not copy.runnable:
                if copy.may_be_code and not _is_json_name(copy.path):
                    self.unread.append(copy.path)
                continue
            source = copy.source()
            if _is_data(copy.path, source):
                continue
            if self.deadline.expired:
                self.unfinished.add(copy.path)
                continue
            found.append(
                analyse_js(
                    copy.path,
                    source,
                    use_tree=len(source.encode("utf-8", "replace")) <= self.max_tree_bytes,
                    deadline=self.deadline,
                    for_bun=self.files.for_bun,
                    with_commands=with_commands,
                )
            )
            if self.deadline.expired:
                self.unfinished.add(copy.path)

    def _loaded_by(self, path: str) -> set[str]:
        targets: set[str] = set()
        for analysis in self._by_path[path]:
            try:
                self._resolve_loaded(path, analysis, targets)
            except OutOfTime:
                self.unfinished.add(analysis.path)
        return targets

    def _resolve_loaded(self, path: str, analysis: FileAnalysis, targets: set[str]) -> None:
        folder = posixpath.dirname(path)
        for specifier in [*analysis.relative_requires, *analysis.package_requires]:
            loaded = self.modules.loaded_by(folder, specifier)
            targets |= loaded
            if specifier in analysis.run_as_code:
                self.run_as_code |= loaded
            for module in sorted(self.modules.builtins_for(folder, specifier)):
                analysis.add(KIND_MODULE, 0, f"{specifier} is {module} in package.json", module)
            # A package.json from outside, usually that of the project, is only data.
            if self.modules.leaves_package(folder, specifier) and not _is_json_name(specifier):
                self._outside.setdefault(path, {})[specifier] = None
        for file in analysis.worker_files:
            # Relative to where the process runs: for an install script, the package folder.
            targets |= self.modules.loaded_by(folder, file)
            targets |= self.modules.loaded_by(self.modules.scope(folder) or self.files.root, file)

    def files_without_text(self) -> tuple[str, ...]:
        """The archive paths of what could be code, and could not be read."""
        unread_json = (
            copy.path
            for path in sorted(self.run_as_code)
            for copy in self.files.copies(path)
            if not copy.runnable and _is_json_name(copy.path)
        )
        return tuple(dict.fromkeys([*self.unread, *unread_json]))

    def reachable(self, entry_points: Iterable[str]) -> tuple[set[str], list[Observation]]:
        """Installed paths install-time code reaches, and what it loads but could not be read."""
        reached: set[str] = set()
        unscanned: list[Observation] = []
        pending = sorted(entry_points)
        while pending:
            path = pending.pop()
            if path in reached:
                continue
            reached.add(path)
            source = self.files.copies(path)[0].path if self.files.copies(path) else path

            def loads(kind: str, target: str, source: str = source) -> Observation:
                return Observation(
                    kind, source, 0, f"loads {target}", True, target, capability=None
                )

            unscanned += [
                loads(KIND_SCRIPT_RUNS_EXTERNAL, file) for file in self._outside.get(path, ())
            ]
            for target in sorted(self._edges.get(path, ())):
                is_data = _is_json_name(target) and target not in self.run_as_code
                if is_data and not self._by_path.get(target):
                    continue
                if not self.files.readable(target):
                    unscanned.append(loads(KIND_SCRIPT_RUNS_UNREADABLE, target))
                if target not in reached and self.files.runnable(target):
                    pending.append(target)
        return reached, unscanned


def _is_json_name(path: str) -> bool:
    # Node reads JSON only from a name in this spelling: it runs "x.JSON" and ".json" as code.
    return path.endswith(".json") and not path.endswith("/.json")


def _is_data(path: str, source: str) -> bool:
    """Whether a file is JSON, which does nothing even if Node takes it for code."""
    if path.lower().endswith(_BUN_SUFFIXES):
        return False
    source = source.removeprefix("\ufeff")
    if source.lstrip()[:1] not in ("{", "["):
        return False
    try:
        parse_json(source)
    except ValueError:
        return False
    return True


Predicate = Callable[[Observation], bool]


def _module_in(names: frozenset[str]) -> Predicate:
    return lambda o: o.kind == KIND_MODULE and o.detail in names


def _kind_is(*kinds: str) -> Predicate:
    return lambda o: o.kind in kinds


def _in_script(predicate: Predicate) -> Predicate:
    return lambda o: o.in_script and predicate(o)


def _either(*predicates: Predicate) -> Predicate:
    return lambda o: any(p(o) for p in predicates)


_NETWORK = _module_in(NETWORK_MODULES)
_BASE64_CONVERSION = _either(_module_in(BASE64_MODULES), _kind_is(KIND_BASE64_LITERAL))

# How each feature is computed from observations. "InScript" variants count only install-time
# code; shell observations from install hooks count as install-time by definition.
FEATURE_RULES: Mapping[str, Predicate] = {
    "hasInstallScript": _kind_is(KIND_HOOK),
    "hasImplicitInstallScript": _kind_is(KIND_IMPLICIT_GYP),
    "useFileSystem": _module_in(FILE_SYSTEM_MODULES),
    "useFileSystemInScript": _in_script(_module_in(FILE_SYSTEM_MODULES)),
    "containSuspicousString": _kind_is(KIND_SENSITIVE_PATH, KIND_SCRIPT_SENSITIVE_PATH),
    "includeIP": _kind_is(KIND_IP, KIND_SCRIPT_IP),
    "includeDomain": _kind_is(KIND_URL, KIND_SCRIPT_URL),
    "includeDomainInScript": _either(_kind_is(KIND_SCRIPT_URL), _in_script(_kind_is(KIND_URL))),
    "useNetwork": _NETWORK,
    "useNetworkInScript": _either(_kind_is(KIND_SCRIPT_NETWORK), _in_script(_NETWORK)),
    "useProcess": _module_in(PROCESS_MODULES),
    "useProcessInScript": _in_script(_module_in(PROCESS_MODULES)),
    "useProcessEnv": _kind_is(KIND_ENV),
    "useProcessEnvInScript": _either(_kind_is(KIND_SCRIPT_SECRETS), _in_script(_kind_is(KIND_ENV))),
    "useOperatingSystem": _kind_is(KIND_OS_CALL),
    "useEval": _kind_is(KIND_EVAL),
    "includeObfuscatedCode": _kind_is(KIND_MANGLED),
    "includeBase64String": _kind_is(KIND_BASE64_STRING),
    "includeBase64StringInScript": _in_script(_kind_is(KIND_BASE64_STRING)),
    "includeByteString": _kind_is(KIND_BYTE_STRING),
    "useBase64Conversion": _BASE64_CONVERSION,
    "useBase64ConversionInScript": _in_script(_BASE64_CONVERSION),
    "useBuffer": _kind_is(KIND_BUFFER),
    "useEncryptAndEncode": _module_in(CRYPTO_MODULES),
    "scriptRemoteExec": _kind_is(KIND_SCRIPT_REMOTE_EXEC),
    "scriptInlineNode": _kind_is(KIND_SCRIPT_INLINE),
    "scriptReadsSecrets": _kind_is(KIND_SCRIPT_SECRETS),
    "useDynamicFunction": _kind_is(KIND_DYNAMIC_FUNCTION),
}


def _feature_set(observations: list[Observation]) -> FeatureSet:
    values = {}
    for key in FEATURE_KEYS:
        matched = [o for o in observations if FEATURE_RULES[key](o)]
        evidence = tuple(
            Evidence("file", o.location, o.excerpt) for o in matched[:_MAX_EVIDENCE_PER_FEATURE]
        )
        if key in ("includeDomain", "includeDomainInScript"):
            value: bool | int = DOMAIN_OTHER if matched else 0
        else:
            value = bool(matched)
        in_script = any(o.in_script for o in matched)
        values[key] = FeatureValue(key, value, evidence, in_script)
    return FeatureSet(FEATURE_SCHEMA_ID, EXTRACTOR_VERSION, values)
