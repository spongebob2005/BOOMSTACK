"""Build the feature set for one npm package from its archive contents.

Every JavaScript file in the archive is analysed, bundled ``node_modules`` included, because npm
installs bundled dependencies too, and runs their install scripts. When a path appears more than
once in the archive, every copy is analysed: which copy an installer keeps is not something a
scanner should bet on.

A file counts as install-time code ("in script") when an install hook runs it with ``node``
(directly, through ``npm run`` or from a shell script the hook runs), or when such a file reaches
it through relative ``require``/``import`` calls. This follows the paper's InScript features,
extended through local requires because a hook that runs a small loader which requires the payload
is the common shape.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Callable, Container, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from ..config import Limits
from ..models import ArchiveContents, Evidence, FeatureSet, FeatureValue
from ..untrusted import parse_json
from .js_ast import FileAnalysis, analyse_js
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
    KIND_SCRIPT_RUNS_JS,
    KIND_SCRIPT_SECRETS,
    KIND_SCRIPT_SENSITIVE_PATH,
    KIND_SCRIPT_URL,
    KIND_SENSITIVE_PATH,
    KIND_URL,
    NETWORK_MODULES,
    PROCESS_MODULES,
    Observation,
)
from .scripts import analyse_scripts, resolve_script_file

JS_SUFFIXES = (".js", ".cjs", ".mjs")
_BUNDLED_MANIFEST_RE = re.compile(r"^([^/]+)/(?:node_modules/(?:@[^/]+/)?[^/]+/)+package\.json$")
_MAX_EVIDENCE_PER_FEATURE = 5


@dataclass(frozen=True, slots=True)
class Extraction:
    features: FeatureSet
    observations: tuple[Observation, ...]
    script_files: frozenset[str]  # archive paths of install-time JavaScript
    manifest: Mapping[str, Any] | None  # the package.json an installer keeps (last copy)
    parse_errors: tuple[str, ...] = ()  # parsed with a tree that contained syntax errors
    regex_only: tuple[str, ...] = ()  # too large or not parseable: regex pass only
    js_files_analysed: int = 0
    files_without_text: tuple[str, ...] = field(default=())  # JS that was not read (limits)


def extract(contents: ArchiveContents, limits: Limits) -> Extraction:
    root = contents.root
    manifest_path = f"{root}/package.json"
    regular = [f for f in contents.files if f.kind == "file"]
    # Path to text for every regular file (the last copy wins for lookups). Hook analysis uses it
    # to tell a file it can follow from one whose text was not read.
    texts: dict[str, str | None] = {f.path: f.text for f in regular}

    script_observations: list[Observation] = []
    manifest: Mapping[str, Any] | None = None
    for entry in regular:
        if entry.text is None:
            continue
        package_root = _package_root(entry.path, root)
        if package_root is None:
            continue
        try:
            parsed = parse_json(entry.text)
        except ValueError:
            continue
        if not isinstance(parsed, dict):
            continue
        if entry.path == manifest_path:
            manifest = parsed  # the last readable copy, as an installer would keep it
        has_gyp = contents.get(f"{package_root}/binding.gyp") is not None
        script_observations.extend(
            analyse_scripts(parsed, entry.text, entry.path, package_root, texts, has_gyp)
        )
    entry_points = {o.path for o in script_observations if o.kind == KIND_SCRIPT_RUNS_JS}

    # Every copy of every JavaScript file is analysed, and so is any other file a hook runs with
    # node: node runs it as JavaScript whatever its extension. A .js file with executable magic
    # bytes is still analysed as text; the archive reader reports the disguise separately.
    js_entries = [f for f in regular if f.path.endswith(JS_SUFFIXES) or f.path in entry_points]
    max_tree_bytes = limits.max_file_mb * 1024 * 1024
    analyses: list[FileAnalysis] = []
    unread = []
    for entry in js_entries:
        if entry.text is None:
            unread.append(entry.path)
            continue
        use_tree = len(entry.text.encode("utf-8", "replace")) <= max_tree_bytes
        analyses.append(analyse_js(entry.path, entry.text, use_tree=use_tree))

    analysed_paths = {a.path for a in analyses}
    script_files = _reachable(entry_points, analyses, root, analysed_paths)

    observations = list(script_observations)
    for analysis in analyses:
        in_script = analysis.path in script_files
        for o in analysis.observations:
            observations.append(Observation(o.kind, o.path, o.line, o.excerpt, in_script, o.detail))

    return Extraction(
        features=_feature_set(observations),
        observations=tuple(observations),
        script_files=frozenset(script_files),
        manifest=manifest,
        parse_errors=tuple(a.path for a in analyses if a.had_errors),
        regex_only=tuple(a.path for a in analyses if a.method == "regex"),
        js_files_analysed=len(analyses),
        files_without_text=tuple(unread),
    )


def _package_root(path: str, root: str) -> str | None:
    """Folder of an installable package.json: the root one, or a bundled dependency's.

    npm runs the install scripts of bundled dependencies too, so their manifests are analysed
    with the same rules. Other package.json files (test fixtures, examples) are never installed.
    """
    if path == f"{root}/package.json":
        return root
    match = _BUNDLED_MANIFEST_RE.match(path)
    if match is None or match.group(1) != root:
        return None
    return path.removesuffix("/package.json")


def _reachable(
    entry_points: Iterable[str], analyses: list[FileAnalysis], root: str, analysed: Container[str]
) -> set[str]:
    requires: dict[str, set[str]] = {}
    for analysis in analyses:
        requires.setdefault(analysis.path, set()).update(analysis.relative_requires)
    reached: set[str] = set()
    pending = list(entry_points)
    while pending:
        path = pending.pop()
        if path in reached:
            continue
        reached.add(path)
        folder = posixpath.dirname(path)
        for spec in requires.get(path, ()):
            relative = posixpath.relpath(posixpath.join(folder, spec), root)
            target = resolve_script_file(root, relative, analysed)
            if target and target not in reached:
                pending.append(target)
    return reached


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
