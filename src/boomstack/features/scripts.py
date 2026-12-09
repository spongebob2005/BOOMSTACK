"""Read the lifecycle scripts npm runs at install time, as text. Nothing is executed.

npm runs ``preinstall``, ``install`` and ``postinstall`` when a registry package is installed. A
root ``binding.gyp`` with neither ``preinstall`` nor ``install`` makes npm run ``node-gyp rebuild``
as an implicit install script. ``prepare`` is not considered: it runs for git dependencies, which
BoomStack does not accept, not for registry tarballs.

What a hook runs is followed too: ``node`` targets (whatever their extension), shell, PowerShell,
batch and Python files given to an interpreter or run directly, ``npm run`` / ``yarn`` scripts, and
``sh -c`` / ``cmd /c`` command strings. A target that cannot be read, or that lies outside the
package, is reported rather than skipped, so code the scanner did not see never looks clean.

The command text comes from the package and is untrusted. The patterns below only classify it.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Container, Iterator, Mapping
from typing import Any

from .patterns import base64_tokens, public_ipv4_literals, sensitive_paths, url_hosts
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

INSTALL_HOOKS: tuple[str, ...] = ("preinstall", "install", "postinstall")

# Download tools only: a URL on its own (printed by echo, say) is recorded but is not a download.
_NETWORK_RE = re.compile(
    r"\b(?:curl|wget|invoke-webrequest|invoke-restmethod|iwr|irm|certutil|bitsadmin|nc|ncat|"
    r"netcat|ftp|tftp|scp)\b|/dev/(?:tcp|udp)/",
    re.IGNORECASE,
)
# Output piped into an interpreter, a fetch run through command substitution, or PowerShell's
# Invoke-Expression. Combined with a network fetch in the same command, this is download-and-run.
_EXEC_SINK_RE = re.compile(
    r"\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|ksh|node|python[0-9.]*|perl|ruby|php|pwsh|powershell|"
    r"iex|cmd)\b|\$\(\s*(?:curl|wget)\b|`\s*(?:curl|wget)\b|\b(?:iex|invoke-expression)\b",
    re.IGNORECASE,
)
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
# A hook runs other code in several ways; every one is followed so a payload cannot hide one step
# away from the hook text. Commands are split into segments at shell separators, and the program
# of each segment decides what its arguments mean.
_SEGMENT_SPLIT_RE = re.compile(r"&&|\|\||[;&|\n]")
_TOKEN_SPLIT_RE = re.compile(r"[\s'\"`()]+")
_WRAPPERS = frozenset({"cross-env", "env", "sudo", "exec", "nohup", "time", "command"})
_SHELLS = frozenset(
    {"sh", "bash", "zsh", "dash", "ksh", "pwsh", "powershell", "cmd", "perl", "ruby"}
    | {"python", "python2", "python3"}
)
_PACKAGE_RUNNERS = frozenset({"npm", "yarn", "pnpm"})
_JS_SUFFIXES = ("", ".js", ".cjs", ".mjs", "/index.js")
_INLINE_FLAGS = frozenset({"-c", "/c", "/k", "-command", "-e"})
_COMMENT_PREFIXES = ("#", "rem ", "::")
_PATH_LIKE_RE = re.compile(r"[/\\]|\.[A-Za-z0-9]{1,5}$")
_MAX_FOLLOWED = 50  # files and package scripts followed from one manifest
_MAX_NESTING = 8  # "sh -c" inside "sh -c"; deeper nesting is reported as unreadable
_PACKAGE_SCRIPT, _JS, _SCRIPT, _UNREADABLE, _EXTERNAL = (
    "package_script",
    "js",
    "script",
    "unreadable",
    "external",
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
    return {h: scripts[h] for h in INSTALL_HOOKS if isinstance(scripts.get(h), str)}


def _package_path(root: str, argument: str) -> str | None:
    """``argument`` as an archive path inside the package, or None if it points outside."""
    argument = argument.replace("\\", "/")
    if not argument or argument.startswith("/") or re.match(r"^[A-Za-z]:", argument):
        return None
    base = posixpath.normpath(posixpath.join(root, argument))
    return base if base.startswith(f"{root}/") else None


def resolve_script_file(root: str, argument: str, available: Container[str]) -> str | None:
    """Archive path of the file ``node <argument>`` would run, if it is in the package.

    Node runs any file as JavaScript whatever its extension, so every archive path counts.
    """
    base = _package_path(root, argument)
    if base is None:
        return None
    for suffix in _JS_SUFFIXES:
        if f"{base}{suffix}" in available:
            return f"{base}{suffix}"
    return None


def _classify(command: str) -> list[tuple[str, str]]:
    """(kind, detail) pairs for one piece of shell text; detail is empty unless a value is found."""
    found: list[tuple[str, str]] = []
    if _NETWORK_RE.search(command):
        found.append((KIND_SCRIPT_NETWORK, ""))
        if _EXEC_SINK_RE.search(command):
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
    return found


def _program(tokens: list[str]) -> tuple[str, str, list[str]]:
    """The program a segment runs as written, its lowercase name without .exe, and its arguments."""
    index = 0
    while index < len(tokens) and ("=" in tokens[index] or tokens[index] in _WRAPPERS):
        index += 1
    if index == len(tokens):
        return "", "", []
    raw = tokens[index]
    name = raw.replace("\\", "/").rsplit("/", 1)[-1].lower().removesuffix(".exe")
    return raw, name, tokens[index + 1 :]


def _readable(kind: str, path: str, files: Mapping[str, str | None]) -> tuple[str, str]:
    return (kind if files[path] is not None else _UNREADABLE), path


def _targets(
    command: str, root: str, files: Mapping[str, str | None], depth: int = 0
) -> Iterator[tuple[str, str]]:
    """Yield (kind, target) for everything ``command`` runs.

    kind is "package_script" (target = script name), "js" or "script" (target = archive path),
    "unreadable" (a package file whose text was not read) or "external" (a path-like target that is
    not in the package, so its code was not scanned).
    """
    for segment in _SEGMENT_SPLIT_RE.split(command):
        tokens = [t for t in _TOKEN_SPLIT_RE.split(segment) if t]
        raw, program, arguments = _program(tokens)
        if not program:
            continue
        if program in _PACKAGE_RUNNERS:
            words = [a for a in arguments if not a.startswith("-")]
            if words[:1] in (["run"], ["run-script"]) and len(words) > 1:
                yield _PACKAGE_SCRIPT, words[1]
            elif program == "yarn" and words:
                yield _PACKAGE_SCRIPT, words[0]
            continue
        if program == "node":
            candidates = [a for a in arguments if not a.startswith("-")]
            for argument in candidates:
                target = resolve_script_file(root, argument, files)
                if target:
                    yield _readable(_JS, target, files)
                    break
            else:
                if candidates and _PATH_LIKE_RE.search(candidates[0]):
                    yield _EXTERNAL, candidates[0]
            continue
        if program in _SHELLS:
            inline = next((i for i, a in enumerate(arguments) if a.lower() in _INLINE_FLAGS), None)
            if inline is not None:
                # "sh -c '...'" or "cmd /c ...": the rest of the segment is itself a command.
                if depth < _MAX_NESTING:
                    yield from _targets(" ".join(arguments[inline + 1 :]), root, files, depth + 1)
                else:
                    yield _UNREADABLE, "a command nested too deeply to follow"
                continue
            options = ("-", "/") if program == "cmd" else ("-",)
            # Option values ("-ExecutionPolicy Bypass") are not files, so the first argument that
            # names a package file is the script; otherwise the first path-like one is external.
            files_named = [a for a in arguments if not a.startswith(options)]
            path = next(
                (p for p in (_package_path(root, a) for a in files_named) if p in files), None
            )
            if path is not None:
                yield _readable(_SCRIPT, path, files)
            else:
                external = next((a for a in files_named if _PATH_LIKE_RE.search(a)), None)
                if external is not None:
                    yield _EXTERNAL, external
            continue
        # A package file executed directly ("./setup.sh", "bin/install", or "setup.cmd" under cmd).
        path = _package_path(root, raw)
        if path in files:
            kind = _JS if path.endswith((".js", ".cjs", ".mjs")) else _SCRIPT
            yield _readable(kind, path, files)
        elif "/" in raw.replace("\\", "/"):
            yield _EXTERNAL, raw


def analyse_scripts(
    manifest: Mapping[str, Any],
    manifest_text: str,
    manifest_path: str,
    root: str,
    files: Mapping[str, str | None],
    has_binding_gyp: bool,
) -> list[Observation]:
    """Observations for every install hook in one package.json, and for what the hooks run.

    ``files`` maps every archive path of a regular file to its text, or None when the text was
    not read. Shell observations inside a followed script file carry that file's line numbers.
    """
    hooks = install_hooks(manifest)
    scripts = manifest.get("scripts")
    if not isinstance(scripts, dict):
        scripts = {}
    observations: list[Observation] = []
    followed: set[str] = set()

    def follow(command: str, path: str, line: int, hook: str) -> None:
        for kind, detail in _classify(command):
            observations.append(Observation(kind, path, line, command, True, detail or hook))
        for kind, target in _targets(command, root, files):
            key = f"{kind}:{target}"
            if key in followed:
                continue
            if len(followed) >= _MAX_FOLLOWED:
                # What is left was not followed, so it must not read as nothing to see.
                kind, target = _UNREADABLE, "more files than are followed from one hook"
                key = f"{kind}:{target}"
                if key in followed:
                    continue
            followed.add(key)
            if kind == _PACKAGE_SCRIPT:
                # "npm run build" is only indirection: what the named script does is what counts.
                text = scripts.get(target)
                if isinstance(text, str):
                    follow(text, manifest_path, hook_line(manifest_text, target), hook)
            elif kind == _JS:
                observations.append(
                    Observation(KIND_SCRIPT_RUNS_JS, target, 0, command, True, hook)
                )
            elif kind == _SCRIPT:
                observations.append(
                    Observation(KIND_SCRIPT_RUNS_FILE, target, 0, command, True, hook)
                )
                for number, text_line in enumerate((files[target] or "").splitlines(), start=1):
                    stripped = text_line.strip()
                    if stripped and not stripped.lower().startswith(_COMMENT_PREFIXES):
                        follow(text_line, target, number, hook)
            else:
                unscanned = KIND_SCRIPT_RUNS_EXTERNAL
                if kind == _UNREADABLE:
                    unscanned = KIND_SCRIPT_RUNS_UNREADABLE
                observations.append(Observation(unscanned, path, line, command, True, target))

    for hook, command in hooks.items():
        line = hook_line(manifest_text, hook)
        # Everything an install hook does is install-time behaviour, hence in_script=True.
        observations.append(Observation(KIND_HOOK, manifest_path, line, command, True, hook))
        follow(command, manifest_path, line, hook)

    if has_binding_gyp and "preinstall" not in hooks and "install" not in hooks:
        observations.append(
            Observation(
                KIND_IMPLICIT_GYP, f"{root}/binding.gyp", 0, "node-gyp rebuild", True, "install"
            )
        )
    return observations
