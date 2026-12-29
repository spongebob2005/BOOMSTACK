"""Translate npm's entry for a version and the package.json in the file into ``Manifest``.

The two are separate documents, which the publisher uploads separately. The public registry compares
their name and version since September 2023, and is not known to compare more. npm and Bun take the
dependencies and the commands from the entry. The install scripts come from the file, or with some
versions of npm from the entry.

npm rewrites some fields when it publishes, so an honest entry can differ from the file: it adds
the script that builds a ``binding.gyp``, shortens paths and writes addresses of repositories in
another way. Other tools do so in part. Both documents get the same form here.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Collection, Iterable, Iterator, Mapping
from dataclasses import replace
from typing import Any

from ...features.npm_dependencies import without_password
from ...features.package_files import installed_path
from ...features.scripts import NODE_GYP_REBUILD, install_hooks
from ...models import ArchiveContents, Dependency, Manifest, Manifests
from ...untrusted import parse_json
from .registry import Resolution

_VERSION_PREFIX_RE = re.compile(r"^[v=\s]+")
_LOCAL_COMMAND_RE = re.compile(r"^(?:\.[/\\])?node_modules[/\\].bin[/\\]")
_SEPARATORS_RE = re.compile(r"[\s,]+")
# A list instead of an object, from the first years of npm: ["a@1.0", "b >=2"].
_LISTED_RE = re.compile(r"([^@\s><=]*):?([@\s><=].*)?", re.DOTALL)
# npm takes all of these for the same repository: "user/repo", "github:user/repo",
# "https://github.com/user/repo.git" and "git@github.com:user/repo".
_SHORT_RE = re.compile(r"(?:(github|gitlab|bitbucket):)?([^\s:@#./][^\s:@#/]*/[^\s:@#/]+)(#.*)?")
_HOST = r"(?:(?:git\+)?(?:https?|ssh)://|git://|(?=[^\s/@#]*@))(?:[^\s/@#]*@)?(?:www\.)?"
_PART = r"[^\s:@#/]+"
_HOSTED_RES = (
    re.compile(rf"{_HOST}(github)\.com[/:]({_PART}/{_PART})(?:/|/tree/({_PART}))?(#.*)?", re.I),
    re.compile(rf"{_HOST}(bitbucket)\.org[/:]({_PART}/{_PART})/?()(#.*)?", re.I),
    # Groups can hold groups there.
    re.compile(rf"{_HOST}(gitlab)\.com[/:]({_PART}(?:/{_PART})+)/?()(#.*)?", re.I),
)


def published_form(version: str) -> str:
    """The parts of a version that the registry's record and the tarball must agree on.

    npm cleans a version on publish ("v1.0.0" -> "1.0.0", build metadata dropped), so the two may
    legitimately differ in the rest.
    """
    return _VERSION_PREFIX_RE.sub("", version).partition("+")[0].rstrip()


def read_manifests(contents: ArchiveContents, resolution: Resolution | None) -> Manifests:
    """``resolution`` is None for a local file, which no entry of a registry describes."""
    builds = _has_gyp_file(contents)
    documents = list(_packaged(contents))
    packaged = tuple(_translate(document, path, builds) for path, document in documents)
    listed = None
    if resolution is not None:
        source = f"versions.{resolution.version}"
        # npm made the commands of the entry from this folder, if the file names it.
        folders = {folder for _, document in documents if (folder := _command_folder(document))}
        listed = _translate(resolution.manifest, source, builds, folders)
        if _build_was_left_out(resolution.manifest, contents, (listed, *packaged)):
            others = {k: v for k, v in (listed.install_scripts or {}).items() if k != "install"}
            listed = replace(listed, install_scripts=others)
    return Manifests(listed, packaged)


def dependencies_of(document: Mapping[str, Any]) -> tuple[Dependency, ...]:
    """What npm installs with a package. An optional peer is not installed, so it is left out.

    To Bun, only ``true`` makes a peer optional. npm also takes other values.
    """
    optional = _table_of(document.get("optionalDependencies"))
    # npm used to list an optional dependency in both tables when it published.
    required = {
        name: wanted
        for name, wanted in _table_of(document.get("dependencies")).items()
        if name not in optional
    }
    about_peers = _object(document.get("peerDependenciesMeta"))
    peers = {
        name: wanted
        for name, wanted in _table_of(document.get("peerDependencies")).items()
        if _object(about_peers.get(name)).get("optional") is not True
    }
    return (
        *(Dependency(name, wanted) for name, wanted in required.items()),
        *(Dependency(name, wanted, "optional") for name, wanted in optional.items()),
        *(Dependency(name, wanted, "peer") for name, wanted in peers.items()),
    )


def _packaged(contents: ArchiveContents) -> Iterator[tuple[str, Mapping[str, Any]]]:
    """Every copy that lands at the package.json of the package, in the order of the archive.

    One that cannot be read is left out here: it makes the scan incomplete by itself.
    """
    place = f"{contents.root}/package.json".casefold()
    for entry in contents.files:
        if entry.kind != "file" or entry.text is None or "/" not in entry.path:
            continue
        if installed_path(contents.root, entry.path).casefold() != place:
            continue
        try:
            document = parse_json(entry.text)
        except ValueError:
            continue
        if isinstance(document, dict):
            yield entry.path, document


def _translate(
    document: Mapping[str, Any], source: str, builds: bool, folders: Collection[str] = ()
) -> Manifest:
    name, version = document.get("name"), document.get("version")
    return Manifest(
        source=source,
        name=name if isinstance(name, str) else None,
        version=published_form(version) if isinstance(version, str) else None,
        dependencies=dependencies_of(document),
        install_scripts=_install_scripts(document, builds),
        commands=_commands(document, folders),
        settings={
            name: value
            for name, value in _object(document.get("config")).items()
            if isinstance(value, str)
        },
        brings_lockfile=bool(document.get("_hasShrinkwrap")),
    )


def _object(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, dict) else {}


def _table_of(value: Any) -> dict[str, str]:
    """A table of dependencies. What is not a text is dropped, as npm does."""
    if isinstance(value, str):
        value = _SEPARATORS_RE.split(value.strip())
    if isinstance(value, list):
        listed = [_LISTED_RE.fullmatch(item.strip()) for item in value if isinstance(item, str)]
        value = {
            match[1]: (match[2] or "").removeprefix("@").strip()
            for match in listed
            if match and match[1]
        }
    return {
        name: _one_spelling(wanted)
        for name, wanted in _object(value).items()
        if isinstance(wanted, str)
    }


def _one_spelling(wanted: str) -> str:
    wanted = wanted.strip()
    if match := _SHORT_RE.fullmatch(wanted):
        return _repository(match[1] or "github", match[2], match[3])
    for hosted in _HOSTED_RES:
        if match := hosted.fullmatch(wanted):
            return _repository(match[1], match[2], f"#{match[3]}" if match[3] else match[4])
    return without_password(wanted)


def _repository(host: str, path: str, commit: str | None) -> str:
    commit = "" if commit in (None, "#") else commit
    return f"{host.lower()}:{path.removesuffix('.git')}{commit}"


def _has_gyp_file(contents: ArchiveContents) -> bool:
    # Upper and lower case are the same to Windows and macOS.
    return any(
        entry.kind == "file" and entry.path.count("/") == 1 and entry.path.lower().endswith(".gyp")
        for entry in contents.files
    )


def _build_was_left_out(
    entry: Mapping[str, Any], contents: ArchiveContents, manifests: Iterable[Manifest]
) -> bool:
    """Whether npm added an install script to the entry for a ``*.gyp`` that is not in the package.

    npm adds the script before it leaves files out, as for fsevents. It has nothing to build then.
    That does not hold if the package has something with the name of the program that it starts.
    """
    listed, *packaged = manifests
    if entry.get("gypfile") is not True or _has_gyp_file(contents):
        return False
    scripts = [manifest.install_scripts or {} for manifest in (listed, *packaged)]
    if scripts[0].get("install") != NODE_GYP_REBUILD or any("preinstall" in s for s in scripts):
        return False
    program = NODE_GYP_REBUILD.partition(" ")[0]
    return not (
        any("install" in s for s in scripts[1:])
        or any(program in (manifest.commands or {}) for manifest in (listed, *packaged))
        or any(program in posixpath.basename(f.path).lower() for f in contents.files)
    )


def _install_scripts(document: Mapping[str, Any], builds: bool) -> dict[str, str]:
    scripts = {
        event: _LOCAL_COMMAND_RE.sub("", script)
        for event, script in install_hooks(document).items()
    }
    builds = builds and document.get("gypfile") is not False
    if builds and "install" not in scripts and "preinstall" not in scripts:
        scripts["install"] = NODE_GYP_REBUILD
    return scripts


def _named_commands(document: Mapping[str, Any]) -> dict[str, str]:
    commands, name = document.get("bin"), document.get("name")
    if isinstance(commands, str):
        commands = {name: commands} if isinstance(name, str) else {}
    elif isinstance(commands, list):
        commands = {item: item for item in commands if isinstance(item, str)}
    found = {
        posixpath.basename(_inside(name)): _inside(target)
        for name, target in _object(commands).items()
        if isinstance(target, str)
    }
    return {name: target for name, target in found.items() if name and target}


def _command_folder(document: Mapping[str, Any]) -> str | None:
    """The folder of which every file is a command. It only counts if no command is named."""
    folder = _object(document.get("directories")).get("bin")
    if not isinstance(folder, str) or _named_commands(document):
        return None
    return _inside(folder) or None


def _commands(document: Mapping[str, Any], folders: Collection[str]) -> dict[str, str]:
    """``folders`` are those that the package itself names for its commands.

    npm lists the files in them when it publishes, before it leaves some files out of the package.
    So the folder stands for them here.
    """
    if folder := _command_folder(document):
        return {f"{folder}/*": folder}
    commands = {}
    for name, target in _named_commands(document).items():
        folder = _folder_of(target, folders) if posixpath.basename(target) == name else None
        commands[f"{folder}/*" if folder else name] = folder or target
    return commands


def _folder_of(target: str, folders: Collection[str]) -> str | None:
    return next((folder for folder in folders if target.startswith(f"{folder}/")), None)


def _inside(path: str) -> str:
    """A path as npm makes it safe: it cannot leave the folder of the package."""
    return posixpath.normpath("/" + re.sub(r"[\\:]", "/", path)).lstrip("/")
