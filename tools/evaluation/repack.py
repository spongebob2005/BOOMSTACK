"""Turn a download back into the kind of archive that the scanner reads, in memory only.

The dataset holds the unpacked files of a malicious package in an encrypted zip archive, next to a
file with registry metadata. Here the files are packed again as npm or PyPI publish them. Harmless
packages are taken apart and packed in the same way, so that the packing cannot tell them apart.
"""

from __future__ import annotations

import io
import re
import tarfile
import zipfile
from pathlib import PurePosixPath
from typing import Any, Literal

PASSWORD = b"infected"  # noqa: S105 - published with the dataset, to keep the files inert
MAX_UNPACKED = 200 * 1024 * 1024

Kind = Literal["npm", "wheel", "sdist"]
Files = dict[str, bytes]

_METADATA_RE = re.compile(r"package_info-[^/]*\.json")
_FILE_NAMES = {"npm": "package.tgz", "wheel": "package-1-py3-none-any.whl", "sdist": "p-1.tar.gz"}


class Unusable(Exception):
    """The download does not hold one published package."""


def _read_zip(data: bytes, password: bytes | None = None) -> Files:
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        members = [m for m in archive.infolist() if not m.is_dir()]
        if sum(m.file_size for m in members) > MAX_UNPACKED:
            raise Unusable("too large when unpacked")
        return {m.filename: archive.read(m, password) for m in members}


def _read_tar(data: bytes) -> Files:
    files: Files = {}
    total = 0
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        for member in archive:
            if member.isfile():
                total += member.size
                if total > MAX_UNPACKED:
                    raise Unusable("too large when unpacked")
                files[member.name.removeprefix("./")] = archive.extractfile(member).read()
    return files


def _below(files: Files, folder: str) -> Files:
    prefix = f"{folder}/" if folder not in ("", ".") else ""
    return {path[len(prefix) :]: data for path, data in files.items() if path.startswith(prefix)}


def _flattened(files: Files) -> Files:
    """Undo how some samples were unpacked: "main.py" became a folder with "main.py" in it."""
    siblings: dict[str, int] = {}
    for path in files:
        siblings[str(PurePosixPath(path).parent)] = (
            siblings.get(str(PurePosixPath(path).parent), 0) + 1
        )

    def flat(path: str) -> str:
        parts = PurePosixPath(path).parts
        doubled = len(parts) > 1 and parts[-1] == parts[-2]
        looks_like_a_file = "." in parts[-1] or parts[-1].isupper()
        if doubled and looks_like_a_file and siblings[str(PurePosixPath(path).parent)] == 1:
            return "/".join(parts[:-1])
        return path

    return {flat(path): data for path, data in files.items()}


def _shallowest(files: Files, matches: re.Pattern[str]) -> str | None:
    found = [path for path in files if matches.search(path)]
    return min(found, key=lambda p: (p.count("/"), p), default=None)


def _is_wheel_like(path: str | None) -> bool:
    return path is not None and ".dist-info/" in path


def package_files(row: dict[str, Any], data: bytes) -> tuple[Kind, Files]:
    """The files of the package, with paths as in the published archive but without its root."""
    if row["label"] == "harmless":
        if row["ecosystem"] == "npm":
            # npm drops the first folder, whatever it is called.
            files = {p.partition("/")[2]: d for p, d in _read_tar(data).items() if "/" in p}
            return "npm", files
        if row["url"].endswith(".whl"):
            return "wheel", _read_zip(data)
        files = _read_tar(data)
        roots = {path.partition("/")[0] for path in files}
        return "sdist", _below(files, roots.pop() if len(roots) == 1 else "")

    files = _read_zip(data, PASSWORD)
    files = {p: d for p, d in files.items() if not _METADATA_RE.fullmatch(PurePosixPath(p).name)}
    if row["ecosystem"] == "npm":
        manifest = _shallowest(files, re.compile(r"(^|/)package/package\.json$"))
        manifest = manifest or _shallowest(files, re.compile(r"(^|/)package\.json$"))
        if manifest is None:
            raise Unusable("no package.json")
        return "npm", _below(files, str(PurePosixPath(manifest).parent))
    files = _flattened(files)
    wheel = _shallowest(files, re.compile(r"\.dist-info/METADATA$"))
    source = _shallowest(files, re.compile(r"(^|/)PKG-INFO$"))
    if wheel and (source is None or wheel.count("/") <= source.count("/") + 1):
        return "wheel", _below(files, str(PurePosixPath(wheel).parent.parent))
    if source is None:
        raise Unusable("not a published archive")
    return "sdist", _below(files, str(PurePosixPath(source).parent))


def pack(kind: Kind, files: Files) -> tuple[str, bytes]:
    """The name and the bytes of an archive with these files."""
    buffer = io.BytesIO()
    if kind == "wheel":
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
            for path, data in files.items():
                archive.writestr(path, data)
    else:
        root = "package" if kind == "npm" else "p-1"
        with tarfile.open(fileobj=buffer, mode="w:gz", compresslevel=6) as archive:
            for path, data in files.items():
                member = tarfile.TarInfo(f"{root}/{path}")
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))
    return _FILE_NAMES[kind], buffer.getvalue()
