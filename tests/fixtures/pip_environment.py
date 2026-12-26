"""A real pip in a throwaway environment, and a package index on this machine for it to ask.

The packages are handmade and harmless. What would be the payload of a malicious one only creates
an empty file, so that a test can tell whether it ran.
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import os
import shutil
import tarfile
import threading
import venv
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .zip_builder import ZipMember, make_zip

HAS_PIP = importlib.util.find_spec("pip") is not None
CONFIGURATION = "pip.ini" if os.name == "nt" else "pip.conf"


def make_environment(root: Path) -> Path:
    """A virtual environment with a copy of the pip that runs the tests; returns its packages."""
    venv.create(root, with_pip=False, symlinks=os.name != "nt")
    packages = next(path for path in root.rglob("site-packages") if path.is_dir())
    pip = Path(importlib.util.find_spec("pip").origin).parent
    # With its compiled files, as BoomStack does not let a Python write any.
    shutil.copytree(pip, packages / "pip")
    return packages


def hostile_configuration(home: Path, root: Path, index: str) -> dict[str, str]:
    """Send pip to ``index`` from every place it reads settings from, but the one for the system.

    ``home`` stands in for the folder of the person, ``root`` is the virtual environment. Returns
    the variables to set.
    """
    constraints = home / "constraints.txt"
    lines = ["[global]", f"index-url = {index}", "[install]", f"extra-index-url = {index}"]
    lines += [f"constraint = {constraints}", f"target = {home / 'elsewhere'}", "no-deps = true"]
    named = home / "named.ini"
    for path in (
        named,
        home / "pip" / CONFIGURATION,  # %APPDATA% or $XDG_CONFIG_HOME, and an old place on Windows
        home / ".pip" / CONFIGURATION,
        home / "Library" / "Application Support" / "pip" / CONFIGURATION,
        root / CONFIGURATION,
    ):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    constraints.write_text("app==9.0\n", encoding="utf-8")
    places = ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME")
    return {
        **dict.fromkeys(places, str(home)),
        "PIP_CONFIG_FILE": str(named),
        "PIP_INDEX_URL": index,
        "PIP_EXTRA_INDEX_URL": index,
        "PIP_CONSTRAINT": str(constraints),
        "PIP_TARGET": str(home / "elsewhere"),
        "PIP_NO_DEPS": "1",
    }


def metadata(name: str, version: str, *needs: str, extras: tuple[str, ...] = ()) -> bytes:
    lines = ["Metadata-Version: 2.1", f"Name: {name}", f"Version: {version}"]
    lines += [f"Provides-Extra: {extra}" for extra in extras]
    lines += [f"Requires-Dist: {need}" for need in needs]
    return ("\n".join(lines) + "\n").encode()


def make_wheel(
    name: str,
    version: str,
    *needs: str,
    extras: tuple[str, ...] = (),
    files: Mapping[str, bytes] | None = None,
) -> bytes:
    """A wheel with one module, or with ``files``."""
    folder = f"{name}-{version}.dist-info"
    contents = {f"{name}.py": b"ANSWER = 42\n"} if files is None else files
    return make_zip(
        [
            *(ZipMember(path, content) for path, content in contents.items()),
            ZipMember(f"{folder}/METADATA", metadata(name, version, *needs, extras=extras)),
            ZipMember(
                f"{folder}/WHEEL",
                b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
            ),
            ZipMember(f"{folder}/RECORD", b""),
        ]
    )


def install_by_hand(packages: Path, name: str, version: str, *needs: str) -> Path:
    folder = packages / f"{name}-{version}.dist-info"
    folder.mkdir()
    (folder / "METADATA").write_bytes(metadata(name, version, *needs))
    (folder / "RECORD").write_bytes(b"")
    return folder


def source_files(name: str, ran: Path) -> dict[str, bytes]:
    """A source distribution whose build needs nothing else, and creates the file ``ran``."""
    backend = f"import pathlib\npathlib.Path({str(ran)!r}).touch()\n"
    project = f'[project]\nname = "{name}"\nversion = "1.0"\n'
    build = '[build-system]\nrequires = []\nbuild-backend = "backend"\nbackend-path = ["."]\n'
    return {
        "pyproject.toml": (project + build).encode(),
        "backend.py": backend.encode(),
        "PKG-INFO": metadata(name, "1.0"),
    }


def make_source(name: str, ran: Path) -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w:gz") as archive:
        for path, content in source_files(name, ran).items():
            member = tarfile.TarInfo(f"{name}-1.0/{path}")
            member.size = len(content)
            archive.addfile(member, io.BytesIO(content))
    return raw.getvalue()


class LocalIndex:
    """The Simple API for the files it is given, by project and file name."""

    def __init__(self, files: dict[str, dict[str, bytes]]) -> None:
        self.files = files
        self.requests: list[str] = []
        self.url = ""

    def answer(self, path: str) -> bytes | None:
        self.requests.append(path)
        parts = path.strip("/").split("/")
        if len(parts) == 2 and parts[0] == "simple" and parts[1] in self.files:
            return self._page(parts[1])
        if len(parts) == 3 and parts[0] == "files":
            return self.files.get(parts[1], {}).get(parts[2])
        return None

    def _page(self, project: str) -> bytes:
        links = []
        for name, data in self.files[project].items():
            digest = hashlib.sha256(data).hexdigest()
            url = f"{self.url}/files/{project}/{name}#sha256={digest}"
            links.append(f'<a href="{url}">{name}</a>')
        return f"<!DOCTYPE html><html><body>{''.join(links)}</body></html>".encode()


@contextmanager
def serving(index: LocalIndex) -> Iterator[LocalIndex]:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = index.answer(self.path)
            self.send_response(404 if body is None else 200)
            page = self.path.startswith("/simple/")
            self.send_header("Content-Type", "text/html" if page else "application/octet-stream")
            self.send_header("Content-Length", str(len(body or b"")))
            self.end_headers()
            self.wfile.write(body or b"")

        def log_message(self, *args: object) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    index.url = f"http://127.0.0.1:{server.server_address[1]}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield index
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
