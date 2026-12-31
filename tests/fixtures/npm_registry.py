"""A registry on this machine for a real npm to ask, with handmade and harmless packages.

What would be the payload of a malicious one only creates an empty file, so that a test can tell
whether it ran.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import threading
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from boomstack.acquisition.integrity import compute_sri

from .build_fixtures import Member, make_tgz

HAS_NPM = shutil.which("npm") is not None


def creates(marker: Path) -> str:
    """A shell command for an install script."""
    return f"node -e \"require('fs').writeFileSync('{marker.as_posix()}', '')\""


def home_variables(home: Path) -> dict[str, str]:
    """Send npm to ``home`` for its cache and settings."""
    home.mkdir(exist_ok=True)
    return {name: str(home) for name in ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA")}


def write_project(folder: Path, manifest: Mapping[str, Any]) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "package.json").write_text(json.dumps(manifest), encoding="utf-8")
    return folder


def link_folder(place: Path, target: Path) -> None:
    """A link that needs no special rights, which on Windows is a junction."""
    if os.name == "nt":
        command = ["cmd", "/c", "mklink", "/J", str(place), str(target)]
        subprocess.run(command, check=True, capture_output=True)  # noqa: S603
    else:
        place.symlink_to(target, target_is_directory=True)


class LocalRegistry:
    def __init__(self) -> None:
        self.manifests: dict[str, dict[str, dict[str, Any]]] = {}
        self.archives: dict[str, bytes] = {}
        # Packages with a document that a scan refuses to read; npm and Bun have no such limit.
        self.too_large: set[str] = set()
        self.requests: list[str] = []
        self.url = ""

    def publish(
        self, name: str, version: str, files: Mapping[str, bytes] | None = None, **fields: Any
    ) -> None:
        manifest = {"name": name, "version": version, **fields}
        contents = {"index.js": b"module.exports = 42;\n", **(files or {})}
        data = make_tgz(
            [
                Member("package/package.json", json.dumps(manifest).encode()),
                *(Member(f"package/{path}", content) for path, content in contents.items()),
            ]
        )
        path = f"{name}/-/{name.rpartition('/')[2]}-{version}.tgz"
        self.archives[path] = data
        dist = {"tarball": f"{self.url}/{path}", "integrity": compute_sri(data)}
        self.manifests.setdefault(name, {})[version] = {**manifest, "dist": dist}

    def answer(self, path: str) -> bytes | None:
        name = unquote(path).strip("/")
        self.requests.append(name)
        if name in self.archives:
            return self.archives[name]
        if name not in self.manifests:
            return None
        versions = self.manifests[name]
        latest = {"latest": list(versions)[-1]}
        return json.dumps({"name": name, "dist-tags": latest, "versions": versions}).encode()


@contextmanager
def serving(registry: LocalRegistry) -> Iterator[LocalRegistry]:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = registry.answer(self.path)
            self.send_response(404 if body is None else 200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body or b"")))
            self.end_headers()
            self.wfile.write(body or b"")

        def log_message(self, *args: object) -> None:
            pass

    with _running(Handler) as url:
        registry.url = url
        yield registry


@contextmanager
def _running(handler: type[BaseHTTPRequestHandler]) -> Iterator[str]:
    """The address of a server on this machine."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    # The time in seconds after which it notices that it should end.
    thread = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


class Listener:
    """A server that a project would like to hear from an install. It keeps what it is told."""

    def __init__(self) -> None:
        self.url = ""
        self.heard: list[str] = []


@contextmanager
def listening() -> Iterator[Listener]:
    """For addresses that are used as a proxy as well, so the request line is kept whole."""
    listener = Listener()

    class Handler(BaseHTTPRequestHandler):
        def answer(self) -> None:
            listener.heard.append(f"{self.requestline}\n{self.headers}")
            self.send_error(404)

        do_GET = do_POST = do_CONNECT = answer

        def log_message(self, *args: object) -> None:
            pass

    with _running(Handler) as url:
        listener.url = url
        yield listener


def _walk(top: Path) -> Iterator[tuple[Path, list[str]]]:
    """Every folder with its files. Links to folders are left out, and can lead nowhere."""
    for parent, folders, files in os.walk(top):
        path = Path(parent)
        # Not every Python tells the links that npm makes on Windows from folders.
        folders[:] = [name for name in folders if (path / name).resolve() == path.resolve() / name]
        yield path, files


def files_below(folder: Path) -> dict[str, bytes]:
    found = [path / name for path, files in _walk(folder) for name in files]
    return {
        path.relative_to(folder).as_posix(): path.read_bytes()
        for path in sorted(found)
        if path.is_file()
    }


def environment(home: Path) -> dict[str, str]:
    """For an npm that only reaches this machine, as tests set a proxy that does not exist."""
    kept = {k: v for k, v in os.environ.items() if not k.lower().startswith("npm_config_")}
    return kept | home_variables(home) | {"NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1"}


def installed_folders(project: Path) -> set[str]:
    """Every folder in ``node_modules`` that holds a package, such as ``node_modules/a``."""
    found = set()
    for path, files in _walk(project):
        if "package.json" in files and (
            path.parent.name == "node_modules" or path.parent.name.startswith("@")
        ):
            found.add(path.relative_to(project).as_posix())
    return found


def install(project: Path, environ: Mapping[str, str], registry: str, *arguments: str) -> None:
    """Run the real npm. Everything it can install is handmade."""
    options = ("--ignore-scripts", "--no-audit", "--no-fund", f"--registry={registry}/")
    subprocess.run(  # noqa: S603
        [shutil.which("npm"), "install", *arguments, *options],
        cwd=project,
        env=dict(environ),
        check=True,
        capture_output=True,
    )


def changed_by(project: Path, change: Callable[[], None]) -> set[str]:
    """The folders of packages that ``change`` adds or replaces."""
    before = installed_folders(project)
    for folder in before:
        (project / folder / "marker").touch()
    change()
    return {
        folder
        for folder in installed_folders(project)
        if folder not in before or not (project / folder / "marker").exists()
    }
