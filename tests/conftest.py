"""Shared test helpers. Nothing in the test suite uses the network, OSV included."""

from __future__ import annotations

import hashlib
import io
import json
import re
import tarfile
import zipfile
from urllib.parse import quote

import pytest
from hypothesis import HealthCheck, settings

from boomstack.acquisition.fetch import NotFound, ResponseTooLarge
from boomstack.acquisition.integrity import compute_sri
from boomstack.advisories import AdvisoryResult
from boomstack.config import load_config
from boomstack.deadline import Deadline
from boomstack.models import PackageIdentity

# Property tests check what the code answers. Hypothesis also times them, and on a busy machine
# that alone would fail a correct test.
settings.register_profile("untimed", deadline=None, suppress_health_check=[HealthCheck.too_slow])
settings.load_profile("untimed")

REGISTRY = "https://registry.npmjs.org"


class FakeFetcher:
    """Serves canned bodies by URL; records every request."""

    def __init__(self, responses: dict[str, bytes | Exception] | None = None) -> None:
        self.responses = dict(responses or {})
        self.requests: list[str] = []

    def get(self, url: str, *, accept: str, max_bytes: int) -> bytes:
        self.requests.append(url)
        body = self.responses.get(url)
        if body is None:
            raise NotFound("HTTP 404")
        if isinstance(body, Exception):
            raise body
        return body


class StaticAdvisories:
    """A known-malicious lookup with one fixed answer; records every lookup."""

    def __init__(self, result: AdvisoryResult | None = None) -> None:
        self.result = result or AdvisoryResult("ok")
        self.lookups: list[PackageIdentity] = []

    def lookup(self, identity: PackageIdentity) -> AdvisoryResult:
        self.lookups.append(identity)
        return self.result


class ExpiresAfter(Deadline):
    """A deadline that passes at a given check, whatever the machine's speed."""

    def __init__(self, checks: int) -> None:
        super().__init__(3600)
        self._allowed = checks
        self.checked = 0

    def check(self) -> None:
        self.checked += 1
        if self.checked > self._allowed:
            self._end = self._clock()
        super().check()


# What an installer goes by, or a reader of the registry's website sees.
_COPIED_ON_PUBLISH = (
    "dependencies",
    "optionalDependencies",
    "peerDependencies",
    "peerDependenciesMeta",
    "scripts",
    "bin",
    "directories",
    "gypfile",
    "config",
)


def _published_fields(data: bytes) -> dict:
    """What npm copies from the package.json in ``data`` to the registry, if it can be read."""
    try:
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            document = json.load(archive.extractfile("package/package.json"))
    except (tarfile.TarError, OSError, EOFError, KeyError, ValueError):
        return {}
    return {key: document[key] for key in _COPIED_ON_PUBLISH if key in document}


def packument(name: str, tarballs: dict[str, bytes], latest: str | None = None) -> dict:
    """A minimal full packument whose versions point at the given tarball bytes."""
    versions = {}
    for version, data in tarballs.items():
        versions[version] = {
            **_published_fields(data),
            "name": name,
            "version": version,
            "dist": {
                "tarball": f"{REGISTRY}/{name}/-/{name.split('/')[-1]}-{version}.tgz",
                "integrity": compute_sri(data),
            },
        }
    return {
        "name": name,
        "dist-tags": {"latest": latest or next(reversed(tarballs))},
        "versions": versions,
    }


def serve(name: str, tarballs: dict[str, bytes], **kwargs) -> FakeFetcher:
    """A fetcher that serves a packument and its tarballs."""
    doc = packument(name, tarballs, **kwargs)
    responses: dict[str, bytes | Exception] = {
        f"{REGISTRY}/{name.replace('/', '%2F')}": json.dumps(doc).encode()
    }
    for version, data in tarballs.items():
        responses[doc["versions"][version]["dist"]["tarball"]] = data
    return FakeFetcher(responses)


def serve_too_large(name: str, tarballs: dict[str, bytes], **kwargs) -> FakeFetcher:
    """Like ``serve``, but only the documents of single versions are small enough to be read."""
    fetcher = serve(name, tarballs, **kwargs)
    url = f"{REGISTRY}/{name.replace('/', '%2F')}"
    doc = json.loads(fetcher.responses[url])
    fetcher.responses[url] = ResponseTooLarge("too big")
    for version, entry in doc["versions"].items():
        fetcher.responses[f"{url}/{version}"] = json.dumps(entry).encode()
    for tag, version in doc["dist-tags"].items():
        fetcher.responses[f"{url}/{tag}"] = fetcher.responses[f"{url}/{version}"]
    return fetcher


def simple_index(name: str, files: dict[str, dict]) -> dict:
    """A project page of PyPI's Simple API; the values override fields of a file's entry."""
    return {
        "meta": {"api-version": "1.4"},
        "name": name,
        "project-status": {"status": "active"},
        "files": [
            {
                "filename": filename,
                "url": f"https://files.pythonhosted.org/packages/{quote(filename)}",
                "hashes": {"sha256": "0" * 64},
                "requires-python": None,
                "size": 1000,
                "upload-time": "2026-05-14T19:25:27.735762Z",
                "yanked": False,
                **fields,
            }
            for filename, fields in files.items()
        ],
    }


def _metadata_of(data: bytes) -> bytes | None:
    """What PyPI takes out of a wheel and offers as a file of its own."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            found = [n for n in archive.namelist() if re.fullmatch(r"[^/]+\.dist-info/METADATA", n)]
            return archive.read(found[-1]) if found else None
    except (zipfile.BadZipFile, NotImplementedError, RuntimeError, OSError, EOFError):
        return None


def serve_pypi(
    name: str, files: dict[str, bytes], each: dict[str, dict] | None = None, **fields
) -> FakeFetcher:
    """A fetcher that serves a project page and its files.

    ``fields`` override every entry, and ``each`` those of one file.
    """
    separate = {filename: _metadata_of(data) for filename, data in files.items()}
    listed = {
        filename: {
            "hashes": {"sha256": hashlib.sha256(data).hexdigest()},
            "core-metadata": separate[filename] is not None
            and {"sha256": hashlib.sha256(separate[filename]).hexdigest()},
            **fields,
            **(each or {}).get(filename, {}),
        }
        for filename, data in files.items()
    }
    page = simple_index(name, listed)
    responses: dict[str, bytes | Exception] = {
        f"https://pypi.org/simple/{name}/": json.dumps(page).encode()
    }
    for entry in page["files"]:
        responses[entry["url"]] = files[entry["filename"]]
        if separate[entry["filename"]] is not None:
            responses[f"{entry['url']}.metadata"] = separate[entry["filename"]]
    return FakeFetcher(responses)


@pytest.fixture
def config():
    return load_config()


@pytest.fixture(autouse=True)
def no_osv(monkeypatch):
    """Scans in tests never ask OSV: they see a lookup with no advisories unless given their own."""
    monkeypatch.setattr(
        "boomstack.scan.default_advisories",
        lambda config, deadline: StaticAdvisories() if config.advisories.enabled else None,
    )


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """What a test replaces is not replaced in the processes it starts. This reaches them too."""
    nobody_listens = "http://127.0.0.1:9"
    monkeypatch.setenv("HTTPS_PROXY", nobody_listens)
    monkeypatch.setenv("https_proxy", nobody_listens)


@pytest.fixture(autouse=True)
def plugin_folder(tmp_path, monkeypatch):
    """No test sees the plugins that whoever runs it has added, or adds one to them."""
    path = tmp_path / "added-plugins"
    monkeypatch.setattr("boomstack.plugins.store.default_folder", lambda: path)
    return path


@pytest.fixture(autouse=True)
def audit_log(tmp_path, monkeypatch):
    """Every test writes audit events to its own folder, never to the real home directory."""
    path = tmp_path / "audit" / "events.log"
    monkeypatch.setattr("boomstack.audit.default_log_path", lambda: path)
    return path
