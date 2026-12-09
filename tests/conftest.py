"""Shared test helpers. Nothing in the test suite uses the network."""

from __future__ import annotations

import json

import pytest

from boomstack.acquisition.fetch import NotFound
from boomstack.acquisition.integrity import compute_sri
from boomstack.config import load_config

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


def packument(name: str, tarballs: dict[str, bytes], latest: str | None = None) -> dict:
    """A minimal full packument whose versions point at the given tarball bytes."""
    versions = {}
    for version, data in tarballs.items():
        versions[version] = {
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


@pytest.fixture
def config():
    return load_config()


@pytest.fixture(autouse=True)
def audit_log(tmp_path, monkeypatch):
    """Every test writes audit events to its own folder, never to the real home directory."""
    path = tmp_path / "audit" / "events.log"
    monkeypatch.setattr("boomstack.audit.default_log_path", lambda: path)
    return path
