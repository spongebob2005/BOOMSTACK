"""Harmless Python packages, handmade: a project named "demo" with one line of code."""

from __future__ import annotations

from packaging.tags import Tag

from boomstack.ecosystems.pypi.target import PythonTarget

from .build_fixtures import Member, make_tgz
from .zip_builder import ZipMember, make_zip

TARGET = PythonTarget.of("CPython 3.12.2 on win-amd64", (3, 12, 2), [Tag("py3", "none", "any")])
METADATA = "Metadata-Version: 2.1\nName: demo\nVersion: 1.0\n"


def wheel(metadata: str = METADATA) -> bytes:
    return make_zip(
        [
            ZipMember("demo.py", b"ANSWER = 42\n"),
            ZipMember("demo-1.0.dist-info/METADATA", metadata.encode()),
            ZipMember("demo-1.0.dist-info/WHEEL", b"Wheel-Version: 1.0\n"),
        ]
    )


def sdist(metadata: str | None = METADATA) -> bytes:
    members = [Member("demo-1.0/setup.py", b"SETUP = 1\n")]
    if metadata is not None:
        members.append(Member("demo-1.0/PKG-INFO", metadata.encode()))
    return make_tgz(members)


WHEEL_NAME = "demo-1.0-py3-none-any.whl"
SDIST_NAME = "demo-1.0.tar.gz"
WHEEL = wheel()
SDIST = sdist()


def file_url(name: str) -> str:
    """Where ``serve_pypi`` serves a file."""
    return f"https://files.pythonhosted.org/packages/{name}"
