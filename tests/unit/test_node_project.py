"""Files of a project that are not what they should be."""

import os

import pytest

from boomstack.installers.node_project import (
    MAX_MANIFEST_BYTES,
    installed_package,
    other_manifests,
    read_file,
)
from tests.fixtures.npm_registry import write_project

needs_pipes = pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="there are no named pipes")


@pytest.fixture
def project(tmp_path):
    write_project(tmp_path / "parts" / "one", {"name": "one", "version": "1.0.0"})
    return write_project(tmp_path, {"name": "app"})


def manifests(project):
    return {path.parent.name for path in other_manifests(project)}


def test_a_manifest_that_is_a_folder_or_missing_is_passed_over(project):
    (project / "parts" / "two" / "package.json").mkdir(parents=True)
    assert manifests(project) == {"one"}
    assert installed_package(project, "parts/one") == ("one", "1.0.0")
    for place in ("parts/two", "parts/three"):
        assert installed_package(project, place) is None


def test_a_manifest_that_leads_nowhere_is_passed_over(project):
    (project / "parts" / "two").mkdir()
    try:
        (project / "parts" / "two" / "package.json").symlink_to("gone")
    except OSError:
        pytest.skip("symbolic links need a permission here")
    assert manifests(project) == {"one"}


@needs_pipes
def test_a_pipe_is_never_opened(project):
    """That would wait for somebody to write into it, without an end."""
    (project / "parts" / "two").mkdir()
    pipe = project / "parts" / "two" / "package.json"
    os.mkfifo(pipe)
    with pytest.raises(FileNotFoundError):
        read_file(pipe, MAX_MANIFEST_BYTES)
    assert manifests(project) == {"one"}
    assert installed_package(project, "parts/two") is None
