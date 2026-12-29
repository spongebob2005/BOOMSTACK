"""Files of a project that are not what they should be."""

import os

import pytest

from boomstack.installers.gate import InstallError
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


def test_a_manifest_that_leads_out_of_the_project_is_refused(project, tmp_path_factory):
    """The plan would have dependencies that the project does not name itself."""
    outside = tmp_path_factory.mktemp("outside") / "package.json"
    outside.write_text('{"name": "outside"}')
    (project / "parts" / "two").mkdir()
    link = project / "parts" / "two" / "package.json"
    try:
        link.symlink_to(project / "parts" / "one" / "package.json")
    except OSError:
        pytest.skip("symbolic links need a permission here")
    assert manifests(project) == {"one", "two"}
    link.unlink()
    link.symlink_to(outside)
    with pytest.raises(InstallError, match="parts/two/package.json is a link") as caught:
        manifests(project)
    assert caught.value.kind == "usage"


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
