"""What PyPI's entry for a file and the metadata in the file say, in the same terms."""

import hashlib
import time

import pytest

from boomstack.acquisition.pypi import acquire_local_pypi, acquire_pypi
from boomstack.deadline import OutOfTime
from boomstack.ecosystems.pypi.manifest import dependencies_of
from boomstack.ecosystems.pypi.spec import parse_spec
from boomstack.models import Dependency
from tests.conftest import ExpiresAfter, serve_pypi
from tests.fixtures.python_packages import (
    METADATA,
    SDIST,
    SDIST_NAME,
    TARGET,
    WHEEL,
    WHEEL_NAME,
    sdist,
    wheel,
)


def digest(metadata: str) -> str:
    return hashlib.sha256(metadata.encode()).hexdigest()


def manifests_of(config, name, data):
    fetcher = serve_pypi("demo", {name: data})
    return acquire_pypi(parse_spec("demo"), config, fetcher, TARGET).manifests


@pytest.mark.parametrize(
    ("requirement", "expected"),
    [
        ("Foo.Bar >=1, <2", Dependency("foo-bar", "<2,>=1")),
        ("foo", Dependency("foo", "")),
        ("foo (>=1)", Dependency("foo", ">=1")),
        ("foo[x]>=1", Dependency("foo", ">=1")),
        ("foo; python_version < '3.9'", Dependency("foo", "")),
        ("foo; extra == 'test'", Dependency("foo", "", "extra")),
        ("foo; python_version < '3.9' and extra == 'a'", Dependency("foo", "", "extra")),
        (
            "foo; (os_name == 'a' or 'b' > os_name) and 'x' == extra",
            Dependency("foo", "", "extra"),
        ),
        ("foo @ https://192.0.2.1/foo.whl", Dependency("foo", "https://192.0.2.1/foo.whl")),
    ],
)
def test_a_requirement_is_translated(requirement, expected):
    assert dependencies_of([requirement]) == (expected,)


@pytest.mark.parametrize(
    "marker",
    [
        "sys_platform != 'extra'",
        "os_name == 'posix' or extra == 'x'",
        "extra != 'x'",
        "extra == ''",
        "(extra == 'x' or python_version > '3') and os_name != 'extra'",
        "'x' in extras",
    ],
)
def test_naming_an_extra_does_not_make_a_requirement_optional(marker):
    """pip installs these on some systems at least, without being asked for an extra."""
    assert dependencies_of([f"foo; {marker}"]) == (Dependency("foo", ""),)


@pytest.mark.parametrize("requirement", ["foo >", "", "!", "foo bar", "é", "foo>=1 ; nonsense"])
def test_a_requirement_that_pip_refuses_does_not_vanish(requirement):
    assert dependencies_of([requirement]) == (Dependency(requirement.strip(), ""),)


def test_a_very_long_requirement_is_kept_but_not_read():
    # The time limit cannot be checked while one is read, and this could be as long as a file.
    long = "foo" + ",".join([">=1"] * 100_000)
    assert dependencies_of([long]) == (Dependency(long[:5000], ""),)
    assert dependencies_of([long[:4998]]) == (Dependency("foo", ">=1"),)


def test_repeated_requirements_are_read_once():
    started = time.perf_counter()
    assert dependencies_of(["foo>=1,<2"] * 1_000_000) == (Dependency("foo", "<2,>=1"),)
    assert time.perf_counter() - started < 10  # a fraction of a second


def test_the_time_limit_covers_the_requirements():
    with pytest.raises(OutOfTime):
        dependencies_of([f"foo{n}" for n in range(10)], ExpiresAfter(5))


def test_a_wheel_from_the_index(config):
    metadata = METADATA + "Requires-Dist: Foo>=1\n"
    manifests = manifests_of(config, WHEEL_NAME, wheel(metadata))
    listed, (folder, packaged) = manifests.listed, manifests.packaged
    assert listed.source == f"files[{WHEEL_NAME}]"
    assert (listed.name, listed.version, listed.sha256) == ("demo", "1", digest(metadata))
    # PyPI does not say more than that, which is not the same as saying that there is nothing.
    assert (listed.dependencies, listed.install_scripts, listed.commands) == (None, None, None)
    assert (folder.source, folder.name, folder.version) == ("demo-1.0.dist-info", "demo", "1")
    assert packaged.source == "demo-1.0.dist-info/METADATA"
    assert packaged.dependencies == (Dependency("foo", ">=1"),)
    assert packaged.sha256 == listed.sha256


def test_a_source_distribution_has_no_separate_metadata(config):
    manifests = manifests_of(config, SDIST_NAME, SDIST)
    assert manifests.listed.sha256 is None
    (packaged,) = manifests.packaged
    assert (packaged.source, packaged.name, packaged.version) == ("demo-1.0/PKG-INFO", "demo", "1")


def test_a_local_file_has_no_entry(config, tmp_path):
    path = tmp_path / WHEEL_NAME
    path.write_bytes(WHEEL)
    manifests = acquire_local_pypi(path, config).manifests
    assert manifests.listed is None
    assert len(manifests.packaged) == 2


def test_a_file_without_metadata_has_no_manifest(config, tmp_path):
    path = tmp_path / SDIST_NAME
    path.write_bytes(sdist(None))
    result = acquire_local_pypi(path, config)
    assert result.manifests.packaged == ()
    assert not result.complete
