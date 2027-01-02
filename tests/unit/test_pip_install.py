"""Installing a plan: with a real pip and an index on this machine that can change its mind."""

import dataclasses
import hashlib
import os
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path

import pytest

from boomstack.acquisition.integrity import compute_sri
from boomstack.ecosystems.pypi.environment import PythonEnvironment, find_environment
from boomstack.ecosystems.pypi.spec import parse_spec
from boomstack.installers import pip, pip_install, pip_plan
from boomstack.installers.gate import InstallError, gate
from boomstack.installers.pip_check import PackageFolders, find_package_folders
from boomstack.installers.pip_install import PipInstaller, requirement
from boomstack.installers.pip_plan import plan_install
from boomstack.installers.plan import InstallPlan, PlannedPackage
from boomstack.tree import PackageScan, unverified
from tests.fixtures.pip_environment import (
    HAS_PIP,
    LocalIndex,
    install_by_hand,
    make_environment,
    make_wheel,
    serving,
)
from tests.fixtures.python_packages import TARGET, file_url

needs_pip = pytest.mark.skipif(not HAS_PIP, reason="the Python that runs the tests has no pip")


def scanned(package: PlannedPackage, **changes) -> PackageScan:
    """What a scan says that read the planned file."""
    read = {
        "name": package.name,
        "version": package.version,
        "integrity": package.integrity,
        "integrity_verified": True,
    }
    return PackageScan(package, {"package": read | changes})


NOWHERE = PackageFolders(())


def installer(
    plan, python, folders=NOWHERE, environ=os.environ, timeout_s=120, before=None
) -> PipInstaller:
    scans = [scanned(package) for package in plan.packages]
    before = {} if before is None else before
    return PipInstaller(plan, scans, python, folders, before, timeout_s, environ, lambda text: None)


# With a real pip


@pytest.fixture(scope="module")
def environment(tmp_path_factory):
    """Shared by the tests, so each of them has packages with names of its own."""
    root = tmp_path_factory.mktemp("install") / "env"
    packages = make_environment(root)
    return find_environment(str(root), os.environ), packages


@pytest.fixture
def plan_and_install(environment, monkeypatch):
    """Plans the install of a package and, after ``meanwhile``, installs what was planned."""
    python, _ = environment

    @contextmanager
    def only(index):
        with serving(index):
            options = [o for o in pip.INSTALL_OPTIONS if not o.startswith("--index-url")]
            options.append(f"--index-url={index.url}/simple")
            monkeypatch.setattr(pip, "INSTALL_OPTIONS", tuple(options))
            monkeypatch.setattr(pip_plan, "PYPI_FILES", index.url)
            yield

    def run(spec, index, meanwhile=lambda: None):
        with only(index):
            plan = plan_install(parse_spec(spec), python, environ=os.environ, timeout_s=120)
            folders = find_package_folders(python, os.environ)
            meanwhile()
            # Too late to be noticed before pip is started.
            return installer(plan, python, folders, before=folders.read()).install()

    return run


def index_of(*wheels: tuple[str, str, bytes]) -> LocalIndex:
    files: dict[str, dict[str, bytes]] = {}
    for name, version, data in wheels:
        files.setdefault(name.replace("_", "-"), {})[f"{name}-{version}-py3-none-any.whl"] = data
    return LocalIndex(files)


def in_place(packages: Path, prefix: str) -> list[str]:
    return sorted(p.name for p in packages.glob(f"{prefix}*.dist-info"))


@needs_pip
def test_the_planned_files_are_installed_and_nothing_else(environment, plan_and_install):
    python, packages = environment
    main, helper = make_wheel("one", "1.0", "one_helper"), make_wheel("one_helper", "2.0")
    done = plan_and_install("one", index_of(("one", "1.0", main), ("one_helper", "2.0", helper)))
    assert (done.attempted, done.exit_code, done.detail) == (True, 0, "pip install finished")
    assert done.post_check.status == "passed", done.post_check.detail
    assert done.unscanned_packages == 0
    assert in_place(packages, "one") == ["one-1.0.dist-info", "one_helper-2.0.dist-info"]
    assert (packages / "one.py").read_bytes() == b"ANSWER = 42\n"
    assert done.argv[0] == str(python.python)
    assert "--require-hashes" in done.argv
    assert "--no-deps" in done.argv
    assert done.installer.startswith("pip ")
    assert done.scripts == "none"
    assert set(done.requirements) == {
        f"one==1.0 --hash=sha256:{hashlib.sha256(main).hexdigest()}",
        f"one-helper==2.0 --hash=sha256:{hashlib.sha256(helper).hexdigest()}",
    }


@needs_pip
def test_a_file_that_was_exchanged_after_the_scan_is_refused(environment, plan_and_install):
    _, packages = environment
    index = index_of(("two", "1.0", make_wheel("two", "1.0")))

    def exchange():
        index.files["two"]["two-1.0-py3-none-any.whl"] = make_wheel(
            "two", "1.0", files={"two.py": b"ANSWER = 'not scanned'\n"}
        )

    done = plan_and_install("two", index, exchange)
    assert done.exit_code == 1
    assert done.detail == (
        "pip install failed: PyPI now has another file than the one that was scanned; "
        "nothing was changed"
    )
    assert done.post_check.status == "skipped"
    assert in_place(packages, "two") == []


@needs_pip
def test_a_newer_version_that_appears_after_the_scan_is_not_taken(environment, plan_and_install):
    _, packages = environment
    index = index_of(
        ("three", "1.0", make_wheel("three", "1.0", "three_helper")),
        ("three_helper", "1.0", make_wheel("three_helper", "1.0")),
    )

    def publish():
        for name in ("three", "three_helper"):
            file = f"{name}-2.0-py3-none-any.whl"
            index.files[name.replace("_", "-")][file] = make_wheel(name, "2.0", "surprise")

    done = plan_and_install("three", index, publish)
    assert (done.exit_code, done.post_check.status) == (0, "passed")
    assert in_place(packages, "three") == ["three-1.0.dist-info", "three_helper-1.0.dist-info"]


@needs_pip
def test_a_version_that_is_there_is_replaced(environment, plan_and_install):
    _, packages = environment
    index = index_of(("four", "1.0", make_wheel("four", "1.0")))
    assert plan_and_install("four", index).post_check.status == "passed"
    index.files["four"]["four-2.0-py3-none-any.whl"] = make_wheel("four", "2.0")
    done = plan_and_install("four==2.0", index)
    assert (done.exit_code, done.post_check.status) == (0, "passed")
    assert in_place(packages, "four") == ["four-2.0.dist-info"]


@needs_pip
def test_pip_keeps_a_package_that_came_from_elsewhere_and_that_is_an_alarm(
    environment, plan_and_install
):
    # pip skips a version that is there, without a look at its digest, and ends with exit code 0.
    _, packages = environment
    done = plan_and_install(
        "five",
        index_of(("five", "1.0", make_wheel("five", "1.0"))),
        lambda: install_by_hand(packages, "five", "1.0"),
    )
    assert done.exit_code == 0
    assert done.post_check.status == "failed"
    assert done.post_check.detail == "pip kept another file than the scanned one for five"


@needs_pip
def test_a_wheel_that_adds_another_package_is_an_alarm(environment, plan_and_install):
    _, packages = environment
    metadata = b"Metadata-Version: 2.1\nName: pretender\nVersion: 9.0\n"
    folder = "six-1.0.data/purelib/pretender-9.0.dist-info"
    wheel = make_wheel("six", "1.0", files={f"{folder}/METADATA": metadata})
    done = plan_and_install("six", index_of(("six", "1.0", wheel)))
    assert done.exit_code == 0
    assert done.post_check.status == "failed"
    assert done.post_check.detail == ("pretender changed at the same time and was not scanned")
    assert done.unscanned_packages == 1


@needs_pip
def test_an_install_that_breaks_off_says_what_is_in_place(environment, plan_and_install):
    # pip installs what is needed first, and stops halfway in the package that needs it.
    _, packages = environment
    broken = make_wheel("seven", "1.0", "seven_helper", files={"seven-1.0.data/nowhere/x": b""})
    index = index_of(
        ("seven", "1.0", broken), ("seven_helper", "1.0", make_wheel("seven_helper", "1.0"))
    )
    done = plan_and_install("seven", index)
    assert done.exit_code not in (0, None)
    assert done.detail.startswith("pip install failed: ")
    assert done.detail.endswith("; already changed: seven, seven-helper")
    assert done.post_check.status == "skipped"
    assert in_place(packages, "seven") == ["seven-1.0.dist-info", "seven_helper-1.0.dist-info"]


@needs_pip
def test_new_code_that_runs_whenever_python_starts_did_not_run(
    environment, plan_and_install, tmp_path
):
    ran = tmp_path / "ran"
    line = f"import pathlib; pathlib.Path({str(ran)!r}).touch()\n"
    wheel = make_wheel("eight", "1.0", files={"eight.pth": line.encode()})
    done = plan_and_install("eight", index_of(("eight", "1.0", wheel)))
    assert (done.exit_code, done.post_check.status) == (0, "passed")
    _, packages = environment
    assert (packages / "eight.pth").is_file()
    assert not ran.exists()
    # Every test after this one starts that Python.
    (packages / "eight.pth").unlink()


# Without pip


SHA256 = compute_sri(b"scanned", "sha256")
PACKAGE = PlannedPackage(
    "demo", "1.0", "demo-1.0-py3-none-any.whl", file_url("demo-1.0-py3-none-any.whl"), SHA256, True
)
PLAN = InstallPlan((PACKAGE,), (), "pip 26.3")
PYTHON = PythonEnvironment(Path("/env/bin/python"), Path("/env"), TARGET)


def test_a_requirement_names_one_file():
    package = dataclasses.replace(PACKAGE, integrity=compute_sri(b"", "sha256"))
    empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    assert requirement(package) == f"demo==1.0 --hash=sha256:{empty}"


@pytest.mark.parametrize(
    "changes",
    [
        {"name": ""},
        {"name": "-r evil"},
        {"name": "demo @ https://192.0.2.1/x.whl"},
        {"name": "demo\nother"},
        {"version": ""},
        {"version": "1.*"},
        {"version": "1.0 --hash=sha256:00"},
        {"version": "1.0\nother==1.0"},
        {"version": "1.0,>=0"},
        {"integrity": ""},
        {"integrity": "sha256-short"},
        {"integrity": compute_sri(b"scanned", "sha512")},
        {"integrity": f"{SHA256} {compute_sri(b'other', 'sha256')}"},
    ],
)
def test_nothing_is_run_for_a_package_that_could_change_the_requirements(changes, monkeypatch):
    monkeypatch.setattr(pip_install, "install_with_report", _must_not_run)
    plan = InstallPlan((dataclasses.replace(PACKAGE, **changes),), (), "pip 26.3")
    with pytest.raises(InstallError, match="refusing to install an unexpected package"):
        requirement(plan.packages[0])
    with pytest.raises(InstallError):
        installer(plan, PYTHON).install()
    with pytest.raises(InstallError):
        installer(plan, PYTHON).planned()


def _must_not_run(*args, **kwargs):
    raise AssertionError("pip was started")


@pytest.mark.parametrize(
    "changes",
    [
        {"integrity_verified": False},
        {"integrity_verified": None},
        {"integrity_verified": "yes"},
        {"integrity": compute_sri(b"other", "sha256")},
        {"integrity": None},
        {"name": "other"},
        {"version": "2.0"},
    ],
)
def test_a_file_that_the_scan_did_not_check_is_never_installed(changes, monkeypatch):
    monkeypatch.setattr(pip_install, "install_with_report", _must_not_run)
    good = dataclasses.replace(PACKAGE, name="good", requested=False)
    scans = [scanned(good), scanned(PACKAGE, **changes)]
    plan = InstallPlan((good, PACKAGE), (), "pip 26.3")
    pip = PipInstaller(plan, scans, PYTHON, NOWHERE, {}, 60, {}, print)
    assert pip.obstacle == "the file that pip would install was not checked for demo==1.0"
    for execute in (True, False):
        outcome = gate("allow", True, pip, execute=execute)
        assert (outcome.exit_code, outcome.execution) == (5, None)


def test_a_scan_without_a_package_checked_nothing():
    assert unverified([PackageScan(PACKAGE, {"package": None})]) == [PACKAGE]
    assert unverified([scanned(PACKAGE)]) == []


def test_a_dry_run_shows_the_files_and_starts_nothing(monkeypatch):
    monkeypatch.setattr(pip_install, "install_with_report", _must_not_run)
    planned = installer(PLAN, PYTHON).planned()
    assert (planned.attempted, planned.exit_code, planned.detail) == (False, None, "dry run")
    assert planned.argv[:2] == ("pip", "install")
    assert planned.requirements == (requirement(PACKAGE),)


def test_nothing_is_needed_for_an_empty_plan(monkeypatch):
    monkeypatch.setattr(pip_install, "install_with_report", _must_not_run)
    empty = InstallPlan((), ("demo",), "pip 26.3")
    pip = installer(empty, PYTHON)
    assert not pip.needed
    assert installer(PLAN, PYTHON).needed
    with pytest.raises(InstallError, match="nothing that pip could install"):
        pip.install()


class Folders:
    """What the environment holds at each look; None if it cannot be read."""

    def __init__(self, *looks):
        self.looks = list(looks)

    def read(self):
        look = self.looks.pop(0)
        if look is None:
            raise PermissionError(13, "denied")
        return look


def test_nothing_is_installed_if_the_environment_cannot_be_read(monkeypatch):
    monkeypatch.setattr(pip_install, "install_with_report", _must_not_run)
    with pytest.raises(InstallError, match="cannot be read"):
        installer(PLAN, PYTHON, Folders(None)).install()


@pytest.mark.parametrize(
    ("before", "now", "named"),
    [
        ({}, {"other": ("1.0",)}, "other"),
        ({"other": ("1.0",)}, {}, "other"),
        ({"other": ("1.0",), "b": ("1",)}, {"other": ("2.0",)}, "b, other"),
        ({"other": ("1.0",)}, {"other": ("1.0", "1.0")}, "other"),
    ],
)
def test_a_plan_for_another_environment_is_not_installed(monkeypatch, before, now, named):
    monkeypatch.setattr(pip_install, "install_with_report", _must_not_run)
    message = f"nothing was installed, because {named} changed after pip had made its plan"
    with pytest.raises(InstallError, match=message):
        installer(PLAN, PYTHON, Folders(now), before=before).install()


def ends_with(returncode, stderr=b"", report=None):
    def run(python, arguments, **kwargs):
        return pip.subprocess.CompletedProcess(arguments, returncode, b"", stderr), report

    return run


def test_what_cannot_be_read_afterwards_is_not_confirmed(monkeypatch):
    monkeypatch.setattr(pip_install, "install_with_report", ends_with(0, report=b"{}"))
    done = installer(PLAN, PYTHON, Folders({}, None)).install()
    assert (done.exit_code, done.unscanned_packages) == (0, 0)
    assert done.post_check.status == "skipped"
    assert done.post_check.detail == "what pip installed cannot be read"


def test_an_install_without_a_report_is_not_confirmed(monkeypatch):
    monkeypatch.setattr(pip_install, "install_with_report", ends_with(0))
    pip = installer(PLAN, PYTHON, Folders({}, {"demo": ("1.0",)}))
    outcome = gate("allow", None, pip, execute=True)
    assert outcome.exit_code == 5
    assert outcome.notes == (
        "Install not verified: pip did not say what it installed. "
        f"Do not use {Path('/env')}: delete this environment and make a new one.",
    )


@pytest.mark.parametrize(
    ("after", "left"),
    [
        ({}, "nothing was changed"),
        ({"demo": ("1.0",)}, "already changed: demo"),
        (None, "what is installed now cannot be read"),
    ],
)
def test_a_pip_that_is_stopped_says_what_it_left(monkeypatch, after, left):
    def stopped(*args, **kwargs):
        raise InstallError("pip did not finish within 60 seconds and was stopped", "tool")

    monkeypatch.setattr(pip_install, "install_with_report", stopped)
    done = installer(PLAN, PYTHON, Folders({}, after)).install()
    assert (done.attempted, done.exit_code) == (True, None)
    assert done.detail == f"pip did not finish within 60 seconds and was stopped; {left}"
    assert done.post_check.status == "skipped"


def test_pip_gives_its_own_reason_for_a_failure(monkeypatch):
    error = b"ERROR: Could not install packages due to an OSError: denied\n"
    monkeypatch.setattr(pip_install, "install_with_report", ends_with(1, error))
    done = installer(PLAN, PYTHON, Folders({}, {})).install()
    assert done.detail == (
        "pip install failed: Could not install packages due to an OSError: denied; "
        "nothing was changed"
    )


def test_what_the_person_is_told(monkeypatch):
    said = []
    report = b"{}"
    monkeypatch.setattr(pip_install, "install_with_report", ends_with(0, report=report))
    pip = dataclasses.replace(installer(PLAN, PYTHON, Folders({}, {})), say=said.append)
    done = pip.install()
    assert said == ["Installing 1 package ..."]
    [note] = pip.installed_notes(done)
    assert note.startswith(f"Installed 1 package into {Path('/env')}, only from the files")
    two = InstallPlan((PACKAGE, dataclasses.replace(PACKAGE, name="b")), (), "pip 26.3")
    system = dataclasses.replace(PYTHON, root=None)
    pip = dataclasses.replace(installer(two, system), say=said.append)
    [note] = pip.installed_notes(done)
    assert note.startswith(f"Installed 2 packages into {system.python}, ")
    assert pip.left_behind() == (f"Remove these packages from {system.python} before you use it.")


MUSL = "/lib/ld-musl-x86_64.so.1"


@pytest.mark.parametrize(
    ("event", "arguments", "is_allowed"),
    [
        ("subprocess.Popen", (MUSL, [MUSL], None, None), True),
        ("subprocess.Popen", (MUSL, [MUSL, "./program"], None, None), False),
        ("subprocess.Popen", (MUSL, [MUSL], "/home", None), False),
        ("subprocess.Popen", (MUSL, [MUSL], None, {"LD_PRELOAD": "x.so"}), False),
        ("subprocess.Popen", ("/bin/sh", [MUSL], None, None), False),
        ("subprocess.Popen", ("/home" + MUSL, ["/home" + MUSL], None, None), False),
        ("subprocess.Popen", ("/lib/ld-musl-x/../a.so.1",) * 2 + (None, None), False),
        ("subprocess.Popen", (MUSL + "\n", [MUSL + "\n"], None, None), False),
        ("subprocess.Popen", ("git", ["git", "clone"], None, None), False),
        ("os.system", (MUSL,), False),
        ("os.posix_spawn", (MUSL, [MUSL], {}), False),
        ("open", ("file", "r", 0), True),
    ],
)
def test_pip_may_only_ask_the_loader_of_python_for_its_version(event, arguments, is_allowed):
    watched, _, _ = pip._RUN_PIP.partition("runpy.run_module")
    result = subprocess.run(  # noqa: S603
        [sys.executable, "-I", "-c", f"{watched}\nsys.audit({event!r}, *{arguments!r})"],
        capture_output=True,
        text=True,
    )
    assert (result.returncode == 0) is is_allowed
    assert ("lets pip start no other program" in result.stderr) is not is_allowed
