"""Whether an install left exactly the scanned files behind, told from outside the environment."""

import dataclasses
import json
import os
import subprocess
import sys
import sysconfig
from pathlib import Path

import pytest

from boomstack.acquisition.integrity import compute_sri, parse_sri
from boomstack.ecosystems.pypi.environment import PythonEnvironment
from boomstack.installers import pip_check
from boomstack.installers.gate import InstallError
from boomstack.installers.pip_check import PackageFolders, changed, confirm, find_package_folders
from boomstack.installers.plan import InstallPlan, PlannedPackage
from tests.fixtures.pip_environment import HAS_PIP, make_environment
from tests.fixtures.python_packages import TARGET, file_url

PYTHON = PythonEnvironment(Path(sys.executable), None, TARGET)


def planned(name: str, version: str = "1.0", content: bytes = b"scanned") -> PlannedPackage:
    file = f"{name}-{version}-py3-none-any.whl"
    return PlannedPackage(
        name, version, file, file_url(file), compute_sri(content, "sha256"), name == "app"
    )


def pip_report(*packages: PlannedPackage) -> bytes:
    """What pip writes after it has installed these files."""
    entries = [
        {
            "download_info": {
                "url": package.url,
                "archive_info": {"hashes": {"sha256": _hex(package)}},
            },
            "is_direct": False,
            "requested": True,
            "metadata": {"name": package.name, "version": package.version},
        }
        for package in packages
    ]
    return json.dumps({"version": "1", "pip_version": "26.3", "install": entries}).encode()


def _hex(package: PlannedPackage) -> str:
    [digest] = parse_sri(package.integrity)["sha256"]
    return digest.hex()


APP, HELPER = planned("app"), planned("helper", "2.0")
PLAN = InstallPlan((APP, HELPER), (), "pip 26.3")
BEFORE = {"pip": ("26.3",)}
AFTER = {**BEFORE, "app": ("1.0",), "helper": ("2.0",)}


# What the folders hold


def folder_with(root: Path, *names: str) -> Path:
    for name in names:
        (root / name).mkdir(parents=True)
    return root


def test_projects_are_read_from_the_names_of_their_folders(tmp_path):
    folder = folder_with(
        tmp_path,
        *("Demo_Pkg-1.0.dist-info", "zope.interface-5.0.dist-info", "with-dash-2.0.dist-info"),
        *("old-1.0-py3.12.egg-info", "older-3.1.egg-info", "bare.dist-info", "LOUD-1.0.DIST-INFO"),
        # None of these is a package that Python knows of.
        *(
            "~emo-0.9.dist-info",
            "demo",
            "demo.libs",
            "-1.0.dist-info",
            ".dist-info",
            "x.dist-info.d",
        ),
    )
    assert PackageFolders((folder,)).read() == {
        "demo-pkg": ("1.0",),
        "zope-interface": ("5.0",),
        "with-dash": ("2.0",),
        "old": ("1.0-py3.12",),
        "older": ("3.1",),
        "bare": ("",),
        "loud": ("1.0",),
    }


def test_every_copy_of_a_project_is_seen(tmp_path):
    pure = folder_with(tmp_path / "lib", "demo-2.0.dist-info", "demo-1.0.dist-info")
    platform = folder_with(tmp_path / "lib64", "Demo-3.0.dist-info")
    found = PackageFolders((pure, platform)).read()
    assert found == {"demo": ("1.0", "2.0", "3.0")}


def test_a_folder_that_is_not_there_yet_is_empty(tmp_path):
    assert PackageFolders((tmp_path / "missing",)).read() == {}


def test_a_folder_that_cannot_be_read_is_not_taken_for_an_empty_one(tmp_path):
    (tmp_path / "file").touch()
    with pytest.raises(OSError):
        PackageFolders((tmp_path / "file",)).read()


def test_what_changed_between_two_looks():
    before = {"kept": ("1",), "gone": ("1",), "new-version": ("1",), "copied": ("1",)}
    after = {"kept": ("1",), "added": ("1",), "new-version": ("2",), "copied": ("1", "1")}
    assert changed(before, after) == ("added", "copied", "gone", "new-version")
    assert changed(before, before) == ()


# Where the folders are


@pytest.mark.skipif(not HAS_PIP, reason="the Python that runs the tests has no pip")
def test_the_folders_of_a_real_environment(tmp_path):
    packages = make_environment(tmp_path / "env")
    # It can print something before the answer.
    (packages / "noisy.pth").write_text("import sys; print('{}')\n", encoding="utf-8")
    folders = find_package_folders(_python_in(tmp_path / "env"), os.environ)
    assert packages.resolve() in folders.paths
    assert len(folders.paths) == len(set(folders.paths))


def _python_in(root: Path) -> PythonEnvironment:
    name = "Scripts/python.exe" if os.name == "nt" else "bin/python"
    return PythonEnvironment(root / name, root, TARGET)


@pytest.fixture
def answers(monkeypatch):
    """Makes the Python say this when it is asked."""

    def give(stdout, returncode=0):
        def run(argv, **kwargs):
            if isinstance(stdout, Exception):
                raise stdout
            return subprocess.CompletedProcess(argv, returncode, stdout, b"")

        monkeypatch.setattr(pip_check.subprocess, "run", run)

    return give


def answer_with(*folders, managed=False) -> bytes:
    return json.dumps({"folders": [str(folder) for folder in folders], "managed": managed}).encode()


@pytest.mark.parametrize(
    ("stdout", "returncode"),
    [
        (b"", 0),
        (b"hello", 0),
        (b"[]", 0),
        (b"{}", 0),
        (b'{"folders": 1, "managed": false}', 0),
        (b'{"folders": [1], "managed": false}', 0),
        (b'{"folders": [], "managed": false}', 0),
        (b'{"folders": ["lib"], "managed": false}', 0),
        (json.dumps({"folders": [str(Path.cwd())]}).encode(), 0),
        (answer_with(Path.cwd()), 1),
        (subprocess.TimeoutExpired("python", 60), 0),
        (PermissionError(13, "denied"), 0),
    ],
)
def test_without_a_usable_answer_there_is_no_install(answers, stdout, returncode):
    answers(stdout, returncode)
    with pytest.raises(InstallError, match="did not say where its packages are") as caught:
        find_package_folders(PYTHON, os.environ)
    assert caught.value.kind == "tool"


def test_the_python_is_asked_as_pip_is_run(monkeypatch, tmp_path):
    seen = {}

    def run(argv, **kwargs):
        seen.update(kwargs, argv=argv)
        return subprocess.CompletedProcess(argv, 0, answer_with(tmp_path), b"")

    monkeypatch.setattr(pip_check.subprocess, "run", run)
    find_package_folders(PYTHON, {"PIP_TARGET": "elsewhere", "HOME": "home"})
    assert seen["argv"][:4] == [sys.executable, "-I", "-B", "-c"]
    assert "PIP_TARGET" not in seen["env"]
    assert seen["env"]["HOME"] == "home"
    assert (seen["cwd"], seen["timeout"]) == (PYTHON.python.parent, 60)


def test_the_python_of_the_system_is_left_alone(answers, tmp_path):
    answers(answer_with(tmp_path, managed=True))
    with pytest.raises(InstallError, match="belongs to the operating system.*--python") as caught:
        find_package_folders(PYTHON, os.environ)
    assert caught.value.kind == "usage"


def test_one_folder_under_two_names_is_read_once(answers, tmp_path):
    folder = folder_with(tmp_path / "lib", "demo-1.0.dist-info")
    answers(answer_with(folder, tmp_path / "lib" / ".." / "lib"))
    folders = find_package_folders(PYTHON, os.environ)
    assert folders.read() == {"demo": ("1.0",)}


@pytest.mark.parametrize(
    ("marker", "environment", "managed"),
    [(True, False, True), (False, False, False), (True, True, False)],
)
def test_the_mark_of_the_system_counts_outside_a_virtual_environment(
    tmp_path, monkeypatch, capsys, marker, environment, managed
):
    if marker:
        (tmp_path / "EXTERNALLY-MANAGED").touch()
    monkeypatch.setattr(sysconfig, "get_path", {"stdlib": str(tmp_path)}.__getitem__)
    monkeypatch.setattr(sys, "base_prefix", "elsewhere" if environment else sys.prefix)
    exec(pip_check._QUESTION, {})  # noqa: S102 - the question itself is what is tested
    assert json.loads(capsys.readouterr().out)["managed"] is managed


# Whether the install is the scanned one


def test_an_install_of_the_scanned_files_passes():
    check = confirm(PLAN, pip_report(APP, HELPER), BEFORE, AFTER)
    assert check.status == "passed"
    assert check.detail == "all 2 packages are in place, and no other package has changed"
    one = InstallPlan((APP,), (), "pip 26.3")
    check = confirm(one, pip_report(APP), BEFORE, {**BEFORE, "app": ("1.0",)})
    assert check.status == "passed"
    assert check.detail == "app==1.0 is in place, and no other package has changed"


def test_versions_are_compared_by_what_they_mean():
    after = {**AFTER, "app": ("1.0.0",)}
    assert confirm(PLAN, pip_report(APP, HELPER), BEFORE, after).status == "passed"


def test_a_version_that_was_replaced_is_part_of_the_plan():
    before = {**BEFORE, "helper": ("1.0",)}
    assert confirm(PLAN, pip_report(APP, HELPER), before, AFTER).status == "passed"


OTHER_BYTES = planned("helper", "2.0", b"not scanned")
OTHER_FILE = dataclasses.replace(
    HELPER,
    file_name="helper-2.0-1-py3-none-any.whl",
    url=file_url("helper-2.0-1-py3-none-any.whl"),
)


@pytest.mark.parametrize(
    ("installed", "after", "problem"),
    [
        ([APP], AFTER, "pip kept another file than the scanned one for helper"),
        ([], AFTER, "pip kept another file than the scanned one for app, helper"),
        ([APP, OTHER_BYTES], AFTER, "pip installed another file than the scanned one for helper"),
        ([APP, OTHER_FILE], AFTER, "pip installed another file than the scanned one for helper"),
        (
            [APP, HELPER, planned("extra")],
            AFTER,
            "pip installed another file than the scanned one for extra",
        ),
        (
            [APP, HELPER],
            {**BEFORE, "app": ("1.0",)},
            "not only the scanned version is in place for helper",
        ),
        (
            [APP, HELPER],
            {**AFTER, "helper": ("1.0", "2.0")},
            "not only the scanned version is in place for helper",
        ),
        (
            [APP, HELPER],
            {**AFTER, "helper": ("2.0", "2.0")},
            "not only the scanned version is in place for helper",
        ),
        (
            [APP, HELPER],
            {**AFTER, "helper": ("3.0",)},
            "not only the scanned version is in place for helper",
        ),
        (
            [APP, HELPER],
            {**AFTER, "extra": ("1.0",)},
            "extra changed at the same time and was not scanned",
        ),
        (
            [APP, HELPER],
            {**AFTER, "pip": ("1.0",)},
            "pip changed at the same time and was not scanned",
        ),
        (
            [APP],
            {"app": ("1.0",)},
            "pip kept another file than the scanned one for helper; "
            "pip changed at the same time and was not scanned",
        ),
    ],
)
def test_anything_else_in_place_is_an_alarm(installed, after, problem):
    check = confirm(PLAN, pip_report(*installed), BEFORE, after)
    assert (check.status, check.detail) == ("failed", problem)


@pytest.mark.parametrize(
    ("report", "reason"),
    [
        (None, "pip did not say what it installed"),
        (b"", "cannot be used"),
        (b"[]", "it has an unknown format"),
        (b"[" * 100_000, "cannot be used"),
        (pip_report(APP, HELPER).replace(b"files.pythonhosted.org", b"192.0.2.1"), "not come from"),
        (pip_report(APP, HELPER, HELPER), "it lists helper twice"),
    ],
)
def test_without_a_usable_report_nothing_is_confirmed(report, reason):
    check = confirm(PLAN, report, BEFORE, AFTER)
    assert check.status == "skipped"
    assert reason in check.detail


def test_only_a_few_packages_are_named():
    many = [f"p{number}" for number in range(5)]
    assert pip_check.named(many) == "p0, p1, p2 and 2 more"
    assert pip_check.named(many[:3]) == "p0, p1, p2"
