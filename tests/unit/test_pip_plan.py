"""What pip would install: asked of a real pip with a local index, then checked before use."""

import json
import os
import subprocess
from contextlib import contextmanager

import pytest

from boomstack.acquisition.integrity import compute_sri
from boomstack.ecosystems.pypi.environment import find_environment
from boomstack.ecosystems.pypi.spec import ProjectSpec, parse_spec
from boomstack.installers import pip_plan
from boomstack.installers.gate import InstallError
from boomstack.installers.pip_plan import plan_install, read_report
from tests.fixtures.pip_environment import (
    HAS_PIP,
    LocalIndex,
    install_by_hand,
    make_environment,
    make_source,
    make_wheel,
    serving,
)

needs_pip = pytest.mark.skipif(not HAS_PIP, reason="the Python that runs the tests has no pip")


@pytest.fixture(scope="module")
def environment(tmp_path_factory):
    root = tmp_path_factory.mktemp("plan") / "env"
    packages = make_environment(root)
    install_by_hand(packages, "present", "1.0")
    return find_environment(str(root), os.environ), packages


@pytest.fixture
def ask(environment, monkeypatch):
    """Plans an install with a real pip that knows only the given index."""

    @contextmanager
    def index_only(index):
        with serving(index):
            options = [o for o in pip_plan.INSTALL_OPTIONS if not o.startswith("--index-url")]
            monkeypatch.setattr(
                pip_plan, "INSTALL_OPTIONS", (*options, f"--index-url={index.url}/simple")
            )
            monkeypatch.setattr(pip_plan, "PYPI_FILES", index.url)
            yield

    def plan(spec, index, environ=None):
        with index_only(index):
            return plan_install(
                parse_spec(spec),
                environment[0],
                environ=os.environ if environ is None else environ,
                timeout_s=120,
            )

    return plan


def wheels(*made):
    """An index of wheels, each given as its name, version and what it needs."""
    files = {}
    for name, version, *needs in made:
        file_name = f"{name}-{version}-py3-none-any.whl"
        files.setdefault(name, {})[file_name] = make_wheel(name, version, *needs, extras=("x",))
    return files


# With a real pip


@needs_pip
def test_a_tree_is_planned_with_the_digest_of_each_file(ask, environment):
    _, packages = environment
    before = sorted(path.name for path in packages.iterdir())
    files = wheels(
        ("demo", "1.0", "helper>=1", "present", 'never; python_version < "3"'),
        ("demo", "0.9"),
        ("helper", "1.0", "extra[x]"),
        ("helper", "2.0", "extra[x]"),
        ("extra", "1.0", 'optional; extra == "x"', 'other; extra == "y"'),
        ("optional", "1.0"),
    )
    plan = ask("demo", LocalIndex(files))
    assert {package.name: package.version for package in plan.packages} == {
        "demo": "1.0",
        "helper": "2.0",
        "extra": "1.0",
        "optional": "1.0",
    }
    for package in plan.packages:
        assert package.integrity == compute_sri(files[package.name][package.file_name], "sha256")
        assert package.url.endswith(f"/files/{package.name}/{package.file_name}")
    assert plan.requested.name == "demo"
    assert [package.requested for package in plan.packages].count(True) == 1
    assert plan.kept == ("present",)
    assert plan.installer.startswith("pip ")
    assert sorted(path.name for path in packages.iterdir()) == before


@needs_pip
def test_a_package_that_is_there_already_is_kept(ask):
    plan = ask("present", LocalIndex(wheels(("present", "2.0"))))
    assert (plan.packages, plan.requested, plan.kept) == ((), None, ("present",))
    plan = ask("present==2.0", LocalIndex(wheels(("present", "2.0"))))
    assert plan.requested.version == "2.0"
    assert plan.kept == ()


@needs_pip
def test_settings_of_the_person_and_the_project_do_not_change_the_plan(
    ask, environment, tmp_path, monkeypatch
):
    python, _ = environment
    constraints = tmp_path / "constraints.txt"
    constraints.write_text("demo<1\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    (tmp_path / "demo").mkdir()
    configuration = python.root / ("pip.ini" if os.name == "nt" else "pip.conf")
    configuration.write_text(f"[install]\nconstraint = {constraints}\n", encoding="utf-8")
    environ = {**os.environ, "PIP_CONSTRAINT": str(constraints), "PIP_NO_DEPS": "1"}
    files = wheels(("demo", "1.0", "helper"), ("demo", "0.9"), ("helper", "1.0"))
    try:
        plan = ask("demo", LocalIndex(files), environ)
    finally:
        configuration.unlink()
    assert {p.name: p.version for p in plan.packages} == {"demo": "1.0", "helper": "1.0"}


@needs_pip
def test_a_source_distribution_is_neither_built_nor_planned(ask, tmp_path):
    ran = tmp_path / "ran"
    files = wheels(("outer", "1", "demo"))
    files["demo"] = {"demo-1.0.tar.gz": make_source("demo", ran)}
    with pytest.raises(InstallError, match="No matching distribution.*Only wheels") as caught:
        ask("outer", LocalIndex(files))
    assert caught.value.kind == "tool"
    assert not ran.exists()


@needs_pip
def test_a_package_named_by_a_url_is_neither_built_nor_planned(ask, environment, tmp_path):
    _, packages = environment
    ran = tmp_path / "ran"
    files = {"evil": {"evil-1.0.tar.gz": make_source("evil", ran)}}
    files |= wheels(("helper", "1.0"), ("evilwheel", "1.0"), ("demo", "1.0", "linked"))
    index = LocalIndex(files)
    with serving(LocalIndex(files)) as elsewhere:
        for target, reason in (
            ("evil @ {0}/files/evil/evil-1.0.tar.gz", "pip found no way"),
            ("evilwheel @ {0}/files/evilwheel/evilwheel-1.0-py3-none-any.whl", "a URL that"),
        ):
            # pip refuses such a requirement in a package from PyPI, not in an installed one.
            need = target.format(elsewhere.url)
            folder = install_by_hand(packages, "linked", "1.0", need)
            try:
                with pytest.raises(InstallError, match=reason):
                    ask("demo", index)
            finally:
                for path in folder.iterdir():
                    path.unlink()
                folder.rmdir()
        assert len(elsewhere.requests) >= 2  # pip did fetch them
    assert not ran.exists()


# Without pip


@pytest.fixture
def pip_that(monkeypatch, tmp_path_factory):
    """Replaces the run of pip by one with a given report; returns the arguments it gets."""
    monkeypatch.setattr(pip_plan, "require_pip", lambda *args: "26.3")

    def give(report=None, returncode=0, stderr=b""):
        seen = {}

        def run(python, arguments, *, folder, environ, timeout_s):
            seen.update(arguments=arguments, folder=folder, timeout_s=timeout_s)
            assert list(folder.iterdir()) == []
            if report is not None:
                (folder / "report.json").write_bytes(report)
            return subprocess.CompletedProcess([], returncode, b"", stderr)

        monkeypatch.setattr(pip_plan, "run_pip", run)
        return seen

    return give


DIGEST = "ab" * 32
FILE = "https://files.pythonhosted.org/packages/aa/bb/demo-1.0-py3-none-any.whl"


def entry(name="demo", version="1.0", *, requested=True, needs=(), **changes):
    url = f"https://files.pythonhosted.org/packages/aa/{name}-{version}-py3-none-any.whl"
    return {
        "download_info": {"url": url, "archive_info": {"hashes": {"sha256": DIGEST}}},
        "is_direct": False,
        "requested": requested,
        "metadata": {"name": name, "version": version, "requires_dist": list(needs)},
        **changes,
    }


def report(*entries, **changes):
    document = {
        "version": "1",
        "pip_version": "26.3",
        "install": list(entries),
        "environment": {"python_version": "3.12", "sys_platform": "linux"},
        **changes,
    }
    return json.dumps(document).encode()


def download(url=FILE, **archive):
    archive = archive or {"hashes": {"sha256": DIGEST}}
    return {"download_info": {"url": url, "archive_info": archive}}


DEMO = ProjectSpec("demo", None)


def test_the_run_of_pip(pip_that):
    seen = pip_that(report(entry()))
    plan = plan_install(ProjectSpec("demo", "1.0"), None, environ={}, timeout_s=7)
    assert plan.requested.file_name == "demo-1.0-py3-none-any.whl"
    arguments = seen["arguments"]
    assert arguments[0] == "install"
    assert arguments[-1] == "demo==1.0"
    for option in ("--dry-run", "--only-binary=:all:", "--isolated", "--no-cache-dir"):
        assert option in arguments
    assert "--index-url=https://pypi.org/simple" in arguments
    assert seen["timeout_s"] == 7
    assert not seen["folder"].exists()


@pytest.mark.parametrize("name", ["--extra-index-url=x", "-r", "a b", "", "../x", "demo\n"])
def test_a_name_that_pip_would_read_as_something_else(pip_that, name):
    seen = pip_that(report(entry()))
    with pytest.raises(InstallError, match="unexpected package"):
        plan_install(ProjectSpec(name, None), None, environ={}, timeout_s=7)
    with pytest.raises(InstallError, match="unexpected package"):
        plan_install(ProjectSpec("demo", name), None, environ={}, timeout_s=7)
    assert seen == {}


@pytest.mark.parametrize(
    ("run", "message"),
    [
        ({"returncode": 1, "stderr": b"ERROR: No matching\n"}, "found no way.*No matching"),
        ({}, "did not say what"),
        ({"report": b"{"}, "cannot be used"),
        ({"report": report(entry("other"))}, "cannot be used: it is for other==1.0"),
    ],
)
def test_a_run_without_an_answer(pip_that, run, message):
    pip_that(**run)
    with pytest.raises(InstallError, match=message) as caught:
        plan_install(DEMO, None, environ={}, timeout_s=7)
    assert caught.value.kind == "tool"


def test_a_report_over_the_limit(pip_that, monkeypatch):
    monkeypatch.setattr(pip_plan, "_MAX_REPORT_BYTES", 1000)
    pip_that(report(entry()) + b" " * 1000)
    with pytest.raises(InstallError, match="larger than"):
        plan_install(DEMO, None, environ={}, timeout_s=7)


@pytest.mark.parametrize(
    "document",
    [
        b"[]",
        report(entry(), version="0"),
        report(entry(), version="2"),
        report(entry(), pip_version=None),
        report(entry(), pip_version="x\x1b[2J"),
        report(entry(), install={}),
        report(entry(), environment=None),
        report(entry(), environment={"python_version": 3}),
        report(None),
        report({}),
        report(entry(), entry()),
        report(entry(), entry("Demo", requested=False)),
        report(entry(), entry("helper")),
        report(entry("helper")),
        report(entry(requested="yes")),
        report(entry(is_direct=True)),
        report(entry(is_direct=None)),
        report(entry(metadata={"name": "-r", "version": "1.0"})),
        report(entry(metadata={"name": "demo", "version": "1.*"})),
        report(entry(metadata={"name": "demo"})),
        report(entry(needs=[1])),
        report(entry(needs=["demo ="])),
        report(entry(needs=["x" * 5001])),
        report(entry(needs=["x; " + "(" * 2000 + "os_name == 'a'" + ")" * 2000])),
        report(entry(metadata={"name": "demo", "version": "1.0", "requires_dist": "x"})),
        report(entry(**download("https://pypi.org/packages/demo-1.0-py3-none-any.whl"))),
        report(entry(**download(FILE.replace("https:", "http:")))),
        report(entry(**download(FILE.replace("//files", "//user@files")))),
        report(entry(**download(FILE.replace(".org", ".org:443")))),
        report(entry(**download(FILE.replace(".org", ".org.example")))),
        report(entry(**download(FILE + "?x"))),
        report(entry(**download(FILE + "#sha256=" + DIGEST))),
        report(entry(**download(FILE + "\n"))),
        report(entry(**download("https://[x/demo-1.0-py3-none-any.whl"))),
        report(entry(**download(None))),
        report(entry(**download(FILE.replace("demo-1.0", "demo-1.1")))),
        report(entry(**download(FILE.replace("demo-", "other-")))),
        report(entry(**download(FILE.replace("-py3-none-any.whl", ".tar.gz")))),
        report(entry(**download(hashes={}))),
        report(entry(**download(hashes={"sha256": "ab"}))),
        report(entry(**download(hashes={"sha256": [DIGEST]}))),
        report(entry(**download(hashes={"md5": DIGEST}))),
        report(entry(download_info={"url": FILE, "vcs_info": {"vcs": "git"}})),
        report(entry(download_info={"url": FILE, "dir_info": {}})),
    ],
)
def test_a_report_that_is_not_as_expected(document):
    with pytest.raises(ValueError):  # noqa: PT011 - each says something else
        read_report(document, DEMO)


def test_requirements_that_would_take_hours_are_refused(monkeypatch):
    extras = [f"demo[x{n}]" for n in range(1000)]
    with pytest.raises(ValueError, match="too many optional requirements"):
        read_report(report(entry(needs=extras)), DEMO)
    monkeypatch.setattr(pip_plan, "_MAX_REQUIREMENTS", 999)
    with pytest.raises(ValueError, match="too many requirements"):
        read_report(report(entry(needs=extras)), DEMO)


def test_the_version_that_was_asked_for():
    assert read_report(report(entry(version="1.0")), ProjectSpec("demo", "1")).requested
    with pytest.raises(ValueError, match="it is for demo==1.0"):
        read_report(report(entry(version="1.0")), ProjectSpec("demo", "1.1"))


@pytest.mark.parametrize(
    ("entries", "kept"),
    [
        ([entry()], ()),
        ([], ("demo",)),
        ([entry("helper", requested=False)], ("demo",)),
        ([entry(needs=["Some_Name>=1"])], ("some-name",)),
        ([entry(needs=["a; python_version > '3.10'", "b; sys_platform == 'win32'"])], ("a",)),
        ([entry(needs=["a; extra == 'x'"])], ()),
        # An extra that one package asks for counts, also when they ask for each other.
        (
            [
                entry(needs=["helper[x]"]),
                entry("helper", needs=["demo[y]", "a; extra == 'x'"], requested=False),
            ],
            ("a",),
        ),
        (
            [
                entry(needs=["helper[x]", "b; extra == 'y'"]),
                entry("helper", needs=["demo[y]; extra == 'x'"], requested=False),
            ],
            ("b",),
        ),
    ],
)
def test_what_was_installed_before(entries, kept):
    assert read_report(report(*entries), DEMO).kept == kept
