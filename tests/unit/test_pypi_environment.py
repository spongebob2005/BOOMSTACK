"""Finding the Python that packages are installed into, and what it answers."""

import json
import os
import subprocess
import sys
import venv
from importlib import metadata
from pathlib import Path

import pytest
from click.testing import CliRunner
from packaging.specifiers import SpecifierSet

from boomstack import cli, scan
from boomstack.ecosystems.pypi import environment
from boomstack.ecosystems.pypi.environment import PythonNotUsable, find_environment, inspect_python
from boomstack.ecosystems.pypi.target import PythonTarget
from tests.conftest import serve_pypi
from tests.fixtures.python_packages import WHEEL, WHEEL_NAME

WINDOWS = os.name == "nt"
IN_ENVIRONMENT = "Scripts/python.exe" if WINDOWS else "bin/python"

ANSWER = {
    "executable": sys.executable,
    "implementation": "CPython",
    "full_version": "3.13.1",
    "version": [3, 13, 1],
    "platform": "test",
    "tags": [["cp313", "cp313", "test"], ["py3", "none", "any"]],
}


@pytest.fixture(scope="module")
def real_environment(tmp_path_factory):
    root = tmp_path_factory.mktemp("environment") / "with space"
    venv.create(root, with_pip=False, symlinks=not WINDOWS)
    return root


@pytest.fixture
def answers(monkeypatch):
    """Replaces the question to a Python; returns a function that sets the answer."""
    calls = []

    def give(stdout=None, *, returncode=0, error=None):
        def run(argv, **kwargs):
            calls.append((argv, kwargs))
            if error is not None:
                raise error
            return subprocess.CompletedProcess(argv, returncode, stdout=stdout, stderr=b"")

        monkeypatch.setattr(environment.subprocess, "run", run)
        return calls

    return give


def fake_environment(root: Path) -> Path:
    python = root / IN_ENVIRONMENT
    python.parent.mkdir(parents=True)
    python.write_bytes(b"")
    (root / "pyvenv.cfg").write_text("home = nowhere\n")
    return python


def same_target(one: PythonTarget, other: PythonTarget) -> bool:
    return (one.label, one.version, dict(one.ranks)) == (
        other.label,
        other.version,
        dict(other.ranks),
    )


# With a real Python


def test_the_running_python_answers_what_it_says_of_itself():
    assert same_target(
        inspect_python(Path(sys.executable), os.environ).target, PythonTarget.running()
    )


def test_a_virtual_environment_is_found_by_its_folder_its_python_and_its_activation(
    real_environment,
):
    python = real_environment / IN_ENVIRONMENT
    for found in (
        find_environment(str(real_environment), {**os.environ, "VIRTUAL_ENV": "/elsewhere"}),
        find_environment(str(python), os.environ),
        find_environment(None, {**os.environ, "VIRTUAL_ENV": str(real_environment)}),
    ):
        assert os.path.samefile(found.root, real_environment)
        # Not the Python it was made from, which installs into another place.
        assert found.python.parent.name == python.parent.name
        assert os.path.samefile(found.python.parent, python.parent)
        assert same_target(found.target, PythonTarget.running())


def test_nothing_installed_or_configured_runs_when_the_python_is_asked(
    real_environment, tmp_path, monkeypatch
):
    ran = tmp_path / "ran"
    code = f"import pathlib; pathlib.Path({str(ran)!r}).touch()\n"
    [packages] = [p for p in real_environment.rglob("site-packages") if p.is_dir()]
    (packages / "start.pth").write_text(code, encoding="utf-8")
    (packages / "sitecustomize.py").write_text(code, encoding="utf-8")
    project = tmp_path / "project"
    project.mkdir()
    for name in ("json", "platform", "packaging", "sitecustomize"):
        (project / f"{name}.py").write_text(code, encoding="utf-8")
    monkeypatch.chdir(project)
    environ = {
        **os.environ,
        "PYTHONPATH": str(project),
        "PYTHONSTARTUP": str(project / "json.py"),
        "PYTHONHOME": str(project),
    }
    python = real_environment / IN_ENVIRONMENT
    try:
        assert find_environment(str(python), environ).root is not None
        assert not ran.exists()
        # The same files do run when the Python is started the usual way.
        subprocess.run([str(python), "-c", ""], check=True)  # noqa: S603
        assert ran.exists()
    finally:
        (packages / "start.pth").unlink()
        (packages / "sitecustomize.py").unlink()


def test_the_launcher_variable_of_another_environment_is_not_passed_on(real_environment):
    environ = {**os.environ, "__PYVENV_LAUNCHER__": str(real_environment / IN_ENVIRONMENT)}
    base = Path(sys.base_prefix) / ("python.exe" if WINDOWS else "bin/python3")
    if not base.is_file():
        pytest.skip("the base Python is in an unusual place")
    assert inspect_python(base, environ).root is None


def test_the_oldest_python_is_the_one_that_packaging_supports():
    supported = SpecifierSet(metadata.metadata("packaging")["Requires-Python"])
    major, minor = environment._OLDEST
    assert f"{major}.{minor}.0" in supported
    assert f"{major}.{minor - 1}.0" not in supported


# Which Python


@pytest.mark.parametrize("name", ["python", "python.exe", ".venv", "python3.12"])
def test_a_bare_word_is_never_a_file_of_the_project(tmp_path, monkeypatch, answers, name):
    calls = answers(json.dumps(ANSWER).encode())
    fake_environment(tmp_path / name)
    monkeypatch.chdir(tmp_path)
    with pytest.raises(PythonNotUsable, match="takes a path"):
        find_environment(name, {})
    assert calls == []
    assert find_environment(f"./{name}", {}).target.version.release == (3, 13, 1)
    [(argv, _)] = calls
    assert argv[0] == str(tmp_path / name / IN_ENVIRONMENT)


@pytest.mark.parametrize("environ", [{}, {"VIRTUAL_ENV": ""}, {"CONDA_PREFIX": "x"}, {"PATH": "x"}])
def test_an_environment_in_the_folder_is_not_used_unless_it_is_active(
    tmp_path, monkeypatch, answers, environ
):
    calls = answers(json.dumps(ANSWER).encode())
    fake_environment(tmp_path / ".venv")
    monkeypatch.chdir(tmp_path)
    with pytest.raises(PythonNotUsable, match="no virtual environment is active"):
        find_environment(None, environ)
    assert calls == []


def test_an_active_environment_must_be_one(tmp_path, monkeypatch, answers):
    calls = answers(json.dumps(ANSWER).encode())
    python = fake_environment(tmp_path / "env")
    monkeypatch.chdir(tmp_path)
    for value in ("env", "./env", str(tmp_path), str(tmp_path / "gone"), str(python)):
        with pytest.raises(PythonNotUsable, match="not a virtual environment"):
            find_environment(None, {"VIRTUAL_ENV": value})
    python.unlink()
    with pytest.raises(PythonNotUsable, match="there is no Python in"):
        find_environment(None, {"VIRTUAL_ENV": str(tmp_path / "env")})
    assert calls == []


@pytest.mark.parametrize("text", ["", " ", "a\0b", "./missing", "~nobody-has-this-name/x"])
def test_a_path_that_leads_nowhere(tmp_path, monkeypatch, answers, text):
    calls = answers(json.dumps(ANSWER).encode())
    monkeypatch.chdir(tmp_path)
    with pytest.raises(PythonNotUsable):
        find_environment(text, {})
    assert calls == []


@pytest.mark.skipif(not WINDOWS, reason="only Windows runs batch files through cmd.exe")
@pytest.mark.parametrize("name", ["python.bat", "python.cmd", "python"])
def test_a_batch_file_is_not_started(tmp_path, answers, name):
    calls = answers(json.dumps(ANSWER).encode())
    (tmp_path / name).write_bytes(b"")
    with pytest.raises(PythonNotUsable, match="not a python.exe"):
        find_environment(str(tmp_path / name), {})
    assert calls == []


def test_the_python_that_answered_is_used_not_the_shim_that_started_it(tmp_path, answers):
    python = fake_environment(tmp_path / "real")
    calls = answers(json.dumps({**ANSWER, "executable": str(python)}).encode())
    shim = tmp_path / "shims" / "python.exe"
    shim.parent.mkdir()
    shim.write_bytes(b"")
    found = find_environment(str(shim), {})
    assert (found.python, found.root) == (python, tmp_path / "real")
    [(_, kwargs)] = calls
    assert kwargs["cwd"] == shim.parent


# What it answers


@pytest.mark.parametrize(
    "answer",
    [
        b"",
        b"Python 3.13",
        b"[]",
        b"{}",
        *(
            json.dumps({**ANSWER, **change}).encode()
            for change in (
                {"executable": ""},
                {"executable": None},
                {"executable": "python"},
                {"executable": os.path.abspath("no-such-python")},
                {"executable": "a\0b"},
                {"version": [3, 13]},
                {"version": [3, 13, True]},
                {"version": [3, 13, -1]},
                {"version": "3.13.1"},
                {"full_version": 3},
                {"platform": "x" * 201},
                {"tags": None},
                {"tags": []},
                {"tags": [["cp313", "cp313"]]},
                {"tags": [["cp313", "cp313", 1]]},
                {"tags": ["abc", 1]},
                {"tags": [["a", "b", "c"]] * 20_001},
            )
        ),
    ],
)
def test_an_answer_that_no_python_gives(answers, answer):
    answers(answer)
    with pytest.raises(PythonNotUsable, match="did not"):
        inspect_python(Path(sys.executable), {})


def test_a_python_that_is_too_old_is_named(answers):
    old = {**ANSWER, "full_version": "3.9.25", "version": [3, 9, 25], "tags": []}
    answers(json.dumps(old).encode())
    with pytest.raises(PythonNotUsable, match=r"CPython 3\.9\.25 on test; Python 3\.10 or later"):
        inspect_python(Path(sys.executable), {})


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"returncode": 2}, "exit code 2"),
        ({"error": subprocess.TimeoutExpired("python", 30)}, "within 30 seconds"),
        ({"error": PermissionError(13, "Permission denied")}, "Permission denied"),
    ],
)
def test_a_python_that_does_not_answer(answers, kwargs, message):
    answers(b"", **kwargs)
    with pytest.raises(PythonNotUsable, match=message):
        inspect_python(Path(sys.executable), {})


# scan --python


@pytest.mark.parametrize(
    ("arguments", "message"),
    [
        (["express", "--python", "./x"], "--python needs --pm pip"),
        (["./x-1.0.tar.gz", "--pm", "pip", "--python", "./x"], "a local file"),
        (["demo", "--pm", "pip", "--python", "python"], "takes a path"),
        (["demo", "--pm", "pip", "--python", ""], "needs the path"),
    ],
)
def test_scan_refuses_a_python_it_cannot_use(arguments, message, audit_log):
    result = CliRunner().invoke(cli.main, ["scan", *arguments])
    assert result.exit_code == 2
    assert message in result.stderr
    assert json.loads(audit_log.read_text(encoding="ascii"))["exit_code"] == 2


def test_scan_chooses_the_file_for_the_named_python(monkeypatch, answers):
    other = WHEEL_NAME.replace("py3-none-any", "cp313-cp313-test")
    assert other != WHEEL_NAME
    fetcher = serve_pypi("demo", {WHEEL_NAME: WHEEL, other: WHEEL})
    monkeypatch.setattr(scan, "RequestsFetcher", lambda *args, **kwargs: fetcher)

    def chosen(*options):
        result = CliRunner().invoke(cli.main, ["scan", "demo", "--pm", "pip", "--json", *options])
        [stage] = [s for s in json.loads(result.stdout)["stages"] if s["id"] == "resolution"]
        return stage["detail"]

    assert WHEEL_NAME in chosen()
    answers(json.dumps(ANSWER).encode())
    detail = chosen("--python", sys.executable)
    assert other in detail
    assert "CPython 3.13.1 on test" in detail
