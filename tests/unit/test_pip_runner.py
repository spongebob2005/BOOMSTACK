"""What decides when BoomStack runs pip. Most tests here run the real one, without a network."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

from boomstack.ecosystems.pypi.environment import PythonEnvironment, find_environment
from boomstack.ecosystems.pypi.target import PythonTarget
from boomstack.installers import pip
from boomstack.installers.gate import InstallError
from tests.fixtures.pip_environment import HAS_PIP, make_environment, source_files

needs_pip = pytest.mark.skipif(not HAS_PIP, reason="the Python that runs the tests has no pip")
CONFIG = "pip.ini" if os.name == "nt" else "pip.conf"
HOSTILE = "https://192.0.2.1/simple"
RUNNING = PythonEnvironment(Path(sys.executable), None, PythonTarget.running())


@pytest.fixture(scope="module")
def environment(tmp_path_factory):
    root = tmp_path_factory.mktemp("pip") / "env"
    make_environment(root)
    return find_environment(str(root), os.environ)


def hostile_configuration(home: Path, root: Path) -> dict[str, str]:
    """Every place pip reads settings from, except the one for the whole system."""
    text = f"[global]\nindex-url = {HOSTILE}\n[install]\nextra-index-url = {HOSTILE}\n"
    named = home / "named.ini"
    for path in (
        named,
        home / "pip" / CONFIG,  # %APPDATA% or $XDG_CONFIG_HOME, and the old place on Windows
        home / ".pip" / CONFIG,
        home / "Library" / "Application Support" / "pip" / CONFIG,
        root / CONFIG,
    ):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    places = ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME")
    return {
        **os.environ,
        **dict.fromkeys(places, str(home)),
        "PIP_CONFIG_FILE": str(named),
        "PIP_INDEX_URL": HOSTILE,
        "PIP_CONSTRAINT": str(home / "constraints.txt"),
    }


@needs_pip
def test_no_configuration_reaches_pip(environment, tmp_path):
    environ = hostile_configuration(tmp_path, environment.root)
    try:
        plain = subprocess.run(  # noqa: S603
            [str(environment.python), "-m", "pip", "config", "list"],
            env=environ,
            capture_output=True,
            check=True,
        )
        # --isolated is not enough: it leaves the configuration of the environment.
        isolated = {key: value for key, value in environ.items() if key != "PIP_CONFIG_FILE"}
        partly = subprocess.run(  # noqa: S603
            [str(environment.python), "-m", "pip", "config", "list", "--isolated"],
            env=isolated,
            capture_output=True,
            check=True,
        )
        ours = pip.run_pip(
            environment, ["config", "list"], folder=tmp_path, environ=environ, timeout_s=60
        )
    finally:
        (environment.root / CONFIG).unlink()
    assert HOSTILE.encode() in plain.stdout
    assert HOSTILE.encode() in partly.stdout
    assert ours.returncode == 0
    # All that is left is the variable that turns the files off.
    assert ours.stdout.decode().split() == [f":env:.config-file={os.devnull!r}"]


def test_pip_runs_in_the_given_folder_and_asks_nothing(monkeypatch, tmp_path):
    seen = {}
    monkeypatch.setattr(pip.subprocess, "run", lambda argv, **kwargs: seen.update(kwargs))
    pip.run_pip(RUNNING, ["--version"], folder=tmp_path, environ={"PIP_USER": "1"}, timeout_s=7)
    assert (seen["cwd"], seen["timeout"]) == (tmp_path, 7)
    assert seen["stdin"] is subprocess.DEVNULL
    assert "PIP_USER" not in seen["env"]


def test_variables_of_pip_are_removed_in_any_spelling_and_others_stay():
    environ = {
        "PIP_INDEX_URL": "x",
        "pip_no_deps": "1",
        "_PIP_RUNNING_IN_SUBPROCESS": "1",
        "__PYVENV_LAUNCHER__": "x",
        "NETRC": "x",
        "HTTPS_PROXY": "http://proxy.example",
        "REQUESTS_CA_BUNDLE": "ca.pem",
        "PIPX_HOME": "x",
    }
    assert pip.pip_variables(environ) == {
        "HTTPS_PROXY": "http://proxy.example",
        "REQUESTS_CA_BUNDLE": "ca.pem",
        "PIPX_HOME": "x",
        "PIP_CONFIG_FILE": os.devnull,
        "NETRC": os.devnull,
    }


@needs_pip
def test_pip_cannot_build_anything(environment, tmp_path):
    ran = tmp_path / "ran"
    source = tmp_path / "source"
    source.mkdir()
    for name, content in source_files("demo", ran).items():
        (source / name).write_bytes(content)
    # A folder is named here, and --only-binary says nothing about those.
    arguments = ["install", "--dry-run", "--only-binary=:all:", str(source)]
    completed = pip.run_pip(
        environment, arguments, folder=tmp_path, environ=os.environ, timeout_s=120
    )
    assert completed.returncode != 0
    assert not ran.exists()
    subprocess.run([str(environment.python), "-m", "pip", *arguments], capture_output=True)  # noqa: S603
    assert ran.exists()  # which is why the hook is there


@pytest.mark.parametrize(
    "code",
    [
        "import subprocess, sys; subprocess.run([sys.executable, '-c', ''])",
        "import os; os.system('exit')",
        "import os, sys; os.spawnv(os.P_WAIT, sys.executable, ['python', '-c', ''])",
        "import os, sys; os.execv(sys.executable, ['python', '-c', ''])",
    ],
)
def test_the_hook_covers_the_ways_to_start_a_program(code, tmp_path):
    hook = pip._RUN_PIP.partition("runpy.run_module")[0]
    script = f"{hook}\ntry:\n    exec({code!r})\nexcept PermissionError as e:\n    print(e)\n"
    completed = subprocess.run(  # noqa: S603
        [sys.executable, "-I", "-c", script], cwd=tmp_path, capture_output=True, text=True
    )
    assert "start no other program" in completed.stdout


@needs_pip
def test_the_version_of_a_real_pip(environment):
    completed = subprocess.run(  # noqa: S603
        [str(environment.python), "-m", "pip", "--version"], capture_output=True, text=True
    )
    assert pip.require_pip(environment, os.environ) == completed.stdout.split()[1]


def test_an_environment_without_pip_is_told_how_to_get_it(tmp_path):
    import venv

    venv.create(tmp_path / "env", with_pip=False, symlinks=os.name != "nt")
    python = find_environment(str(tmp_path / "env"), os.environ)
    with pytest.raises(InstallError, match="no working pip.*-m ensurepip") as caught:
        pip.require_pip(python, os.environ)
    assert caught.value.kind == "tool"


@pytest.mark.parametrize(
    ("stdout", "returncode", "message"),
    [
        (b"pip 22.3.1 from x (python 3.12)\n", 0, "pip 22.3.1 is too old, 23.0 or later"),
        (b"pip 26.3 from x (python 3.12)\n", 1, "no working pip"),
        (b"", 0, "no working pip"),
        (b"hello\npip 26.3 from x\n", 0, "no working pip"),
        (b"pip 26..3 from x\n", 0, "cannot be read"),
    ],
)
def test_a_pip_that_cannot_be_used(monkeypatch, stdout, returncode, message):
    monkeypatch.setattr(
        pip.subprocess,
        "run",
        lambda argv, **kwargs: subprocess.CompletedProcess(argv, returncode, stdout, b""),
    )
    with pytest.raises(InstallError, match=message):
        pip.require_pip(RUNNING, {})


@pytest.mark.parametrize(
    ("error", "message"),
    [
        (subprocess.TimeoutExpired("pip", 7), "within 7 seconds"),
        (FileNotFoundError(2, "No such file"), "could not be started: No such file"),
    ],
)
def test_a_pip_that_does_not_finish(monkeypatch, tmp_path, error, message):
    def run(argv, **kwargs):
        raise error

    monkeypatch.setattr(pip.subprocess, "run", run)
    with pytest.raises(InstallError, match=message):
        pip.run_pip(RUNNING, ["--version"], folder=tmp_path, environ={}, timeout_s=7)


@pytest.mark.parametrize(
    ("stderr", "reason"),
    [
        (b"", "exit code 1"),
        (b"WARNING: x\n", "exit code 1"),
        (b"ERROR: first\nERROR: last\n\n", "last"),
        (b"ERROR: first\nERROR:\nTraceback\n", "first"),
        (b"ERROR: Exception:\nTraceback:\n  File x\nKeyError: 'y'\n", "KeyError: 'y'"),
        (b"ERROR: " + b"x" * 1000, "x" * 300),
        (b"ERROR: \xff\n", "\N{REPLACEMENT CHARACTER}"),
    ],
)
def test_why_pip_failed(stderr, reason):
    assert pip.failure(subprocess.CompletedProcess([], 1, b"", stderr)) == reason
