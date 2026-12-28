"""Which Bun is run, and what it gets to know."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

from boomstack.installers import bun as bun_installer
from boomstack.installers.bun import (
    examine,
    failure,
    find_bun,
    own_environment,
    shared_arguments,
)
from boomstack.installers.gate import InstallError
from tests.fixtures.bun import BUN, environment


@pytest.fixture
def project(tmp_path):
    folder = tmp_path / "project"
    folder.mkdir()
    return folder


def fake_bun(folder: Path, name: str = "bun.exe" if os.name == "nt" else "bun") -> Path:
    file = folder / name
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text("")
    file.chmod(0o755)
    return file


def test_bun_in_the_project_is_not_used(project, tmp_path, monkeypatch):
    monkeypatch.chdir(project)
    inside = [fake_bun(project), fake_bun(project / "node_modules" / ".bin")]
    real = fake_bun(tmp_path / "tools")
    path = os.pathsep.join(["", ".", *(str(file.parent) for file in inside), str(real.parent)])
    assert find_bun(project, {"PATH": path}) == real
    with pytest.raises(InstallError, match="not found") as caught:
        find_bun(project, {"PATH": str(project)})
    assert caught.value.kind == "tool"


@pytest.mark.skipif(os.name != "nt", reason="npm makes a link elsewhere")
def test_a_bun_from_npm_is_run_without_its_command_file(project, tmp_path):
    fake_bun(tmp_path / "npm", "bun.cmd")
    with pytest.raises(InstallError):
        find_bun(project, {"PATH": str(tmp_path / "npm")})
    real = fake_bun(tmp_path / "npm" / "node_modules" / "bun" / "bin")
    assert find_bun(project, {"PATH": str(tmp_path / "npm")}) == real


def test_bun_gets_a_home_of_its_own_and_finds_no_programs(tmp_path):
    env = own_environment(
        {
            "Path": "/usr/bin",
            "HOME": "/home/me",
            "USERPROFILE": "/home/me",
            "XDG_CONFIG_HOME": "/home/me/.config",
            "BUN_INSTALL_CACHE_DIR": "/home/me/cache",
            "BUN_OPTIONS": "--preload=./x.js",
            "NODE_OPTIONS": "--require=./x.js",
            "NODE_PATH": ".",
            "Bun_Config_Registry": "https://other.example",
            "NPM_CONFIG_USERCONFIG": "/home/me/.npmrc",
            "npm_config_@team:registry": "https://other.example",
            "HTTPS_PROXY": "http://proxy.example",
        },
        tmp_path,
    )
    # In both spellings, and empty if there is none: an ".env" in the project counts otherwise.
    proxies = {name.upper(): env.pop(name) for name in list(env) if "proxy" in name.lower()}
    assert proxies == {"HTTPS_PROXY": "http://proxy.example", "HTTP_PROXY": "", "NO_PROXY": ""}
    assert env.pop("BUN_CONFIG_SKIP_LOAD_LOCKFILE") == "0"
    assert set(env) == {
        "PATH",
        "HOME",
        "USERPROFILE",
        "XDG_CONFIG_HOME",
        "BUN_INSTALL",
        "BUN_INSTALL_CACHE_DIR",
    }
    assert all(Path(value).is_relative_to(tmp_path) for value in env.values())
    assert not Path(env["PATH"]).exists()
    assert list(Path(env["HOME"]).iterdir()) == []


def test_every_command_has_scripts_off_and_a_registry(tmp_path):
    arguments = shared_arguments("https://registry.example", tmp_path)
    assert "--ignore-scripts" in arguments
    assert "--registry=https://registry.example/" in arguments
    settings = next(a for a in arguments if a.startswith("--config=")).partition("=")[2]
    assert Path(settings).read_bytes() == b""
    with pytest.raises(InstallError) as caught:
        shared_arguments("http://registry.example", tmp_path)
    assert caught.value.kind == "usage"


@pytest.mark.parametrize(
    ("stderr", "reason"),
    [
        (b"Resolving\nerror: No version\nerror: x failed to resolve\n", "No version"),
        (b"error:   a \t b\r\n", "a b"),
        (b"something else", "exit code 1"),
        (b"\xff error: x", "exit code 1"),
        (b"error: " + b"x" * 1000, "x" * 300),
    ],
)
def test_the_reason_of_a_failure(stderr, reason):
    assert failure(subprocess.CompletedProcess([], 1, b"", stderr)) == reason


@pytest.mark.parametrize(
    ("answer", "message"),
    [
        (b"", "could not be started"),
        (b"[1, 2, 3]", "could not be started"),
        (b'["1.5.0"]', "could not be started"),
        (b'["x", "linux", "x64"]', "could not be started"),
        (b'["1.1.45", "linux", "x64"]', "too old: 1.2 or newer"),
        (b'["0.9.0", "linux", "x64"]', "too old"),
    ],
)
def test_a_bun_that_cannot_be_used(tmp_path, monkeypatch, answer, message):
    completed = subprocess.CompletedProcess([], 0, answer, b"")
    monkeypatch.setattr(bun_installer, "run_captured", lambda *_, **__: completed)
    with pytest.raises(InstallError, match=message) as caught:
        examine(Path("bun"), {}, tmp_path)
    assert caught.value.kind == "tool"


@pytest.mark.parametrize(
    ("answer", "trusted"),
    [
        (b"Default trusted dependencies (2):\r\n - a\r\n - @team/b\r\n", {"a", "@team/b"}),
        (b"Default trusted dependencies (0):\n", None),
        (b"", None),
        (subprocess.TimeoutExpired("bun", 30), None),
    ],
)
def test_the_packages_that_bun_trusts(tmp_path, monkeypatch, answer, trusted):
    def run(argv, **options):
        if argv[1] == "-e":
            answered = b'["1.5.0", "linux", "x64"]'
        elif isinstance(answer, bytes):
            answered = answer
        else:
            raise answer
        return subprocess.CompletedProcess(argv, 0, answered, b"")

    monkeypatch.setattr(bun_installer, "run_captured", run)
    assert examine(Path("bun"), {}, tmp_path).trusted == trusted


def test_a_program_that_does_not_start(tmp_path):
    with pytest.raises(InstallError, match="could not be started"):
        examine(tmp_path / "bun", {}, tmp_path)


@pytest.mark.skipif(BUN is None, reason="there is no Bun")
def test_a_real_bun_says_what_it_is(tmp_path):
    asked = subprocess.run([str(BUN), "--version"], capture_output=True, text=True, check=True)  # noqa: S603
    found = examine(BUN, environment(), tmp_path)
    assert found.version == asked.stdout.strip()
    assert "esbuild" in found.trusted
    assert "app-lib" not in found.trusted
    assert found.platform.os == ("win32" if os.name == "nt" else sys.platform)
