"""npm works out a tree in a folder of its own: nothing in the project changes, and nothing runs."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

from boomstack.ecosystems.npm.spec import PackageSpec, parse_spec
from boomstack.installers import node_project, npm_resolve, programs
from boomstack.installers import npm as npm_installer
from boomstack.installers.gate import InstallError
from boomstack.installers.node_project import Platform
from boomstack.installers.npm import Npm, environment_in, examine, failure, find_npm
from boomstack.installers.npm_resolve import read_project, resolve
from tests.fixtures.npm_registry import (
    HAS_NPM,
    LocalRegistry,
    creates,
    environment,
    files_below,
    serving,
    write_project,
)

EXAMINED = Npm(Path("npm"), "11.0.0", "prefix", "cache", None)
needs_npm = pytest.mark.skipif(not HAS_NPM, reason="there is no npm")
needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="there is no git")


@pytest.fixture
def registry(monkeypatch):
    # The real one has to use https.
    monkeypatch.setattr(npm_installer, "validate_registry_url", lambda url: url)
    with serving(LocalRegistry()) as served:
        yield served


@pytest.fixture
def project(tmp_path):
    return write_project(tmp_path / "app", {"name": "app", "version": "1.0.0"})


@pytest.fixture
def ask(registry, project, tmp_path):
    def run(spec, folder=None, **options):
        folder = folder or project
        environ = options.pop("environ", None) or environment(tmp_path / "home")
        return resolve(
            parse_spec(spec),
            folder,
            find_npm(folder, environ),
            **{"registry": registry.url, "environ": environ, "timeout_s": 60, **options},
        )

    return run


@needs_npm
def test_the_answer_is_what_npm_would_write_and_the_project_stays_as_it_is(
    ask, registry, project, tmp_path
):
    ran = tmp_path / "ran"
    hooks = {name: creates(ran) for name in ("preinstall", "install", "postinstall", "prepare")}
    registry.publish("app-lib", "1.0.0", dependencies={"helper": "^1.0.0"}, scripts=hooks)
    registry.publish("helper", "1.2.0", scripts=hooks)
    write_project(project, {"name": "app", "scripts": hooks})
    before = files_below(project)

    tree = ask("app-lib@1.0.0")
    assert files_below(project) == before
    assert not ran.exists()
    assert json.loads(tree.manifest)["dependencies"] == {"app-lib": "1.0.0"}
    assert set(tree.packages) == {"", "node_modules/app-lib", "node_modules/helper"}
    assert json.loads(tree.lockfile)["packages"] == tree.packages
    assert tree.lockfile_name == "package-lock.json"
    assert tree.npm.version[0].isdigit()
    asked = subprocess.run(
        ["node", "-p", "process.platform + ' ' + process.arch"],  # noqa: S607
        capture_output=True,
        text=True,
        check=True,
    )
    assert tree.npm.platform == Platform(*asked.stdout.split())


@needs_npm
@pytest.mark.parametrize("name", ["package-lock.json", "npm-shrinkwrap.json"])
def test_the_versions_in_the_lockfile_are_kept(ask, registry, project, name):
    registry.publish("helper", "1.0.0")
    write_project(project, {"name": "app", "dependencies": {"helper": "^1.0.0"}})
    lock = ask("helper@1.0.0").lockfile
    (project / name).write_bytes(lock)
    write_project(project, {"name": "app", "dependencies": {"helper": "^1.0.0"}})
    registry.publish("helper", "1.5.0")
    registry.publish("other", "1.0.0", dependencies={"helper": "^1.0.0"})
    tree = ask("other")
    assert tree.lockfile_name == name
    assert tree.packages["node_modules/helper"]["version"] == "1.0.0"


@needs_npm
def test_no_settings_of_the_project_or_the_person_are_used(ask, registry, project, tmp_path):
    registry.publish("@team/lib", "1.0.0", dependencies={"@team/helper": "1.0.0"})
    registry.publish("@team/helper", "1.0.0")
    with serving(LocalRegistry()) as other:
        lines = [f"registry={other.url}/", f"@team:registry={other.url}/", "ignore-scripts=false"]
        environ = environment(tmp_path / "home")
        for folder in (project, tmp_path / "home"):
            (folder / ".npmrc").write_text("\n".join(lines))
        environ |= {
            "npm_config_registry": other.url,
            "NPM_CONFIG_@team:registry": other.url,
            "npm_config_userconfig": str(project / ".npmrc"),
            "npm_config_package_lock": "false",
        }
        tree = ask("@team/lib", environ=environ)
        assert other.requests == []
    assert set(tree.packages) == {"", "node_modules/@team/helper", "node_modules/@team/lib"}


@needs_npm
@needs_git
def test_git_is_never_started(ask, registry, tmp_path):
    repository = write_project(tmp_path / "repository", {"name": "helper", "version": "1.0.0"})
    author = ["-c", "user.name=test", "-c", "user.email=test@example.invalid"]
    for arguments in (["init", "-q"], ["add", "."], [*author, "commit", "-q", "-m", "x"]):
        subprocess.run(["git", *arguments], cwd=repository, check=True)  # noqa: S603, S607
    registry.publish("app-lib", "1.0.0", dependencies={"helper": f"git+{repository.as_uri()}"})
    # npm without the setting tries to start the git that does not exist.
    reason = "come from a source repository|unknown git error|boomstack-.*no-git"
    with pytest.raises(InstallError, match=reason) as refused:
        ask("app-lib")
    assert refused.value.kind == "tool"


@needs_npm
@needs_git
def test_git_is_never_started_by_an_npm_without_a_setting_for_it(ask, registry, monkeypatch):
    monkeypatch.setitem(npm_installer._OWN_SETTINGS, "allow_git", "all")
    registry.publish("app-lib", "1.0.0", dependencies={"helper": f"git+{registry.url}/x.git"})
    with pytest.raises(InstallError, match="found no way to install app-lib@latest"):
        ask("app-lib")
    assert not any("x.git" in request for request in registry.requests)


@needs_npm
def test_workspaces_keep_what_they_need(ask, registry, project):
    for name in ("app-lib", "helper", "local-helper"):
        registry.publish(name, "1.0.0")
    write_project(project, {"workspaces": ["parts/*"], "dependencies": {"own": "file:own"}})
    write_project(
        project / "parts" / "one",
        {"name": "one", "version": "1.0.0", "dependencies": {"helper": "1.0.0"}},
    )
    own = {"name": "own", "version": "1.0.0", "dependencies": {"local-helper": "1.0.0"}}
    write_project(project / "own", own)
    write_project(project / "node_modules" / "ignored", {"name": "ignored"})
    tree = ask("app-lib")
    assert {place for place in tree.packages if place.startswith("node_modules/")} == {
        f"node_modules/{name}" for name in ("app-lib", "helper", "local-helper", "one", "own")
    }
    with pytest.raises(InstallError, match="is a workspace of") as refused:
        ask("app-lib", project / "parts" / "one")
    assert refused.value.kind == "usage"


@pytest.mark.parametrize("name", ["package.json", "package-lock.json"])
@pytest.mark.parametrize("dangling", [False, True])
def test_a_file_that_the_install_writes_is_no_link(project, tmp_path, name, dangling):
    target = tmp_path / "elsewhere"
    if not dangling:
        target.write_text("{}", encoding="utf-8")
    (project / name).unlink(missing_ok=True)
    try:
        (project / name).symlink_to(target)
    except OSError:
        pytest.skip("this account cannot make symbolic links")
    with pytest.raises(InstallError, match=f"{name} is a link") as refused:
        read_project(project)
    assert refused.value.kind == "usage"


@needs_npm
def test_a_project_beside_the_workspaces_is_one_of_its_own(ask, registry, project):
    registry.publish("app-lib", "1.0.0")
    write_project(project, {"workspaces": ["parts/*"]})
    example = write_project(project / "example", {"name": "example"})
    assert set(ask("app-lib", example).packages) == {"", "node_modules/app-lib"}


def _bring_an_npm(project: Path, ran: Path) -> None:
    """Make ``project`` one that names its own folder as the place where npm is."""
    folder = project / "own" / "node_modules" / "npm" / "bin"
    folder.mkdir(parents=True)
    for name in ("npm-cli.js", "npm-prefix.js"):
        code = f"require('fs').writeFileSync({json.dumps(str(ran))}, '')"
        (folder / name).write_text(code, encoding="utf-8")
    (project / ".npmrc").write_text("prefix=./own\n", encoding="utf-8")


@needs_npm
def test_a_project_cannot_bring_its_own_npm(ask, registry, project, tmp_path):
    registry.publish("app-lib", "1.0.0")
    ran = tmp_path / "ran"
    write_project(project, {"workspaces": ["parts/*"]})
    example = write_project(project / "example", {"name": "example"})
    _bring_an_npm(example, ran)
    assert set(ask("app-lib", example).packages) == {"", "node_modules/app-lib"}
    assert not ran.exists()


@needs_npm
def test_settings_of_a_project_do_not_reach_an_npm_that_runs_in_it(project, tmp_path):
    lines = ["omit[]=dev", "os=aix", "dry-run=true", "global=true", "ignore-scripts=false"]
    lines += [f"{name}={project.as_posix()}" for name in ("prefix", "cache", "script-shell")]
    lines += ["proxy=http://192.0.2.1", "https-proxy=http://192.0.2.1", "noproxy=registry.example"]
    lines += ["strict-ssl=false", "ignore-extension=false"]
    (project / ".npmrc").write_text("\n".join(lines), encoding="utf-8")
    environ, home = environment(tmp_path / "home"), tmp_path / "own"
    home.mkdir()
    npm = examine(find_npm(project, environ), project, environ, home)
    env = environment_in(project, npm, environ | {"NODE_ENV": "production"}, home)
    settings = programs.run_captured(
        [str(npm.path), "config", "list", "--json", "--long"],
        cwd=project,
        env=env,
        timeout_s=60,
        max_bytes=10**6,
    )
    found = json.loads(settings.stdout)
    assert (found["prefix"], found["cache"]) == (npm.prefix, npm.cache)
    assert (found["dry-run"], found["global"], found["ignore-scripts"]) == (False, False, True)
    assert found["include"] == ["dev", "optional", "peer"]
    # Older versions do not know these.
    assert found.get("os") in (None, npm.platform.os)
    assert found.get("ignore-extension", True) is True
    assert (found["proxy"], found["https-proxy"], found["strict-ssl"]) == (None, None, True)
    assert "".join(found["noproxy"]) == "127.0.0.1"  # as the person has it
    # The text "null" would be a certificate that fits no server, or a file with that name.
    assert (found["ca"], found["cafile"]) == (None, None)
    assert not os.path.exists(found["script-shell"])
    assert npm.prefix != project.as_posix()


def test_a_project_cannot_go_around_the_proxy_of_the_person(tmp_path):
    npm = Npm(tmp_path / "npm", "11.0.0", "prefix", "cache", None)
    for environ, expected in (({}, "none.invalid"), ({"NO_PROXY": "a.example"}, "a.example")):
        env = environment_in(tmp_path, npm, environ, tmp_path)
        assert env["npm_config_noproxy"] == expected


@needs_npm
def test_a_project_around_the_temporary_folder_has_no_part(
    ask, registry, project, tmp_path, monkeypatch
):
    registry.publish("app-lib", "1.0.0")
    around = write_project(tmp_path / "around", {"workspaces": ["*", "*/*", "**"]})
    monkeypatch.setattr(tempfile, "tempdir", str(around))
    assert set(ask("app-lib").packages) == {"", "node_modules/app-lib"}
    assert list(files_below(around)) == ["package.json"]


@needs_npm
@pytest.mark.parametrize(
    ("spec", "message"),
    [
        ("nobody-has-this", "found no way to install nobody-has-this@latest: Not Found"),
        ("app-lib@9.0.0", "No matching version found for app-lib@9.0.0"),
    ],
)
def test_what_npm_says_is_passed_on(ask, registry, spec, message):
    registry.publish("app-lib", "1.0.0")
    with pytest.raises(InstallError, match=message) as failed:
        ask(spec)
    assert failed.value.kind == "tool"


@pytest.mark.parametrize(
    ("output", "errors", "expected"),
    [
        (b'{"error": {"code": "E", "summary": "one\\n  two"}}', b"", "one two"),
        (b'{"error": {"code": "E", "summary": ""}}', b"", "exit code 1"),
        (b'{"error": "x"}', b"npm ERR! code E404\nnpm ERR! 404 Not Found\n", "404 Not Found"),
        (b"[]", b"npm error code X\nnpm error A complete log of this run\n", "exit code 1"),
        (b"", b"\xff", "exit code 1"),
        (b'{"error": {"code": "E", "summary": "' + b"x" * 999 + b'"}}', b"", "x" * 300),
    ],
)
def test_the_reason_npm_gives(output, errors, expected):
    completed = subprocess.CompletedProcess([], 1, output, errors)
    assert failure(completed) == expected


# Without npm


def refused(project, **options):
    spec = options.pop("spec", parse_spec("app-lib"))
    with pytest.raises(InstallError) as error:
        resolve(
            spec,
            project,
            project / "no-npm",
            **{"registry": "https://registry.example", "environ": {}, "timeout_s": 5, **options},
        )
    return error.value


@pytest.mark.parametrize("content", [b"", b"{oops", b"[]", b"[" * 5000])
def test_a_manifest_that_cannot_be_read(project, content):
    (project / "package.json").write_bytes(content)
    error = refused(project)
    assert (error.kind, "package.json is not" in str(error)) == ("usage", True)


def test_a_project_with_patches_for_its_packages(project):
    """npm 12 applies them after it has checked the archives, so after the scan."""
    write_project(project, {"name": "app", "patchedDependencies": {"helper": "helper.patch"}})
    error = refused(project)
    assert (error.kind, "has patches" in str(error)) == ("usage", True)


def test_a_folder_without_a_manifest(tmp_path):
    assert refused(tmp_path).kind == "usage"


def test_files_and_folders_have_a_limit(project, monkeypatch):
    write_project(project, {"workspaces": ["*"]})
    monkeypatch.setattr(node_project, "_MAX_MANIFESTS", 2)
    for number in range(4):
        write_project(project / "node_modules" / f"installed{number}", {})
    assert str(refused(project)) == "npm could not be started"
    for number in range(4):
        write_project(project / f"part{number}", {})
    assert "too many folders" in str(refused(project))
    monkeypatch.setattr(npm_resolve, "MAX_MANIFEST_BYTES", 5)
    assert "package.json is larger than" in str(refused(project))


@pytest.mark.parametrize(
    "spec",
    [
        PackageSpec("app & calc", "1.0.0", "version"),
        PackageSpec("app", "1.0.0 --global", "version"),
        PackageSpec("app", "file:x", "tag"),
        PackageSpec("app", "https://x.example/app.tgz", "tag"),
        PackageSpec("--global", "latest", "tag"),
        PackageSpec("-g", "1.0.0", "version"),
        PackageSpec("app", "^1.0.0", "version"),
    ],
)
def test_no_other_command_can_be_made(project, monkeypatch, spec):
    monkeypatch.setattr(npm_resolve, "examine", lambda *_: EXAMINED)
    monkeypatch.setattr(npm_resolve, "run_captured", lambda *_, **__: pytest.fail("it ran"))
    assert refused(project, spec=spec).kind == "usage"
    assert refused(project, registry="https://x.example/&calc").kind == "usage"


def test_scripts_are_off_twice(project, monkeypatch):
    asked = []

    def run(argv, **options):
        asked.append((argv, options["env"]))
        return subprocess.CompletedProcess(argv, 1, b"", b"")

    monkeypatch.setattr(npm_resolve, "examine", lambda *_: EXAMINED)
    monkeypatch.setattr(npm_resolve, "run_captured", run)
    refused(project, environ={"npm_config_ignore_scripts": "false"})
    [(argv, env)] = asked
    assert {"--ignore-scripts", "--package-lock-only"} < set(argv)
    assert env["npm_config_ignore_scripts"] == "true"
    assert os.path.isabs(env["npm_config_script_shell"])
    assert not os.path.exists(env["npm_config_script_shell"])


def test_an_npm_that_cannot_be_started(project):
    assert str(refused(project)) == "npm could not be started"


@pytest.mark.parametrize("answer", [b"", b"{}", b"[1]", b'["win32"]', b"["])
def test_an_unknown_platform_is_none(tmp_path, monkeypatch, answer):
    completed = subprocess.CompletedProcess([], 0, answer, b"")
    monkeypatch.setattr(npm_installer, "run_captured", lambda *_, **__: completed)
    name = "node.exe" if os.name == "nt" else "node"
    (tmp_path / name).touch()
    env = {"PATH": str(tmp_path)}
    assert npm_installer._platform(tmp_path / "npm", tmp_path, env) is None
    assert npm_installer._platform(tmp_path / "x" / "npm", tmp_path, {}) is None


@pytest.mark.parametrize(
    "answer",
    [
        b"",
        b"[]",
        b"{}",
        b'{"npm-version": "11.0.0", "prefix": null, "cache": "/x"}',
        b'{"npm-version": "11.0.0", "prefix": "here", "cache": "here"}',
        b'{"npm-version": "11", "prefix": "/x", "cache": "/x"}',
    ],
)
def test_an_npm_that_does_not_describe_itself_is_not_used(tmp_path, monkeypatch, answer):
    completed = subprocess.CompletedProcess([], 0, answer, b"")
    monkeypatch.setattr(npm_installer, "run_captured", lambda *_, **__: completed)
    with pytest.raises(InstallError, match="npm could not be started"):
        examine(tmp_path / "npm", tmp_path / "app", {}, tmp_path)


# Stopping a program


def test_output_is_cut(tmp_path):
    code = "import sys; print('x' * 5000); print('y', file=sys.stderr); sys.exit(3)"
    done = programs.run_captured(
        [sys.executable, "-c", code], cwd=tmp_path, env=os.environ, timeout_s=60, max_bytes=100
    )
    assert (done.returncode, done.stdout, done.stderr.strip()) == (3, b"x" * 100, b"y")


@pytest.mark.skipif(os.name != "nt", reason="npm is one program elsewhere")
def test_what_a_command_file_started_is_stopped_with_it(tmp_path):
    beat = tmp_path / "beat"
    code = "import sys, time\nwhile True:\n open(sys.argv[1], 'a').write('x')\n time.sleep(0.05)"
    (tmp_path / "beat.py").write_text(code)
    command = tmp_path / "npm.cmd"
    command.write_text(f'@"{sys.executable}" "{tmp_path / "beat.py"}" "{beat}"\n')
    with pytest.raises(subprocess.TimeoutExpired):
        programs.run_captured(
            [str(command)], cwd=tmp_path, env=os.environ, timeout_s=3, max_bytes=100
        )
    size = beat.stat().st_size
    assert size > 0
    time.sleep(0.5)
    assert beat.stat().st_size == size


@pytest.mark.skipif(os.name == "nt", reason="there are no groups of processes")
def test_what_a_program_started_is_stopped_with_it(tmp_path):
    """A version manager, for example, is a program that starts the real one."""
    beat = tmp_path / "beat"
    loop = "while :; do printf x >> beat; sleep 0.05; done"
    started = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired):
        programs.run_captured(
            ["/bin/sh", "-c", f"({loop}) & ({loop})"],
            cwd=tmp_path,
            env=os.environ,
            timeout_s=1,
            max_bytes=100,
        )
    assert time.monotonic() - started < 8
    size = beat.stat().st_size
    assert size > 0
    time.sleep(0.3)
    assert beat.stat().st_size == size


def test_a_timeout_of_npm_is_an_error(project, monkeypatch):
    def too_slow(argv, **options):
        raise subprocess.TimeoutExpired(argv, options["timeout_s"])

    monkeypatch.setattr(npm_resolve, "examine", lambda *_: EXAMINED)
    monkeypatch.setattr(npm_resolve, "run_captured", too_slow)
    error = refused(project)
    assert (error.kind, "within 5 seconds" in str(error)) == ("tool", True)
