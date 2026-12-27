"""Bun works out a tree in a folder of its own: nothing in the project changes, and nothing runs."""

import json
import subprocess

import pytest

from boomstack.ecosystems.npm.spec import PackageSpec, parse_spec
from boomstack.installers import bun as bun_installer
from boomstack.installers import bun_resolve
from boomstack.installers.bun import Bun
from boomstack.installers.bun_resolve import read_project, resolve
from boomstack.installers.gate import InstallError
from boomstack.installers.node_project import Platform
from tests.fixtures.bun import BUN, environment, release, run_bun, write_lock
from tests.fixtures.npm_registry import (
    LocalRegistry,
    creates,
    files_below,
    serving,
    write_project,
)

needs_bun = pytest.mark.skipif(BUN is None, reason="there is no Bun")
EXAMINED = Bun(BUN or "bun", "1.5.0", Platform("linux", "x64"))


@pytest.fixture
def registry(monkeypatch):
    # The real one has to use https.
    monkeypatch.setattr(bun_installer, "validate_registry_url", lambda url: url)
    with serving(LocalRegistry()) as served:
        yield served


@pytest.fixture
def project(tmp_path):
    return write_project(tmp_path / "app", {"name": "app", "version": "1.0.0"})


@pytest.fixture
def ask(registry, project):
    def run(spec, folder=None, **options):
        options = {
            "registry": registry.url,
            "environ": environment(),
            "timeout_s": 60,
            **options,
        }
        return resolve(parse_spec(spec), folder or project, BUN, **options)

    return run


def refused(project, spec="app-lib", **options) -> InstallError:
    if isinstance(spec, str):
        spec = parse_spec(spec)
    options = {
        "registry": "https://registry.example",
        "environ": environment(),
        "timeout_s": 60,
        **options,
    }
    with pytest.raises(InstallError) as caught:
        resolve(spec, project, BUN or "bun", **options)
    return caught.value


@needs_bun
def test_the_answer_is_what_bun_would_write_and_the_project_stays_as_it_is(
    ask, registry, project, tmp_path
):
    ran = tmp_path / "ran"
    hooks = {name: creates(ran) for name in ("preinstall", "install", "postinstall", "prepare")}
    registry.publish("app-lib", "1.0.0", dependencies={"helper": "^1.0.0"}, scripts=hooks)
    registry.publish("helper", "1.2.0", scripts=hooks)
    write_project(project, {"name": "app", "scripts": hooks, "trustedDependencies": ["helper"]})
    before = files_below(project)

    tree = ask("app-lib")
    assert files_below(project) == before == tree.before
    assert not ran.exists()
    assert json.loads(tree.manifest)["dependencies"] == {"app-lib": "1.0.0"}
    assert set(tree.lock.packages) == {("app-lib",), ("helper",)}

    # The same as Bun does in the project itself.
    run_bun(project, tmp_path / "home", registry.url, "add", "app-lib", "--exact")
    assert (project / "package.json").read_bytes() == tree.manifest
    assert (project / "bun.lock").read_bytes() == tree.lockfile


@needs_bun
def test_the_versions_in_the_lockfile_are_kept(ask, registry, project):
    registry.publish("helper", "1.0.0")
    wanted = {"name": "app", "dependencies": {"helper": "^1.0.0"}}
    write_project(project, wanted)
    lockfile = ask("helper@1.0.0").lockfile.replace(b'"helper": "1.0.0"', b'"helper": "^1.0.0"')
    (project / "bun.lock").write_bytes(lockfile)
    registry.publish("helper", "1.5.0")
    registry.publish("other", "1.0.0", dependencies={"helper": "^1.0.0"})
    assert ask("other").lock.packages[("helper",)].source == "1.0.0"
    (project / "bun.lock").unlink()
    assert ask("other").lock.packages[("helper",)].source == "1.5.0"


@needs_bun
def test_the_lockfile_of_npm_is_taken_over(ask, registry, project):
    registry.publish("helper", "1.0.0")
    dist = registry.manifests["helper"]["1.0.0"]["dist"]
    registry.publish("helper", "1.5.0")
    registry.publish("other", "1.0.0")
    dependencies = {"helper": "^1.0.0"}
    write_project(project, {"name": "app", "dependencies": dependencies})
    entry = {"version": "1.0.0", "resolved": dist["tarball"], "integrity": dist["integrity"]}
    packages = {"": {"name": "app", "dependencies": dependencies}, "node_modules/helper": entry}
    lock = {"name": "app", "lockfileVersion": 3, "requires": True, "packages": packages}
    (project / "package-lock.json").write_text(json.dumps(lock))
    tree = ask("other")
    assert set(tree.before) == {"package.json", "package-lock.json"}
    assert tree.lock.packages[("helper",)].source == "1.0.0"


@needs_bun
@pytest.mark.parametrize("place", ["project", "home", "around"])
def test_no_settings_are_used(ask, registry, project, tmp_path, place):
    """A bunfig.toml can start a script, and in the home folder also if another one is named."""
    ran = tmp_path / "ran"
    script = tmp_path / "first.js"
    script.write_text(f"require('fs').writeFileSync({json.dumps(str(ran))}, '')")
    registry.publish("@team/lib", "1.0.0", dependencies={"@team/helper": "1.0.0"})
    registry.publish("@team/helper", "1.0.0")
    home = tmp_path / "me"
    home.mkdir()
    folder = {"project": project, "home": home, "around": tmp_path}[place]
    with serving(LocalRegistry()) as other:
        settings = (
            f'preload = ["{script.as_posix()}"]\n[install]\nregistry = "{other.url}/"\n'
            f'[install.scopes]\nteam = "{other.url}/"\n'
            f'[install.security]\nscanner = "{script.as_posix()}"\n'
        )
        for name in ("bunfig.toml", ".bunfig.toml"):
            (folder / name).write_text(settings)
        lines = f"registry={other.url}/\n@team:registry={other.url}/\n"
        (folder / ".npmrc").write_text(lines)
        (folder / ".env").write_text(f"BUN_CONFIG_REGISTRY={other.url}/\n")
        variables = dict.fromkeys(("HOME", "USERPROFILE", "XDG_CONFIG_HOME"), str(home)) | {
            "BUN_CONFIG_REGISTRY": other.url,
            "npm_config_registry": other.url,
            "NPM_CONFIG_USERCONFIG": str(folder / ".npmrc"),
            "BUN_OPTIONS": f"--preload={script}",
        }
        tree = ask("@team/lib", environ=environment() | variables)
        assert other.requests == []
    assert not ran.exists()
    assert set(tree.lock.packages) == {("@team/lib",), ("@team/helper",)}


@needs_bun
@pytest.mark.parametrize("source", ["git+https://127.0.0.1:9/x.git", "git+ssh://git@127.0.0.1/x"])
def test_repositories_are_not_fetched(registry, project, source):
    registry.publish("app-lib", "1.0.0", dependencies={"helper": source})
    reason = str(refused(project, registry=registry.url))
    assert "Bun found no way to install app-lib@latest" in reason


@needs_bun
@pytest.mark.parametrize("spec", ["missing", "app-lib@9.9.9", "app-lib@beta"])
def test_what_does_not_exist_is_a_failure(registry, project, spec):
    registry.publish("app-lib", "1.0.0")
    error = refused(project, spec, registry=registry.url)
    assert error.kind == "tool"
    assert "exit code" not in str(error)


# Workspaces


@needs_bun
def test_workspaces_are_planned_with_their_own_packages(ask, registry, project):
    for version in ("1.0.0", "2.0.0"):
        registry.publish("helper", version)
    registry.publish("app-lib", "1.0.0")
    write_project(project, {"name": "app", "workspaces": ["parts/*"]})
    for name, version in (("one", "1.0.0"), ("two", "2.0.0")):
        part = {"name": name, "version": "1.0.0", "dependencies": {"helper": version}}
        write_project(project / "parts" / name, part)
    write_project(project / "node_modules" / "installed", {"name": "installed"})
    tree = ask("app-lib")
    assert set(tree.before) == {"package.json", "parts/one/package.json", "parts/two/package.json"}
    found = {(package.name, package.source) for package in tree.lock.packages.values()}
    assert {("helper", "1.0.0"), ("helper", "2.0.0"), ("one", "workspace:parts/one")} < found


@needs_bun
def test_a_single_workspace_is_refused_but_not_a_folder_that_only_lies_there(
    ask, registry, project
):
    registry.publish("app-lib", "1.0.0")
    workspaces = {"packages": ["parts/*", "!parts/other"]}
    write_project(project, {"name": "app", "workspaces": workspaces})
    inside = write_project(project / "parts" / "one", {"name": "one"})
    beside = write_project(project / "elsewhere", {"name": "elsewhere"})
    before = files_below(project)
    error = refused(inside, registry=registry.url)
    assert (error.kind, "is a workspace of" in str(error)) == ("usage", True)
    assert ("app-lib",) in ask("app-lib", beside).lock.packages
    assert files_below(project) == before


@needs_bun
def test_a_project_around_the_temporary_folder_is_left_alone(ask, registry, tmp_path, monkeypatch):
    registry.publish("app-lib", "1.0.0")
    around = write_project(tmp_path / "around", {"name": "around", "workspaces": ["**"]})
    before = files_below(around)
    monkeypatch.setattr("tempfile.tempdir", str(around))
    assert ("app-lib",) in ask("app-lib").lock.packages
    assert files_below(around) == before


# Projects that are refused before Bun works on them


@pytest.mark.parametrize(
    ("files", "manifest", "message"),
    [
        ({"bun.lockb": ""}, {}, "bun.lockb is not supported"),
        ({"pnpm-lock.yaml": "", "pnpm-workspace.yaml": ""}, {}, "pnpm-workspace.yaml is not"),
        ({}, {"patchedDependencies": {"helper@1.0.0": "x.patch"}}, "has patches"),
        ({"package.json": "{"}, None, "not valid JSON"),
        ({"package.json": "[]"}, None, "not a JSON object"),
    ],
)
def test_what_is_not_supported_is_said(tmp_path, files, manifest, message):
    project = tmp_path / "app"
    write_project(project, manifest or {})
    for name, content in files.items():
        (project / name).write_text(content)
    error = refused(project)
    assert error.kind == "usage"
    assert message in str(error)


def test_only_the_first_lockfile_is_read(project):
    for name in ("yarn.lock", "package-lock.json", "bun.lockb", "bun.lock"):
        (project / name).write_text(name)
    assert set(read_project(project)) == {"package.json", "bun.lock"}
    for name in ("bun.lock", "bun.lockb"):
        (project / name).unlink()
    assert set(read_project(project)) == {"package.json", "package-lock.json"}


@pytest.mark.parametrize("name", ["package.json", "bun.lock", "yarn.lock"])
def test_a_link_is_not_followed(project, tmp_path, name):
    target = tmp_path / "secret"
    target.write_text("{}")
    (project / name).unlink(missing_ok=True)
    try:
        (project / name).symlink_to(target)
    except OSError:
        pytest.skip("this account cannot make symbolic links")
    with pytest.raises(InstallError, match="is a link"):
        read_project(project)


def test_a_folder_without_a_manifest_is_no_project(tmp_path):
    assert refused(tmp_path).kind == "usage"


# What Bun is asked, and what it answers


@pytest.mark.parametrize(
    "spec",
    [
        PackageSpec("app & calc", "1.0.0", "version"),
        PackageSpec("app", "1.0.0 --global", "version"),
        PackageSpec("app", "file:x", "tag"),
        PackageSpec("app", "https://x.example/app.tgz", "tag"),
        PackageSpec("--global", "latest", "tag"),
        PackageSpec("app", "^1.0.0", "version"),
    ],
)
def test_no_other_command_can_be_made(project, monkeypatch, spec):
    monkeypatch.setattr(bun_resolve, "examine", lambda *_: EXAMINED)
    monkeypatch.setattr(bun_resolve, "run_captured", lambda *_, **__: pytest.fail("it ran"))
    assert refused(project, spec).kind == "usage"


@pytest.fixture
def answers(project, monkeypatch):
    """Stands in for Bun: writes files, and ends with this code and these words."""

    def answer(files, code=0, stderr=b""):
        def run(argv, *, cwd, **options):
            for name, content in files.items():
                (cwd / name).write_bytes(content)
            return subprocess.CompletedProcess(argv, code, b"", stderr)

        monkeypatch.setattr(bun_resolve, "examine", lambda *_: EXAMINED)
        monkeypatch.setattr(bun_resolve, "run_captured", run)
        return refused(project)

    return answer


def test_answers_that_cannot_be_used(answers, project):
    good = write_lock({"app-lib": release("app-lib")})
    (project / "yarn.lock").write_text("# yarn")
    assert "could not be prepared" in str(answers({}))
    assert "did not say what it would install" in str(answers({"bun.lock": b"{"}))
    assert "404" in str(answers({}, 1, b"error: GET x - 404\n"))
    assert "would also change yarn.lock" in str(answers({"bun.lock": good, "yarn.lock": b""}))
    # As Bun 1.2 writes the character U+0000.
    assert "not valid JSON" in str(answers({"bun.lock": good, "package.json": b'{"a": "\\x00"}'}))
    patched = write_lock({}, patchedDependencies={"a@1.0.0": "x"})
    assert "has patches" in str(answers({"bun.lock": patched}))
    ignored = answers({"bun.lock": good}, 0, b"warn: Ignoring lockfile\n")
    assert (ignored.kind, "cannot read" in str(ignored)) == ("usage", True)


@needs_bun
def test_a_broken_lockfile_is_not_thrown_away(registry, project):
    registry.publish("app-lib", "1.0.0")
    (project / "bun.lock").write_text("{ nonsense")
    assert "cannot read the bun.lock" in str(refused(project, registry=registry.url))


def test_bun_is_stopped_after_a_time(project, monkeypatch):
    monkeypatch.setattr(bun_resolve, "examine", lambda *_: EXAMINED)

    def run(argv, **options):
        raise subprocess.TimeoutExpired(argv, options["timeout_s"])

    monkeypatch.setattr(bun_resolve, "run_captured", run)
    assert "within 60 seconds" in str(refused(project))
