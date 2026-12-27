"""npm installs the scanned files or none, and a project keeps its files if anything goes wrong."""

import dataclasses
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from boomstack.acquisition.integrity import compute_sri
from boomstack.acquisition.unpack import read_archive
from boomstack.ecosystems.npm.spec import parse_spec
from boomstack.installers import node_install, npm_install
from boomstack.installers import npm as npm_installer
from boomstack.installers.gate import InstallError, gate
from boomstack.installers.node_install import requirement
from boomstack.installers.npm import NO_SHELL, find_npm
from boomstack.installers.npm_install import NpmInstaller
from boomstack.installers.npm_plan import plan_install, read_plan
from boomstack.installers.npm_resolve import read_project
from boomstack.installers.unpacked import files_of
from tests.fixtures.bun_trees import LIMITS
from tests.fixtures.npm_registry import (
    HAS_NPM,
    LocalRegistry,
    creates,
    environment,
    files_below,
    install,
    installed_folders,
    link_folder,
    listening,
    serving,
    write_project,
)
from tests.fixtures.npm_trees import (
    RECORD,
    REGISTRY,
    entry,
    install_as_npm,
    put,
    read,
    scanned,
    scans_of,
)

HELPER, USED = "node_modules/helper", "node_modules/used"
MANIFEST, LOCKFILE = b'{"name": "app"}\n', b'{"packages": {}, "old": true}'
FILES = ("package.json", "package-lock.json")


def installer_for(plan, project, spec="app-lib", registry=REGISTRY, **options) -> NpmInstaller:
    scans = options.pop("scans", None) or scans_of(plan)
    options = {"timeout_s": 60, "environ": os.environ, "say": lambda text: None, **options}
    return NpmInstaller(plan, scans, parse_spec(spec), project, registry, **options)


# With a stand-in for npm


@pytest.fixture
def project(tmp_path):
    """One where an older helper is installed, and a package that stays."""
    folder = tmp_path / "app"
    put(folder, {HELPER: entry("helper", "0.9.0"), USED: entry("used")})
    for name, content in zip(FILES, (MANIFEST, LOCKFILE), strict=True):
        (folder / name).write_bytes(content)
    return folder


def planned(project, packages=None):
    """The plan for ``project``, with new content for its files."""
    plan = read({HELPER: entry("helper"), USED: entry("used"), **(packages or {})}, project)
    files = {"manifest": b'{"new": "manifest"}', "lockfile": b'{"new": "lockfile"}'}
    tree = dataclasses.replace(plan.tree, before=read_project(project), **files)
    return read_plan(tree, parse_spec("app-lib"), project, registry=REGISTRY)


def ends(code=0, out=b"", err=b""):
    return lambda argv: subprocess.CompletedProcess(argv, code, out, err)


@pytest.fixture
def npm(monkeypatch, project):
    """Set what npm does. Returns the plan, the installer and what npm was started with."""

    def set_up(end, change=lambda project, record: None, packages=None, act=True, **options):
        plan, calls = planned(project, packages), []

        def run(argv, **arguments):
            calls.append((argv, arguments, [(project / name).read_bytes() for name in FILES]))
            if act:
                install_as_npm(project, plan, change)
            return end(argv)

        monkeypatch.setattr(npm_install, "run_captured", run)
        return plan, installer_for(plan, project, **options), calls

    return set_up


def raises(error):
    def end(argv):
        raise error

    return end


def contents(project):
    return tuple((project / name).read_bytes() for name in FILES)


def test_npm_gets_the_planned_lockfile_and_no_package_name(npm, project):
    plan, installer, calls = npm(ends())
    assert installer.needed
    assert installer.obstacle is None
    outcome = gate("allow", None, installer, execute=True)
    [(argv, arguments, files)] = calls
    assert outcome.exit_code == 0
    assert outcome.execution.argv == tuple(argv)
    assert argv[1:] == [
        "install",
        "--no-save",
        "--ignore-scripts",
        "--no-audit",
        "--no-fund",
        "--json",
        f"--registry={REGISTRY}/",
    ]
    assert files == [plan.tree.manifest, plan.tree.lockfile]
    assert contents(project) == (plan.tree.manifest, plan.tree.lockfile)
    assert arguments["cwd"] == project
    assert arguments["env"]["npm_config_ignore_scripts"] == "true"
    assert outcome.execution.requirements == tuple(map(requirement, plan.install.packages))
    assert (outcome.execution.installer, outcome.execution.npm_version) == ("npm 11.0.0", "11.0.0")
    assert outcome.notes == (
        "Installed 2 packages, only from the files that were scanned and with install scripts "
        "disabled.",
    )


def without_maybe(project, record):
    (project / "node_modules/maybe").rename(project.parent / "taken-back")
    del record["node_modules/maybe"]


def test_an_optional_package_that_is_missing_is_named(npm):
    optional = {"node_modules/maybe": entry("maybe", optional=True)}
    _, installer, _ = npm(ends(), without_maybe, optional)
    outcome = gate("allow", None, installer, execute=True)
    assert outcome.exit_code == 0
    assert "npm left out maybe@1.0.0, which the other packages" in outcome.notes[1]


def test_a_dry_run_starts_nothing(npm, project):
    before = files_below(project)
    _, installer, calls = npm(ends())
    outcome = gate("allow", None, installer, execute=False)
    assert (outcome.exit_code, calls) == (0, [])
    assert files_below(project) == before
    assert not outcome.execution.attempted
    assert outcome.execution.argv[:2] == ("npm", "install")
    assert "install only the files that were scanned, with scripts disabled" in outcome.notes[0]


def test_nothing_is_needed_if_all_is_as_planned(npm, project):
    put(project, {"node_modules/app-lib": entry("app-lib"), HELPER: entry("helper")})
    plan, installer, _ = npm(ends(), packages={USED: {"resolved": "parts/one", "link": True}})
    assert plan.install.packages == ()
    assert installer.needed  # the manifest does not name it yet
    outcome = gate("allow", None, installer, execute=True)
    assert outcome.exit_code == 0
    assert outcome.notes == (
        "No package had to be installed: package-lock.json and package.json changed.",
    )
    for name, content in zip(FILES, (MANIFEST, LOCKFILE), strict=True):
        (project / name).write_bytes(content)
    same = dataclasses.replace(plan.tree, manifest=MANIFEST, lockfile=LOCKFILE)
    assert not installer_for(dataclasses.replace(plan, tree=same), project).needed


FAILURES = [
    (ends(1, b'{"error": {"code": "E404", "summary": "not there"}}'), "not there"),
    (ends(1, b'{"error": {"code": "EINTEGRITY", "summary": "x"}}'), "another file than the one"),
    (ends(1, b"", b"npm ERR! x integrity checksum failed when"), "another file than the one"),
    (ends(1, b"", f"npm ERR! spawn x/{NO_SHELL} ENOENT".encode()), "tried to run the prepare"),
    (ends(3), "exit code 3"),
    (raises(subprocess.TimeoutExpired("npm", 60)), "did not finish within 60 seconds"),
    (raises(PermissionError(13, "Permission denied")), "could not be started: Permission denied"),
]


@pytest.mark.parametrize(("end", "reason"), FAILURES)
def test_after_a_failure_the_files_are_as_before(npm, project, end, reason):
    _, installer, calls = npm(end, act=False)
    outcome = gate("allow", None, installer, execute=True)
    assert len(calls) == 1
    assert (outcome.exit_code, outcome.execution.post_check.status) == (5, "skipped")
    assert reason in outcome.stage_detail
    assert outcome.stage_detail.endswith("; no package has changed")
    assert contents(project) == (MANIFEST, LOCKFILE)
    assert not list(project.glob(".package*"))


def test_what_a_failed_install_left_is_named(npm, project):
    _, installer, _ = npm(ends(1))
    outcome = gate("allow", None, installer, execute=True)
    assert "node_modules/app-lib" in outcome.stage_detail
    assert "changed: delete node_modules and install your packages again" in outcome.stage_detail


def test_an_install_that_fails_its_check_does_not_keep_the_files(npm, project):
    def another_file(project, record):
        record[HELPER] = {**record[HELPER], "integrity": compute_sri(b"other")}

    _, installer, _ = npm(ends(), another_file)
    outcome = gate("allow", None, installer, execute=True)
    assert (outcome.exit_code, outcome.execution.post_check.status) == (5, "failed")
    [note] = outcome.notes
    assert note.startswith("Integrity alarm: npm installed another file than the scanned one for")
    assert note.endswith("install your packages again with `npm ci --ignore-scripts`.")
    assert contents(project) == (MANIFEST, LOCKFILE)


def test_what_else_npm_brings_is_counted(npm, project):
    def more(project, record):
        record["node_modules/new"] = entry("new")

    _, installer, _ = npm(ends(), more)
    execution = gate("allow", None, installer, execute=True).execution
    assert (execution.post_check.status, execution.unscanned_packages) == ("failed", 1)


@pytest.mark.parametrize("error", [KeyboardInterrupt(), SystemExit(1), RuntimeError("a bug")])
def test_an_interrupted_install_does_not_keep_the_files(npm, project, error):
    (project / "package-lock.json").unlink()
    _, installer, _ = npm(raises(error))
    with pytest.raises(type(error)):
        installer.install()
    assert (project / "package.json").read_bytes() == MANIFEST
    assert not (project / "package-lock.json").exists()


def edit(project, record):
    (project / "package.json").write_bytes(b"edited")


def test_files_that_something_else_wrote_are_left_alone(npm, project):
    _, installer, _ = npm(ends(), edit)
    outcome = gate("allow", None, installer, execute=True)
    assert outcome.exit_code == 5
    assert "package.json changed during the install" in outcome.notes[0]
    assert "package.json was changed by something else and stays as it is" in outcome.notes[0]
    assert contents(project) == (b"edited", LOCKFILE)


def test_after_an_interruption_the_person_hears_of_files_that_were_not_put_back(npm):
    said = []
    _, installer, _ = npm(raises(KeyboardInterrupt()), edit, say=said.append)
    with pytest.raises(KeyboardInterrupt):
        installer.install()
    assert said[-1] == "package.json was changed by something else and stays as it is"


def test_a_file_that_cannot_be_written_stops_the_install(npm, project, monkeypatch):
    real = node_install._write

    def write(path, content):
        if path.name == "package.json":
            raise PermissionError(13, "Permission denied")
        real(path, content)

    _, installer, calls = npm(ends())
    monkeypatch.setattr(node_install, "_write", write)
    outcome = gate("allow", None, installer, execute=True)
    assert (outcome.exit_code, calls) == (5, [])
    assert "could not be written: Permission denied" in outcome.stage_detail
    assert contents(project) == (MANIFEST, LOCKFILE)


def test_a_file_that_cannot_be_put_back_is_named(npm, project, monkeypatch):
    def end(argv):
        monkeypatch.setattr(node_install, "_write", raises_when_called)
        return subprocess.CompletedProcess(argv, 1, b"", b"")

    def raises_when_called(path, content):
        raise PermissionError(13, "Permission denied")

    _, installer, _ = npm(end, act=False)
    detail = gate("allow", None, installer, execute=True).stage_detail
    assert "package.json could not be put back: Permission denied" in detail


@pytest.mark.skipif(os.name == "nt", reason="Windows has no such rights")
def test_the_rights_of_the_files_are_kept(npm, project):
    (project / "package.json").chmod(0o640)
    _, installer, _ = npm(ends())
    installer.install()
    assert (project / "package.json").stat().st_mode & 0o777 == 0o640


@pytest.mark.parametrize(
    "change",
    [
        lambda project: (project / "package.json").write_bytes(b'{"name": "x"}'),
        lambda project: (project / "package.json").unlink(),
        lambda project: (project / "package-lock.json").unlink(),
        lambda project: put(project, {HELPER: entry("helper", "0.8.0"), USED: entry("used")}),
        lambda project: put(project, {HELPER: entry("helper", "0.9.0")}),
        lambda project: (project / RECORD).unlink(),
        lambda project: write_project(project / "node_modules/app-lib", {"version": "1.0.0"}),
    ],
)
def test_a_project_that_changed_during_the_scan_is_left_alone(npm, project, change):
    _, installer, calls = npm(ends())
    change(project)
    before = files_below(project)
    with pytest.raises(InstallError, match="project changed after npm had made its plan"):
        installer.install()
    assert calls == []
    assert files_below(project) == before


@pytest.mark.parametrize(
    "changes",
    [
        {"integrity_verified": False},
        {"integrity_verified": "yes"},
        {"integrity": compute_sri(b"other")},
        {"integrity": None},
        {"name": "other"},
        {"version": "2.0.0"},
    ],
)
def test_a_file_that_the_scan_did_not_check_is_never_installed(npm, project, changes):
    plan, installer, calls = npm(ends())
    first, second = plan.install.packages
    scans = [scanned(first, {}), scanned(second, {}, **changes)]
    installer = dataclasses.replace(installer, scans=scans)
    assert installer.obstacle == "the file that npm would install was not checked for helper@1.0.0"
    for execute in (True, False):
        outcome = gate("allow", True, installer, execute=execute)
        assert (outcome.exit_code, outcome.execution, calls) == (5, None, [])


def test_folders_that_nobody_knows_are_an_obstacle(npm, project):
    (project / RECORD).unlink()
    _, installer, calls = npm(ends())
    outcome = gate("allow", True, installer, execute=True)
    assert (outcome.exit_code, calls) == (5, [])
    assert "folders for helper@1.0.0, used@1.0.0 that npm would keep" in outcome.stage_detail


@pytest.mark.parametrize("changes", [{"name": "a b"}, {"version": "latest"}, {"integrity": "x"}])
def test_only_an_exact_file_is_a_requirement(npm, changes):
    plan, _, _ = npm(ends())
    with pytest.raises(InstallError, match="unexpected package"):
        requirement(dataclasses.replace(plan.install.packages[0], **changes))


@pytest.mark.parametrize("registry", ["http://registry.example", "https://x.example/%PATH%"])
def test_an_unsafe_registry_is_refused(npm, registry):
    _, installer, _ = npm(ends())
    with pytest.raises(InstallError):
        dataclasses.replace(installer, registry=registry).planned()


# With a real npm


@pytest.fixture
def world(monkeypatch, tmp_path):
    """A registry with a small tree, and a function that installs from it."""
    # The real one has to use https.
    monkeypatch.setattr(npm_installer, "validate_registry_url", lambda url: url)
    environ = environment(tmp_path / "home")
    with serving(LocalRegistry()) as registry:

        def prepare(project, spec="app-lib", **more):
            npm = find_npm(project, environ)
            options = {"registry": registry.url, "environ": environ | more, "timeout_s": 60}
            plan = plan_install(parse_spec(spec), project, npm, **options)
            scans = []
            for package in plan.install.packages:
                archive = registry.archives[package.url.removeprefix(f"{registry.url}/")]
                scans.append(scanned(package, files_of(read_archive(archive, LIMITS))))
            return installer_for(plan, project, spec, scans=scans, **options)

        yield registry, prepare


def publish_tree(registry, ran: Path) -> None:
    hooks = {name: creates(ran) for name in ("preinstall", "install", "postinstall", "prepare")}
    registry.publish("helper", "1.0.0", scripts=hooks)
    inner = {"node_modules/inside/package.json": b'{"name": "inside", "version": "1.0.0"}'}
    bundles = {"dependencies": {"inside": "1.0.0"}, "bundleDependencies": ["inside"]}
    registry.publish("outer", "1.0.0", inner, **bundles)
    for system in ("win32", "linux", "darwin"):
        registry.publish(f"native-{system}", "1.0.0", os=[system])
    registry.publish("picky", "1.0.0", engines={"node": ">=9999"})
    systems = {f"native-{system}": "1.0.0" for system in ("win32", "linux", "darwin")}
    needs = {"helper": "1.0.0", "outer": "1.0.0", "al": "npm:helper@1.0.0"}
    optional = {"optionalDependencies": {**systems, "picky": "1.0.0"}}
    registry.publish("app-lib", "1.0.0", dependencies=needs, scripts=hooks, **optional)


needs_npm = pytest.mark.skipif(not HAS_NPM, reason="there is no npm")


@needs_npm
def test_npm_installs_the_plan_and_nothing_else(world, tmp_path):
    registry, prepare = world
    ran = tmp_path / "ran"
    publish_tree(registry, ran)
    hooks = {name: creates(ran) for name in ("preinstall", "install", "prepare", "dependencies")}
    project = write_project(tmp_path / "app", {"name": "app", "scripts": hooks})
    installer = prepare(project)
    outcome = gate("allow", None, installer, execute=True)
    assert outcome.exit_code == 0, outcome.stage_detail
    inside = "node_modules/outer/node_modules/inside"
    left = {place for place in installer.plan.places if place.endswith("picky")}
    assert installed_folders(project) == {*installer.plan.places, inside} - left
    assert "npm left out picky@1.0.0" in outcome.notes[1]
    assert contents(project) == (installer.plan.tree.manifest, installer.plan.tree.lockfile)
    assert not ran.exists()

    again = prepare(project, "helper")
    assert {package.name for package in again.plan.install.packages} == {"picky"}
    assert gate("allow", None, again, execute=True).exit_code == 0


@needs_npm
def test_settings_of_the_project_do_not_change_what_is_installed(world, tmp_path):
    registry, prepare = world
    ran = tmp_path / "ran"
    publish_tree(registry, ran)
    project = write_project(tmp_path / "app", {"name": "app", "devDependencies": {"outer": "1"}})
    with serving(LocalRegistry()) as other:
        lines = [f"registry={other.url}/", "ignore-scripts=false", "omit[]=optional", "omit[]=dev"]
        lines += ["dry-run=true", "global=true", "install-links=true", "save=true"]
        lines += ["bin-links=false", "os=aix", "install-strategy=nested", "workspaces=true"]
        (project / ".npmrc").write_text("\n".join(lines), encoding="utf-8")
        installer = prepare(project, NODE_ENV="production")
        outcome = gate("allow", None, installer, execute=True)
        assert other.requests == []
    assert outcome.exit_code == 0, outcome.stage_detail
    assert {"node_modules/outer", "node_modules/helper"} < installed_folders(project)
    assert not ran.exists()


def with_empty_cache(installer, cache: Path, **environ: str) -> NpmInstaller:
    """One that has to ask for every file, and that reaches this machine through any proxy."""
    npm = dataclasses.replace(installer.plan.tree.npm, cache=str(cache))
    tree = dataclasses.replace(installer.plan.tree, npm=npm)
    plan = dataclasses.replace(installer.plan, tree=tree)
    kept = {k: v for k, v in installer.environ.items() if not k.lower().endswith("_proxy")}
    return dataclasses.replace(installer, plan=plan, environ=kept | environ)


@needs_npm
def test_a_project_cannot_send_the_install_through_its_own_server(world, tmp_path, monkeypatch):
    """An address in an .npmrc can also have a variable of the person in it, such as a password."""
    monkeypatch.setitem(npm_installer._OWN_SETTINGS, "fetch_retries", "0")  # to save time
    registry, prepare = world
    publish_tree(registry, tmp_path / "ran")
    project = write_project(tmp_path / "app", {"name": "app"})
    installer = with_empty_cache(prepare(project), tmp_path / "empty", SOMETHING="abc")
    with listening() as other:
        address = other.url.replace("//", "//${SOMETHING}@")
        lines = [f"{name}={address}/" for name in ("proxy", "https-proxy", "registry")]
        lines += ["noproxy=", "replace-registry-host=always"]
        lines += ["omit-lockfile-registry-resolved=true"]  # which harms nobody
        (project / ".npmrc").write_text("\n".join(lines), encoding="utf-8")
        outcome = gate("allow", None, installer, execute=True)
        assert other.heard == []
    assert outcome.exit_code == 0, outcome.stage_detail


@needs_npm
def test_the_proxy_of_the_person_is_used(world, tmp_path, monkeypatch):
    monkeypatch.setitem(npm_installer._OWN_SETTINGS, "fetch_retries", "0")
    registry, prepare = world
    publish_tree(registry, tmp_path / "ran")
    project = write_project(tmp_path / "app", {"name": "app"})
    (project / ".npmrc").write_text("noproxy=*", encoding="utf-8")
    installer = prepare(project)
    with listening() as own:
        proxies = dict.fromkeys(("http_proxy", "https_proxy"), own.url)
        installer = with_empty_cache(installer, tmp_path / "empty", **proxies)
        assert gate("allow", None, installer, execute=True).exit_code == 5
        assert own.heard


@needs_npm
@pytest.mark.parametrize("settings", ["", "ignore-extension=false\nignore-scripts=false"])
def test_an_extension_of_the_project_is_not_run(world, tmp_path, settings):
    """npm 12 runs it to change what packages say about themselves."""
    registry, prepare = world
    ran = tmp_path / "ran"
    publish_tree(registry, ran)
    project = write_project(tmp_path / "app", {"name": "app"})
    write = f"require('fs').writeFileSync({json.dumps(str(ran))}, '')"
    code = f"{write}; module.exports = {{ transformManifest: (found) => found }}"
    (project / ".npm-extension.cjs").write_text(code, encoding="utf-8")
    (project / ".npmrc").write_text(settings, encoding="utf-8")
    outcome = gate("allow", None, prepare(project), execute=True)
    assert outcome.exit_code == 0, outcome.stage_detail
    assert not ran.exists()


@needs_npm
def test_files_that_npm_writes_in_another_way_are_the_scanned_ones(world, tmp_path):
    registry, prepare = world
    files = {
        "tool.js": b"#!/usr/bin/env node\r\n1;\r\n",  # npm changes the first line of a command
        ".gitignore": b"*.log\n",  # and gives this another name
        "both/.npmignore": b"a\n",
        "both/.gitignore": b"b\n",
        "node_modules/inside/package.json": b'{"name": "inside", "version": "1.0.0", "bin": "a"}',
        "node_modules/inside/a": b"#!/bin/sh\r\n",
        "Logo.PNG": b"\x89PNG\0",
    }
    inner = {"dependencies": {"inside": "1.0.0"}, "bundleDependencies": ["inside"]}
    registry.publish("app-lib", "1.0.0", files, bin={"tool": "tool.js"}, **inner)
    project = write_project(tmp_path / "app", {"name": "app"})
    outcome = gate("allow", None, prepare(project), execute=True)
    assert outcome.exit_code == 0, outcome.stage_detail
    folder = project / "node_modules/app-lib"
    assert (folder / "tool.js").read_bytes() == b"#!/usr/bin/env node\n1;\r\n"
    assert (folder / ".npmignore").is_file()


@needs_npm
@pytest.mark.parametrize("change", ["address", "hash", "both"])
def test_a_lockfile_that_names_another_file_does_not_bring_it(world, tmp_path, monkeypatch, change):
    """Whoever sends a project can write its lockfile, for a package that the person knows."""
    monkeypatch.setitem(npm_installer._OWN_SETTINGS, "fetch_retries", "0")  # to save time
    registry, prepare = world
    publish_tree(registry, tmp_path / "ran")
    project = write_project(tmp_path / "app", {"name": "app"})
    assert gate("allow", None, prepare(project, "helper"), execute=True).exit_code == 0
    shutil.rmtree(project / "node_modules")
    lockfile = project / "package-lock.json"
    lock = json.loads(lockfile.read_text(encoding="utf-8"))
    with serving(LocalRegistry()) as other:
        other.publish("helper", "1.0.0", {"new.js": b"1"})
        theirs = other.manifests["helper"]["1.0.0"]["dist"]
        found = lock["packages"]["node_modules/helper"]
        if change != "hash":
            found["resolved"] = theirs["tarball"]
        if change != "address":
            found["integrity"] = theirs["integrity"]
        lockfile.write_text(json.dumps(lock), encoding="utf-8")
        before = files_below(project)
        try:
            outcome = gate("allow", None, prepare(project), execute=True)
        except InstallError as exc:
            assert "helper" in str(exc)
        else:
            assert (change, outcome.exit_code) == ("hash", 5)
        assert other.requests == []
    assert {name: files_below(project)[name] for name in before} == before
    assert not [path for path in files_below(project) if path.endswith("new.js")]


@needs_npm
def test_a_file_that_was_exchanged_after_the_scan_is_refused(world, tmp_path, monkeypatch):
    monkeypatch.setitem(npm_installer._OWN_SETTINGS, "fetch_retries", "0")  # to save time
    registry, prepare = world
    publish_tree(registry, tmp_path / "ran")
    project = write_project(tmp_path / "app", {"name": "app"})
    before = files_below(project)
    installer = prepare(project)
    registry.publish("helper", "1.0.0", {"new.js": b"1"})
    outcome = gate("allow", None, installer, execute=True)
    assert outcome.exit_code == 5
    assert "another file than the one that was scanned" in outcome.stage_detail
    # npm deletes what it unpacked so far, but not always all of it.
    if "no package has changed" in outcome.stage_detail:
        assert files_below(project) == before
    else:
        assert "changed: delete node_modules" in outcome.stage_detail
    assert read_project(project) == installer.plan.tree.before


def packages_in_a_circle(registry, project, scripts) -> None:
    """npm cannot put all versions on top, and makes a link instead of the last one."""
    needs = {"evil": "2.0.0", "part": "1.0.0"}
    registry.publish("evil", "1.0.0", dependencies=needs, scripts=scripts)
    registry.publish("evil", "2.0.0")
    registry.publish("part", "1.0.0", dependencies={"evil": "1.0.0"})
    registry.publish("part", "2.0.0")
    registry.publish("start", "1.0.0", dependencies={"evil": "1.0.0", "part": "2.0.0"})
    write_project(project, {"name": "app"})


def a_workspace(registry, project, scripts) -> None:
    registry.publish("start", "1.0.0")
    write_project(project, {"name": "app", "workspaces": ["parts/*"]})
    write_project(project / "parts/one", {"name": "one", "version": "1.0.0", "scripts": scripts})


@needs_npm
@pytest.mark.parametrize("link", [packages_in_a_circle, a_workspace])
def test_an_npm_that_runs_scripts_of_linked_packages_is_stopped(world, tmp_path, link):
    """npm 10 and older start ``prepare`` of what they link to, although scripts are disabled."""
    registry, prepare = world
    ran, project = tmp_path / "ran", tmp_path / "app"
    # Without an install script, the lockfile does not tell npm that a package has any.
    link(registry, project, {name: creates(ran) for name in ("prepare", "postinstall")})
    installer = prepare(project, "start")
    assert installer.plan.links
    outcome = gate("allow", None, installer, execute=True)
    assert not ran.exists()
    if int(installer.plan.tree.npm.version.partition(".")[0]) > 10:
        assert outcome.exit_code == 0, outcome.stage_detail
    else:
        assert outcome.exit_code == 5
        assert "tried to run the prepare script" in outcome.stage_detail
        assert read_project(project) == installer.plan.tree.before


@needs_npm
@pytest.mark.skipif(shutil.which("git") is None, reason="there is no git")
def test_packages_from_elsewhere_that_the_project_has_stay(world, tmp_path):
    registry, prepare = world
    repository = write_project(tmp_path / "repository", {"name": "cloned", "version": "1.0.0"})
    author = ["-c", "user.name=test", "-c", "user.email=test@example.invalid"]
    for arguments in (["init", "-q"], ["add", "."], [*author, "commit", "-q", "-m", "x"]):
        subprocess.run(["git", *arguments], cwd=repository, check=True)  # noqa: S603, S607
    registry.publish("app-lib", "1.0.0")
    project = write_project(tmp_path / "app", {"name": "app"})
    with serving(LocalRegistry()) as other:
        other.publish("fetched", "1.0.0")
        needs = {
            "cloned": f"git+{repository.as_uri()}",
            "fetched": f"{other.url}/fetched/-/fetched-1.0.0.tgz",
            "missing": "file:../../missing",
        }
        registry.publish("before", "1.0.0", dependencies=needs)
        allowed = ("--allow-git=all", "--allow-remote=all", "--allow-file=all")
        install(project, environment(tmp_path / "home"), registry.url, "before", *allowed)
    before = files_below(project / "node_modules")
    installer = prepare(project)
    assert [package.name for package in installer.plan.install.packages] == ["app-lib"]
    outcome = gate("allow", None, installer, execute=True)
    assert outcome.exit_code == 0, outcome.stage_detail
    after = files_below(project / "node_modules")
    record = ".package-lock.json"
    assert {name for name in before if after.get(name) != before[name]} == {record}


@needs_npm
def test_workspaces_are_installed_with_the_project(world, tmp_path):
    registry, prepare = world
    ran = tmp_path / "ran"
    publish_tree(registry, ran)
    registry.publish("helper", "2.0.0")
    project = write_project(tmp_path / "app", {"name": "app", "workspaces": ["parts/*"]})
    needs = {"name": "one", "version": "1.0.0", "dependencies": {"helper": "2.0.0"}}
    write_project(project / "parts/one", needs)
    outcome = gate("allow", None, prepare(project), execute=True)
    assert outcome.exit_code == 0, outcome.stage_detail
    assert "parts/one/node_modules/helper" in installed_folders(project)
    assert json.loads((project / "parts/one/package.json").read_text()) == needs


@needs_npm
def test_a_linked_node_modules_is_replaced(world, tmp_path):
    registry, prepare = world
    publish_tree(registry, tmp_path / "ran")
    project = write_project(tmp_path / "app", {"name": "app"})
    assert gate("allow", None, prepare(project, "helper"), execute=True).exit_code == 0
    (project / "node_modules").rename(tmp_path / "elsewhere")
    link_folder(project / "node_modules", tmp_path / "elsewhere")
    outcome = gate("allow", None, prepare(project), execute=True)
    assert outcome.exit_code == 0, outcome.stage_detail
    assert installed_folders(tmp_path / "elsewhere") == set()
