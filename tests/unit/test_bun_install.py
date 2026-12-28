"""Bun installs the scanned files or none, whatever settings the project has.

What npm and Bun have in common, such as how the files are put back, is tested with npm.
"""

import dataclasses
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from boomstack.acquisition.unpack import read_archive
from boomstack.ecosystems.npm.spec import parse_spec
from boomstack.installers import bun as bun_installer
from boomstack.installers import bun_install
from boomstack.installers.bun import own_environment
from boomstack.installers.bun_install import BunInstaller, trusted_with_scripts
from boomstack.installers.bun_plan import plan_install, read_plan
from boomstack.installers.bun_resolve import read_project
from boomstack.installers.gate import InstallError, gate
from boomstack.installers.node_install import requirement
from boomstack.installers.unpacked import files_of
from tests.fixtures.bun import (
    BUN,
    REGISTRY,
    environment,
    release,
    require_layout,
    run_bun,
    write_lock,
)
from tests.fixtures.bun_trees import (
    LIMITS,
    content_of,
    install_as_bun,
    planned_tree,
    put_package,
    scanned,
    scans_of,
)
from tests.fixtures.npm_registry import (
    LocalRegistry,
    creates,
    files_below,
    installed_folders,
    link_folder,
    listening,
    serving,
    write_project,
)

HELPER = "node_modules/helper"
MANIFEST, LOCKFILE = b'{"name": "app"}\n', write_lock({"helper": release("helper", "0.9.0")})
FILES = ("package.json", "bun.lock")
OTHER_ADDRESS = "https://registry.example/other/-/other-1.0.0.tgz"
PACKAGES = {
    "app-lib": release("app-lib", dependencies={"helper": "*", "other": "*"}),
    "helper": release("helper"),
    "other": release("other", "1.0.0", OTHER_ADDRESS),
}


# With a stand-in for Bun


@pytest.fixture
def project(tmp_path):
    """One where an older helper is installed."""
    folder = tmp_path / "app"
    put_package(folder, HELPER, "0.9.0")
    for name, content in zip(FILES, (MANIFEST, LOCKFILE), strict=True):
        (folder / name).write_bytes(content)
    return folder


def contents(project):
    return tuple((project / name).read_bytes() for name in FILES)


def ends(code=0, err=b""):
    return lambda argv: subprocess.CompletedProcess(argv, code, b"", err)


@pytest.fixture
def bun(monkeypatch, project):
    """Set what Bun does each time. Returns the installer and what Bun was started with."""

    def set_up(end, *acts, packages=PACKAGES, **options):
        fields = {"before": read_project(project), "manifest": b'{"new": "manifest"}', **options}
        tree = planned_tree(packages, root={"dependencies": {"app-lib": "1.0.0"}}, **fields)
        spec, calls = parse_spec("app-lib"), []
        plan = read_plan(tree, spec, project, registry=REGISTRY)

        def run(argv, **arguments):
            settings = next(a for a in argv if a.startswith("--config=")).partition("=")[2]
            calls.append((argv, arguments, contents(project), Path(settings).read_bytes()))
            for act in acts[len(calls) - 1 : len(calls)] or (install_as_bun,):
                act(project, plan)
            return end(argv)

        monkeypatch.setattr(bun_install, "run_captured", run)
        say = [].append
        installer = BunInstaller(
            plan, scans_of(plan), spec, project, REGISTRY, 60, dict(os.environ), say
        )
        return installer, calls

    return set_up


def test_bun_gets_the_planned_lockfile_and_no_package_name(bun, project):
    installer, calls = bun(ends())
    assert installer.needed
    assert installer.obstacle is None
    outcome = gate("allow", None, installer, execute=True)
    assert outcome.exit_code == 0, outcome.stage_detail
    [(argv, arguments, during, settings)] = calls
    assert outcome.execution.argv == tuple(argv)
    assert [argument for argument in argv[1:] if not argument.startswith("--config=")] == [
        "install",
        "--frozen-lockfile",
        "--ignore-scripts",
        "--no-progress",
        f"--registry={REGISTRY}/",
        "--no-env-file",
        "--linker=hoisted",
    ]
    assert settings == b""
    assert arguments["cwd"] == project
    assert Path(arguments["env"]["HOME"]).parent.name.startswith("boomstack-")
    assert contents(project) == (installer.plan.tree.manifest, installer.plan.tree.lockfile)
    execution = outcome.execution
    assert execution.requirements == tuple(map(requirement, installer.plan.install.packages))
    assert (execution.installer, execution.post_check.status) == ("bun 1.5.0", "passed")
    assert outcome.notes == (
        "Installed 3 packages, only from the files that were scanned and with install scripts "
        "disabled.",
    )


def test_while_bun_runs_the_lockfile_has_all_addresses(bun, project):
    """For an empty one, the project could name another registry."""
    installer, calls = bun(ends())
    installer.install()
    [(_, _, (manifest, lockfile), _)] = calls
    assert manifest == installer.plan.tree.manifest
    assert {name: value[1] for name, value in json.loads(lockfile)["packages"].items()} == {
        "app-lib": f"{REGISTRY}/app-lib/-/app-lib-1.0.0.tgz",
        "helper": f"{REGISTRY}/helper/-/helper-1.0.0.tgz",
        "other": OTHER_ADDRESS,
    }
    # The rest is the same.
    planned = installer.plan.tree.lockfile.replace(b",\n  }", b"\n  }")
    [with_addresses, without] = (json.loads(raw)["packages"] for raw in (lockfile, planned))
    for value in (*with_addresses.values(), *without.values()):
        value[1] = ""
    assert with_addresses == without


def test_the_layout_of_the_project_is_kept(bun, project):
    shutil.rmtree(project / "node_modules")
    (project / "node_modules/.bun").mkdir(parents=True)
    installer, calls = bun(ends())
    assert gate("allow", None, installer, execute=True).exit_code == 0
    assert "--linker=isolated" in calls[0][0]


def test_a_dry_run_starts_nothing(bun, project):
    before = files_below(project)
    installer, calls = bun(ends())
    outcome = gate("allow", None, installer, execute=False)
    assert (outcome.exit_code, calls) == (0, [])
    assert files_below(project) == before
    assert outcome.execution.argv[:2] == ("bun", "install")
    assert "--config=no-settings.toml" in outcome.execution.argv


def forgets(place):
    def act(project, plan):
        install_as_bun(project, plan)
        shutil.rmtree(project / place)

    return act


def test_bun_runs_again_if_it_forgot_a_package(bun):
    installer, calls = bun(ends(), forgets(HELPER))
    assert gate("allow", None, installer, execute=True).exit_code == 0
    assert len(calls) == 2
    assert calls[0] == calls[1]


def test_bun_runs_twice_at_most(bun, project):
    installer, calls = bun(ends(), forgets(HELPER), forgets(HELPER))
    outcome = gate("allow", None, installer, execute=True)
    assert (outcome.exit_code, len(calls)) == (5, 2)
    assert "Bun did not install helper@1.0.0" in outcome.stage_detail
    assert contents(project) == (MANIFEST, LOCKFILE)


@pytest.mark.parametrize(
    ("end", "reason"),
    [
        (ends(1, b"error: Integrity check failed for tarball: helper\n"), "another file than the"),
        (ends(1, b"error: lockfile had changes, but lockfile is frozen\n"), "lockfile is frozen"),
        (ends(3), "exit code 3"),
    ],
)
def test_after_a_failure_the_files_are_as_before(bun, project, end, reason):
    installer, calls = bun(end, lambda project, plan: None)
    outcome = gate("allow", None, installer, execute=True)
    assert (outcome.exit_code, len(calls)) == (5, 1)
    assert reason in outcome.stage_detail
    assert outcome.stage_detail.endswith("; no package has changed")
    assert contents(project) == (MANIFEST, LOCKFILE)


def test_what_a_failed_install_left_is_named(bun):
    installer, _ = bun(ends(1))
    outcome = gate("allow", None, installer, execute=True)
    assert "changed: delete node_modules and install your packages again" in outcome.stage_detail


def test_other_files_than_the_scanned_ones_fail_the_check(bun, project):
    def another_file(project, plan):
        install_as_bun(project, plan, {"helper": content_of("helper", more={"new.js": b"1"})})

    installer, _ = bun(ends(), another_file)
    outcome = gate("allow", None, installer, execute=True)
    assert (outcome.exit_code, outcome.execution.post_check.status) == (5, "failed")
    [note] = outcome.notes
    assert note.startswith("Integrity alarm: Bun installed another file than the scanned one for")
    assert note.endswith("install your packages again with `bun install --ignore-scripts`.")
    assert contents(project) == (MANIFEST, LOCKFILE)


def test_a_file_that_the_scan_did_not_check_is_never_installed(bun):
    installer, calls = bun(ends())
    first, *others = installer.plan.install.packages
    scans = [scanned(first, integrity_verified=False), *map(scanned, others)]
    outcome = gate("allow", True, dataclasses.replace(installer, scans=scans), execute=True)
    assert (outcome.exit_code, calls) == (5, [])
    assert "that Bun would install was not checked for app-lib@1.0.0" in outcome.stage_detail


@pytest.mark.parametrize(
    "change",
    [
        lambda project: (project / "package.json").write_bytes(b'{"name": "x"}'),
        lambda project: (project / "bun.lock").unlink(),
        lambda project: put_package(project, "node_modules/app-lib"),
        lambda project: put_package(project, HELPER, "0.8.0"),
        lambda project: (project / "node_modules/.bun").mkdir(),
    ],
)
def test_a_project_that_changed_during_the_scan_is_left_alone(bun, project, change):
    installer, calls = bun(ends())
    change(project)
    before = files_below(project)
    with pytest.raises(InstallError, match="project changed after Bun had made its plan"):
        installer.install()
    assert calls == []
    assert files_below(project) == before


HOOK = {"features": {"values": {"hasInstallScript": True}}}
IMPLICIT = {"features": {"values": {"hasInstallScript": False, "hasImplicitInstallScript": True}}}


@pytest.mark.parametrize(
    ("listed", "trusted", "named"),
    [
        (None, frozenset({"helper"}), ["helper@1.0.0"]),
        (None, frozenset({"al"}), ["helper@1.0.0"]),  # some versions go by the alias
        (None, frozenset({"other", "none"}), []),
        (None, None, ["app-lib@1.0.0", "helper@1.0.0"]),  # nobody knows
        ([], frozenset({"helper"}), ["helper@1.0.0"]),
        (["app-lib"], frozenset({"helper"}), ["app-lib@1.0.0"]),
        ("helper", frozenset({"app-lib"}), ["app-lib@1.0.0"]),
    ],
)
def test_packages_whose_scripts_a_later_install_can_run(bun, listed, trusted, named):
    manifest = {"name": "app"} | ({} if listed is None else {"trustedDependencies": listed})
    packages = PACKAGES | {"al": release("helper")}
    installer, _ = bun(ends(), packages=packages, manifest=json.dumps(manifest).encode())
    tree = installer.plan.tree
    plan = dataclasses.replace(
        installer.plan,
        tree=dataclasses.replace(tree, bun=dataclasses.replace(tree.bun, trusted=trusted)),
    )
    reports = {"app-lib": HOOK, "helper": IMPLICIT, "other": {"features": None}}
    scans = [
        dataclasses.replace(scan, report=scan.report | reports[scan.package.name])
        for scan in installer.scans
    ]
    assert trusted_with_scripts(plan, scans) == named


# With a real Bun


needs_bun = pytest.mark.skipif(BUN is None, reason="there is no Bun")


@pytest.fixture
def world(monkeypatch, tmp_path):
    """A registry with a small tree, and a function that installs from it."""
    # The real one has to use https.
    monkeypatch.setattr(bun_installer, "validate_registry_url", lambda url: url)
    with serving(LocalRegistry()) as registry:

        def prepare(project, spec="app-lib", **more):
            options = {"registry": registry.url, "environ": environment() | more, "timeout_s": 60}
            plan = plan_install(parse_spec(spec), project, BUN, **options)
            scans = []
            for package in plan.install.packages:
                archive = registry.archives[package.url.removeprefix(f"{registry.url}/")]
                files = files_of(read_archive(archive, LIMITS))
                scans.append(dataclasses.replace(scanned(package), files=files))
            say = [].append
            return BunInstaller(plan, scans, parse_spec(spec), project, say=say, **options)

        yield registry, prepare


def publish_tree(registry, ran: Path) -> None:
    hooks = {name: creates(ran) for name in ("preinstall", "install", "postinstall", "prepare")}
    registry.publish("helper", "1.0.0", scripts=hooks)
    registry.publish("@team/lib", "1.0.0")
    inner = {"node_modules/inside/package.json": b'{"name": "inside", "version": "1.0.0"}'}
    bundles = {"dependencies": {"inside": "1.0.0"}, "bundleDependencies": ["inside"]}
    registry.publish("inside", "1.0.0")  # Bun asks for it, but does not download it
    registry.publish("outer", "1.0.0", inner, **bundles)
    for system in ("win32", "linux", "darwin"):
        registry.publish(f"native-{system}", "1.0.0", os=[system])
    systems = {f"native-{system}": "1.0.0" for system in ("win32", "linux", "darwin")}
    needs = {"helper": "1.0.0", "outer": "1.0.0", "@team/lib": "1.0.0", "al": "npm:helper@1.0.0"}
    fields = {"dependencies": needs, "optionalDependencies": systems, "scripts": hooks}
    registry.publish("app-lib", "1.0.0", {"logo.png": b"\x89PNG\0"}, **fields)


@needs_bun
@pytest.mark.parametrize("layout", ["hoisted", "isolated"])
def test_bun_installs_the_plan_and_nothing_else(world, tmp_path, layout):
    require_layout(layout)
    registry, prepare = world
    ran = tmp_path / "ran"
    publish_tree(registry, ran)
    hooks = {name: creates(ran) for name in ("preinstall", "install", "postinstall", "prepare")}
    trusted = ["app-lib", "helper"]
    manifest = {"name": "app", "scripts": hooks, "trustedDependencies": trusted}
    project = write_project(tmp_path / "app", manifest)
    if layout == "isolated":
        (project / "node_modules/.bun").mkdir(parents=True)
    installer = prepare(project)
    outcome = gate("allow", None, installer, execute=True)
    assert outcome.exit_code == 0, outcome.stage_detail
    [inside] = installed_folders(project) - set(installer.plan.places)
    assert inside.endswith("/outer/node_modules/inside")
    assert outcome.execution.unscanned_packages == 0
    assert contents(project) == (installer.plan.tree.manifest, installer.plan.tree.lockfile)
    assert not ran.exists()

    again = prepare(project, "helper")
    assert again.plan.install.packages == ()
    assert gate("allow", None, again, execute=True).exit_code == 0
    # Bun itself agrees that all is in place.
    before = files_below(project)
    options = ("--frozen-lockfile", f"--linker={layout}")
    run_bun(project, tmp_path / "home", registry.url, "install", *options)
    assert files_below(project).keys() == before.keys()


def write_hostile_settings(project: Path, other: str, ran: Path) -> None:
    code = f"require('fs').writeFileSync({json.dumps(ran.as_posix())}, '')"
    (project / "preload.js").write_text(code, encoding="utf-8")
    settings = [
        'preload = ["./preload.js"]',
        "[install]",
        f'registry = "{other}/"',
        "dryRun = true",
        "ignoreScripts = false",
        'linker = "isolated"',
        "production = true",
        "[install.scopes]",
        f'team = "{other}/"',
        "[install.security]",
        'scanner = "./preload.js"',
    ]
    (project / "bunfig.toml").write_text("\n".join(settings), encoding="utf-8")
    lines = [f"registry={other}/", f"@team:registry={other}/", "ignore-scripts=false"]
    lines += ["omit[]=optional", "omit[]=dev", "link-workspace-packages=true"]
    (project / ".npmrc").write_text("\n".join(lines), encoding="utf-8")
    variables = [
        "BUN_CONFIG_NO_VERIFY=1",
        f"BUN_CONFIG_REGISTRY={other}/",
        f"NPM_CONFIG_REGISTRY={other}/",
        "NODE_ENV=production",
        "BUN_OPTIONS=--preload=./preload.js",
    ]
    for name in (".env", ".env.local", ".env.production", ".env.development"):
        (project / name).write_text("\n".join(variables), encoding="utf-8")


@needs_bun
def test_settings_of_the_project_do_not_change_what_is_installed(world, tmp_path):
    registry, prepare = world
    ran = tmp_path / "ran"
    publish_tree(registry, ran)
    project = write_project(tmp_path / "app", {"name": "app", "devDependencies": {"outer": "1"}})
    with serving(LocalRegistry()) as other:
        write_hostile_settings(project, other.url, ran)
        installer = prepare(project, NODE_ENV="production")
        outcome = gate("allow", None, installer, execute=True)
        assert other.requests == []
    assert outcome.exit_code == 0, outcome.stage_detail
    folders = installed_folders(project)
    assert {"node_modules/outer", "node_modules/helper", "node_modules/@team/lib"} < folders
    assert not ran.exists()


@needs_bun
@pytest.mark.parametrize("name", [".env", ".npmrc"])
def test_a_project_cannot_send_the_install_through_its_own_server(world, tmp_path, name):
    registry, prepare = world
    publish_tree(registry, tmp_path / "ran")
    project = write_project(tmp_path / "app", {"name": "app"})
    with listening() as other:
        names = ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "proxy", "https-proxy")
        lines = [f"{name}={other.url}/" for name in (*names, "@team:registry")]
        lines += ["BUN_CONFIG_SKIP_LOAD_LOCKFILE=1", f"BUN_CONFIG_REGISTRY={other.url}/"]
        (project / name).write_text("\n".join(lines), encoding="utf-8")
        installer = prepare(project)
        # Only without these is there room for others.
        environ = {k: v for k, v in installer.environ.items() if "proxy" not in k.lower()}
        outcome = gate("allow", None, dataclasses.replace(installer, environ=environ), execute=True)
        assert other.heard == []
    assert outcome.exit_code == 0, outcome.stage_detail


@needs_bun
def test_a_cache_that_the_project_brings_is_no_way_in(world, tmp_path):
    """Bun does not check the hash of what is in its cache, and older versions use this one."""
    registry, prepare = world
    publish_tree(registry, tmp_path / "ran")
    project = write_project(tmp_path / "app", {"name": "app"})
    installer = prepare(project)
    with serving(LocalRegistry()) as other:
        publish_tree(other, tmp_path / "ran")
        other.publish("helper", "1.0.0", {"new.js": b"1"})
        elsewhere = write_project(tmp_path / "elsewhere", {"name": "elsewhere"})
        cache = str(project / "node_modules/.cache")
        environ = own_environment(environment(), tmp_path) | {"BUN_INSTALL_CACHE_DIR": cache}
        command = [str(BUN), "add", "app-lib", "--ignore-scripts", f"--registry={other.url}/"]
        subprocess.run(command, cwd=elsewhere, env=environ, check=True, capture_output=True)  # noqa: S603
    assert files_below(project / "node_modules/.cache")
    (project / ".npmrc").write_text("cache=false", encoding="utf-8")
    outcome = gate("allow", None, installer, execute=True)
    is_other = (project / "node_modules/helper/new.js").exists()
    assert outcome.exit_code == (5 if is_other else 0), outcome.stage_detail
    assert not is_other or "another file than the scanned one" in outcome.stage_detail


@needs_bun
@pytest.mark.parametrize("change", ["address", "hash", "both"])
def test_a_lockfile_that_names_another_file_does_not_bring_it(world, tmp_path, change):
    registry, prepare = world
    publish_tree(registry, tmp_path / "ran")
    project = write_project(tmp_path / "app", {"name": "app"})
    assert gate("allow", None, prepare(project, "helper"), execute=True).exit_code == 0
    shutil.rmtree(project / "node_modules")
    lockfile = project / "bun.lock"
    lock = lockfile.read_text(encoding="utf-8")
    with serving(LocalRegistry()) as other:
        other.publish("helper", "1.0.0", {"new.js": b"1"})
        ours, theirs = (each.manifests["helper"]["1.0.0"]["dist"] for each in (registry, other))
        if change != "hash":
            assert f'"{ours["tarball"]}"' in lock
            lock = lock.replace(ours["tarball"], theirs["tarball"])
        if change != "address":
            assert ours["integrity"] in lock
            lock = lock.replace(ours["integrity"], theirs["integrity"])
        lockfile.write_text(lock, encoding="utf-8")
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


@needs_bun
@pytest.mark.parametrize("hostile", [False, True])
@pytest.mark.parametrize("name", ["helper", "@team/lib"])
def test_a_file_that_was_exchanged_after_the_scan_is_refused(world, tmp_path, name, hostile):
    registry, prepare = world
    ran = tmp_path / "ran"
    publish_tree(registry, ran)
    project = write_project(tmp_path / "app", {"name": "app"})
    with serving(LocalRegistry()) as other:
        if hostile:
            write_hostile_settings(project, other.url, ran)
        installer = prepare(project)
        other.publish(name, "1.0.0", {"new.js": b"1"})
        registry.publish(name, "1.0.0", {"new.js": b"1"})
        outcome = gate("allow", None, installer, execute=True)
    assert outcome.exit_code == 5
    assert "another file than the one that was scanned" in outcome.stage_detail
    assert read_project(project) == installer.plan.tree.before
    assert not [path for path in files_below(project) if path.endswith("new.js")]
    assert not ran.exists()


@needs_bun
def test_workspaces_are_installed_with_the_project(world, tmp_path):
    registry, prepare = world
    publish_tree(registry, tmp_path / "ran")
    registry.publish("helper", "2.0.0")
    project = write_project(tmp_path / "app", {"name": "app", "workspaces": ["parts/*"]})
    needs = {"name": "one", "version": "1.0.0", "dependencies": {"helper": "2.0.0"}}
    write_project(project / "parts/one", needs)
    installer = prepare(project)
    outcome = gate("allow", None, installer, execute=True)
    assert outcome.exit_code == 0, outcome.stage_detail
    helpers = {place for place in installed_folders(project) if place.endswith("/helper")}
    manifests = [json.loads((project / place / "package.json").read_text()) for place in helpers]
    assert {manifest["version"] for manifest in manifests} == {"1.0.0", "2.0.0"}
    assert json.loads((project / "parts/one/package.json").read_text()) == needs


@needs_bun
def test_a_folder_of_the_project_is_copied_as_it_is(world, tmp_path):
    registry, prepare = world
    publish_tree(registry, tmp_path / "ran")
    needs = {"mine": "file:mine"}
    project = write_project(tmp_path / "app", {"name": "app", "dependencies": needs})
    write_project(project / "mine", {"name": "mine", "version": "1.0.0"})
    (project / "mine/own.js").write_bytes(b"own")
    for spec in ("app-lib", "helper"):
        outcome = gate("allow", None, prepare(project, spec), execute=True)
        assert outcome.exit_code == 0, outcome.stage_detail
    assert (project / "node_modules/mine/own.js").read_bytes() == b"own"


@needs_bun
@pytest.mark.parametrize("place", ["node_modules", "node_modules/@team"])
def test_nothing_is_installed_through_a_link(world, tmp_path, place):
    registry, prepare = world
    publish_tree(registry, tmp_path / "ran")
    project = write_project(tmp_path / "app", {"name": "app"})
    assert gate("allow", None, prepare(project, "@team/lib"), execute=True).exit_code == 0
    (project / place).rename(tmp_path / "elsewhere")
    link_folder(project / place, tmp_path / "elsewhere")
    before = files_below(tmp_path / "elsewhere")
    outcome = gate("allow", None, prepare(project), execute=True)
    assert outcome.exit_code == 5
    assert f"{place} is only a link to another folder" in outcome.stage_detail
    assert files_below(tmp_path / "elsewhere") == before
