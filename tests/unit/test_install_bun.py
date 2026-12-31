"""``boomstack install bun``: from the command line to what is, or is not, in the project.

What it has in common with ``install npm`` is tested there.
"""

import dataclasses
import json

import pytest
from click.testing import CliRunner

from boomstack import cli, commands
from boomstack.installers import bun as bun_installer
from tests.conftest import StaticAdvisories
from tests.fixtures.bun import BUN, environment
from tests.fixtures.npm_registry import (
    LocalRegistry,
    creates,
    files_below,
    installed_folders,
    serving,
    write_project,
)
from tests.unit.test_install_npm import (
    BAD,
    NOW,
    check_added_plugin,
    check_too_large_entry,
    events,
    fetcher_for,
)

needs_bun = pytest.mark.skipif(BUN is None, reason="there is no Bun")


@pytest.fixture(autouse=True)
def no_ci_env(monkeypatch):
    monkeypatch.delenv("CI", raising=False)


@pytest.fixture
def run():
    def invoke(*arguments, **options):
        return CliRunner().invoke(cli.main, ["install", "bun", *arguments], **options)

    return invoke


@pytest.fixture
def project(tmp_path, monkeypatch):
    folder = write_project(tmp_path / "app", {"name": "app", "version": "1.0.0"})
    monkeypatch.chdir(folder)
    return folder


def test_no_project_or_bun_fails_before_the_scan(run, project, monkeypatch):
    monkeypatch.setenv("PATH", str(project))
    done = run("app-lib", "--execute")
    assert (done.exit_code, done.stdout) == (5, "")
    assert "Bun was not found on PATH" in done.stderr
    (project / "package.json").unlink()
    done = run("app-lib")
    assert (done.exit_code, done.stdout) == (2, "")
    assert "no package.json in" in done.stderr


def test_a_local_file_is_not_installed(run, project):
    done = run("./app-1.0.0.tgz", "--execute")
    assert (done.exit_code, done.stdout) == (2, "")
    assert "use `boomstack scan --pm bun` for a local file" in done.stderr


# With a real Bun and real scans


@pytest.fixture
def bun(monkeypatch, project):
    """A registry on this machine for Bun and the scans."""
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.setenv(name, environment()[name])
    # The real one has to use https.
    monkeypatch.setattr(bun_installer, "validate_registry_url", lambda url: url)
    monkeypatch.setattr(commands, "find_bun", lambda *args: BUN)
    load_config, scan_plan = commands.load_config, commands.scan_plan
    with serving(LocalRegistry()) as registry:

        def config(*args):
            return dataclasses.replace(load_config(*args), registry=registry.url)

        def scans(*args, **kwargs):
            outside = {"fetcher": fetcher_for(registry), "advisories": StaticAdvisories()}
            return scan_plan(*args, **outside, now=NOW, **kwargs)

        monkeypatch.setattr(commands, "load_config", config)
        monkeypatch.setattr(commands, "scan_plan", scans)
        monkeypatch.setattr(commands, "default_fetcher", lambda *args: fetcher_for(registry))
        yield registry


@needs_bun
def test_a_clean_tree_is_installed_once(run, bun, project, audit_log):
    bun.publish("helper", "1.0.0", {"logo.png": b"\x89PNG\0"})
    bun.publish("native", "1.0.0", os=["aix"])
    optional = {"optionalDependencies": {"native": "1.0.0"}}
    bun.publish("app-lib", "1.0.0", dependencies={"helper": "^1.0.0"}, **optional)
    before = files_below(project)
    dry = run("app-lib")
    assert dry.exit_code == 0, dry.output
    assert files_below(project) == before
    assert "--execute would run bun install for 2 packages, each held to the hash" in dry.stdout

    done = run("app-lib", "--execute", "--json")
    assert done.exit_code == 0, done.output
    assert installed_folders(project) == {"node_modules/app-lib", "node_modules/helper"}
    manifest = json.loads((project / "package.json").read_text(encoding="utf-8"))
    assert manifest["dependencies"] == {"app-lib": "1.0.0"}
    report = json.loads(done.stdout)
    assert (report["command"], report["package_manager"]) == ("install", "bun")
    assert (report["package"]["ecosystem"], report["package"]["name"]) == ("npm", "app-lib")
    assert [found["name"] for found in report["dependencies"]] == ["helper"]
    assert (report["for_other_systems"], report["conflicts"]) == (["native@1.0.0"], None)
    install = report["install"]
    assert (install["post_check"]["status"], install["unscanned_packages"]) == ("passed", 0)
    assert install["post_check"]["lock_integrity"] == report["package"]["integrity"]
    assert install["requirements"][0] == f"app-lib@1.0.0 {report['package']['integrity']}"
    assert (install["scripts"], install["npm_version"]) == ("ignored", None)
    assert install["installer"].startswith("bun 1.")
    assert [line for line in done.stderr.splitlines() if line.strip()] == [
        "Asking Bun what app-lib@latest needs ...",
        "Scanning 2 packages ...",
        "Installing 2 packages ...",
    ]

    after = files_below(project)
    again = run("app-lib", "--execute", "--json")
    assert (again.exit_code, json.loads(again.stdout)["install"]) == (0, None)
    assert files_below(project) == after
    assert {event["package_manager"] for event in events(audit_log)} == {"bun"}


@needs_bun
def test_a_dependency_with_too_large_an_entry_needs_a_yes(run, bun, project):
    check_too_large_entry(run, bun, project)


@needs_bun
def test_an_added_plugin_checks_the_dependencies_too(run, bun, project, tmp_path, plugin_folder):
    check_added_plugin(run, bun, project, tmp_path, plugin_folder)


@needs_bun
def test_one_blocked_dependency_stops_the_install(run, bun, project):
    bun.publish("bad", "1.0.0", BAD["files"], scripts=BAD["scripts"])
    bun.publish("app-lib", "1.0.0", dependencies={"bad": "1.0.0"})
    before = files_below(project)
    done = run("app-lib", "--execute", "--yes-warn", "--json")
    assert done.exit_code == 4, done.output
    assert files_below(project) == before
    assert json.loads(done.stdout)["decision"]["decided_by"]["name"] == "bad"


@needs_bun
def test_a_file_that_changes_while_the_scan_runs_is_not_installed(run, bun, project, monkeypatch):
    bun.publish("app-lib", "1.0.0")
    scan_plan, before = commands.scan_plan, files_below(project)

    def exchanged(*args, **kwargs):
        scans = scan_plan(*args, **kwargs)
        bun.publish("app-lib", "1.0.0", {"new.js": b"1"})
        return scans

    monkeypatch.setattr(commands, "scan_plan", exchanged)
    done = run("app-lib", "--execute")
    assert done.exit_code == 5, done.output
    assert "another file than the one that was scanned" in done.stdout
    assert files_below(project) == before


@needs_bun
def test_typescript_in_a_package_counts_in_the_decision(run, bun, project):
    """Bun runs TypeScript in packages, and Node refuses it there."""
    hook = {"scripts": {"postinstall": "node lib.ts"}}
    bun.publish("typed", "1.0.0", {"index.ts": b"export const a: number = 1;"})
    bun.publish("hidden", "1.0.0", {"lib.ts": b"(globalThis as any).eval(code)"}, **hook)
    bun.publish("app-lib", "1.0.0", dependencies={"typed": "1.0.0", "hidden": "1.0.0"})
    done = run("app-lib", "--execute", "--json")
    assert done.exit_code != 0, done.output
    assert not (project / "node_modules").exists()
    decisions = {
        found["name"]: (found["decision"]["action"], found["risk"]["complete"])
        for found in json.loads(done.stdout)["dependencies"]
    }
    assert decisions["typed"] == ("allow", True)
    assert decisions["hidden"][0] != "allow"


@needs_bun
def test_settings_of_the_project_are_not_used(run, bun, project, tmp_path):
    ran = tmp_path / "ran"
    bun.publish("@team/lib", "1.0.0")
    (project / "preload.js").write_text(f"require('fs').writeFileSync({str(ran)!r}, '')")
    settings = 'preload = ["./preload.js"]\n[install]\nregistry = "https://192.0.2.1/"'
    (project / "bunfig.toml").write_text(settings, encoding="utf-8")
    (project / ".npmrc").write_text("@team:registry=https://192.0.2.1/", encoding="utf-8")
    write_project(project, {"name": "app", "scripts": {"prepare": creates(ran)}})
    done = run("@team/lib", "--execute")
    assert done.exit_code == 0, done.output
    assert (
        "The bunfig.toml and the .npmrc of this project are not used: everything comes from "
        f"{bun.url}."
    ) in done.stderr
    assert installed_folders(project) == {"node_modules/@team/lib"}
    assert not ran.exists()


@needs_bun
def test_scripts_that_a_later_install_can_run_are_named(run, bun, project):
    script = {"scripts": {"postinstall": "node install.js"}, "hasInstallScript": True}
    for name in ("esbuild", "not-in-the-list"):
        bun.publish(name, "1.0.0", {"install.js": b"console.log('done');\n"}, **script)
    bun.publish("app-lib", "1.0.0", dependencies={"esbuild": "1.0.0", "not-in-the-list": "1.0.0"})
    done = run("app-lib", "--execute", "--yes-warn")
    assert done.exit_code == 0, done.output
    text = " ".join(done.stdout.split())
    assert "Bun can run the install scripts of esbuild@1.0.0 when it installs them again" in text


@needs_bun
@pytest.mark.parametrize(
    ("package", "exit_code", "message"),
    [
        ("no-such-lib", 2, "no-such-lib"),
        ("app-lib@9.9.9", 2, "9.9.9"),
        ("app-lib@next", 2, "next"),
        ("app-lib", 5, "Bun found no way to install app-lib@latest"),
    ],
)
def test_only_a_name_that_does_not_exist_is_a_usage_error(
    run, bun, project, audit_log, package, exit_code, message
):
    bun.publish("app-lib", "1.0.0", dependencies={"gone": "1.0.0"})
    done = run(package)
    assert (done.exit_code, done.stdout) == (exit_code, "")
    assert message in done.stderr.splitlines()[-1]
    [event] = events(audit_log)
    assert (event["exit_code"], event["package_manager"]) == (exit_code, "bun")
