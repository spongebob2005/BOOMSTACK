"""The npm install gate: what it runs, when it refuses, and how it checks the result.

No test runs npm. ``subprocess.run`` inside the installer is replaced by a fake that records the
exact command, environment and folder, and writes the lockfile npm would write.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from click.testing import CliRunner

from boomstack import cli, commands, scan
from boomstack.acquisition import pipeline
from boomstack.acquisition.integrity import compute_sri
from boomstack.installers import npm as installer
from boomstack.installers import programs
from boomstack.installers.gate import InstallError, gate
from tests.conftest import REGISTRY, serve
from tests.fixtures.build_fixtures import build

NPM = Path("C:/tools/nodejs/npm.cmd") if os.name == "nt" else Path("/usr/local/bin/npm")


@pytest.fixture
def runner():
    return CliRunner()


@pytest.fixture(autouse=True)
def no_ci_env(monkeypatch):
    monkeypatch.delenv("CI", raising=False)


@pytest.fixture
def project(tmp_path, monkeypatch):
    folder = tmp_path / "app"
    folder.mkdir()
    (folder / "package.json").write_text('{"name": "app", "version": "1.0.0"}\n')
    monkeypatch.chdir(folder)
    return folder


class FakeNpm:
    """Stands in for subprocess.run inside the installer."""

    def __init__(
        self,
        *,
        exit_code=0,
        lock_entry=None,
        extra_packages=None,
        timeout=False,
        lockfile="package-lock.json",
    ):
        self.calls = []
        self.exit_code = exit_code
        self.lock_entry = lock_entry  # (name, version, integrity) written on install
        self.extra_packages = extra_packages or {}
        self.timeout = timeout
        self.lockfile = lockfile

    def __call__(self, argv, **kwargs):
        self.calls.append((list(argv), kwargs))
        if argv[1:] == ["--version"]:
            return subprocess.CompletedProcess(argv, 0, stdout="11.19.0\n", stderr="")
        if self.timeout:
            raise subprocess.TimeoutExpired(argv, kwargs.get("timeout"))
        if self.exit_code == 0 and self.lock_entry is not None:
            name, version, integrity = self.lock_entry
            packages = {
                "": {"name": "app"},
                f"node_modules/{name}": {"version": version, "integrity": integrity},
                **self.extra_packages,
            }
            lock = {"lockfileVersion": 3, "packages": packages}
            (Path(kwargs["cwd"]) / self.lockfile).write_text(json.dumps(lock))
        return subprocess.CompletedProcess(argv, self.exit_code)

    @property
    def installs(self):
        return [call for call in self.calls if call[0][1:2] == ["install"]]


def served(monkeypatch, name, fixture=None):
    data = build(fixture or name)
    fetcher = serve(name, {"1.0.0": data})
    monkeypatch.setattr(scan, "RequestsFetcher", lambda *args, **kwargs: fetcher)
    return compute_sri(data)


def use_npm(monkeypatch, fake):
    monkeypatch.setattr(installer.subprocess, "run", fake)
    monkeypatch.setattr(installer, "find_npm", lambda project, environ: NPM)


# The command line


def test_the_exact_command_line():
    assert installer.install_argv("npm", "express", "5.2.1", REGISTRY) == [
        "npm",
        "install",
        "express@5.2.1",
        "--ignore-scripts",
        "--save-exact",
        "--no-audit",
        "--no-fund",
        "--registry=https://registry.npmjs.org/",
    ]


def test_a_scoped_package_is_pinned_to_the_scanned_registry():
    argv = installer.install_argv("npm", "@types/node", "22.1.0", REGISTRY)
    assert argv[2] == "@types/node@22.1.0"
    assert argv[-1] == "--@types:registry=https://registry.npmjs.org/"


@pytest.mark.parametrize(
    "name",
    [
        "a&calc",
        "a|calc",
        "a>out",
        "a<in",
        "a^b",
        "a%PATH%",
        'a"b',
        "a!b!",
        "a b",
        "a\nb",
        "a\n",
        "a(b)",
        "-g",
        "--registry=https://evil.example",
        "",
    ],
)
def test_a_name_cmd_exe_or_npm_could_misread_is_refused(name):
    with pytest.raises(InstallError):
        installer.install_argv("npm", name, "1.0.0", REGISTRY)


@pytest.mark.parametrize(
    "version", ["1.0.0&calc", "1.0.0 ", "^1.0.0", "1.0", "latest", "1.0.0|x", "1.0.0%x%", "1.0.0\n"]
)
def test_a_version_that_is_not_exact_and_plain_is_refused(version):
    with pytest.raises(InstallError):
        installer.install_argv("npm", "express", version, REGISTRY)


@pytest.mark.parametrize(
    "registry",
    [
        "https://r.example/%PATH%",
        "https://r.example/a&b",
        "https://r.example/a b",
        "http://registry.npmjs.org",
        "https://user:pass@r.example",
        "https://r.example/?q=1",
        "https://r.example\n",
    ],
)
def test_an_unsafe_registry_is_refused(registry):
    with pytest.raises(InstallError):
        installer.install_argv("npm", "express", "1.0.0", registry)


def test_scripts_are_disabled_in_the_environment_whatever_the_spelling(project, tmp_path):
    outside = str(tmp_path / "nodejs")
    env = installer.npm_environment(
        {"NPM_CONFIG_IGNORE_SCRIPTS": "false", "PATH": outside}, project
    )
    assert env["npm_config_ignore_scripts"] == "true"
    assert [k for k in env if k.lower() == "npm_config_ignore_scripts"] == [
        "npm_config_ignore_scripts"
    ]
    assert env["PATH"] == outside


def test_settings_that_would_move_the_install_or_skip_the_lockfile_are_pinned(project):
    # Each of these, in a project .npmrc, would make npm install globally, do nothing, or leave
    # the lockfile unwritten, so the check would read one from an earlier run.
    env = installer.npm_environment(
        {
            "NPM_CONFIG_GLOBAL": "true",
            "npm_config_location": "global",
            "Npm_Config_Dry_Run": "true",
            "npm_config_save": "false",
            "NPM_CONFIG_PACKAGE_LOCK": "false",
            "npm_config_package_lock_only": "true",
            "npm_config_fund": "false",
        },
        project,
    )
    assert {k: v for k, v in env.items() if k.lower().startswith("npm_config_")} == {
        "npm_config_ignore_scripts": "true",
        "npm_config_global": "false",
        "npm_config_location": "user",
        "npm_config_dry_run": "false",
        "npm_config_save": "true",
        "npm_config_package_lock": "true",
        "npm_config_package_lock_only": "false",
        "npm_config_fund": "false",
    }


@pytest.mark.skipif(os.name != "nt", reason="cmd.exe only")
def test_cmd_exe_does_not_search_the_project_for_node(project):
    assert installer.npm_environment({}, project)["NoDefaultCurrentDirectoryInExePath"] == "1"


def test_npm_runs_with_only_the_path_folders_npm_could_be_taken_from(project, tmp_path):
    # npm finds node (and git) by name, so a PATH entry inside the project would let the
    # project supply them even though npm itself came from outside.
    outside = tmp_path / "nodejs"
    entries = [
        "..",
        ".",
        "",
        "node_modules/.bin",
        str(project),
        str(project / "node_modules" / ".bin"),
        str(outside),
    ]
    env = installer.npm_environment({"Path": os.pathsep.join(entries)}, project)
    assert env["Path"] == str(outside)


def test_a_path_folder_that_links_into_the_project_is_dropped(project, tmp_path, monkeypatch):
    link, outside = tmp_path / "linked", tmp_path / "nodejs"
    resolve = Path.resolve

    def resolve_link(self, strict=False):
        return project / "bin" if self == link else resolve(self, strict)

    monkeypatch.setattr(Path, "resolve", resolve_link)
    env = installer.npm_environment({"PATH": os.pathsep.join([str(link), str(outside)])}, project)
    assert env["PATH"] == str(outside)


def test_the_install_itself_gets_the_cut_down_path(runner, project, tmp_path, monkeypatch):
    sri = served(monkeypatch, "bs-fixture-benign")
    fake = FakeNpm(lock_entry=("bs-fixture-benign", "1.0.0", sri))
    use_npm(monkeypatch, fake)
    outside = str(tmp_path / "nodejs")
    monkeypatch.setenv("PATH", os.pathsep.join([".", "node_modules/.bin", outside]))
    result = install(runner, "bs-fixture-benign@1.0.0", "--execute")
    assert result.exit_code == 0
    [(_, kwargs)] = fake.installs
    assert [v for k, v in kwargs["env"].items() if k.upper() == "PATH"] == [outside]


# Finding npm


def fake_npm_file(folder: Path) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    name = "npm.cmd" if os.name == "nt" else "npm"
    path = folder / name
    path.write_text("")
    path.chmod(0o755)
    return path


def test_npm_is_never_taken_from_the_project_or_a_relative_path_entry(project, tmp_path):
    fake_npm_file(project)
    fake_npm_file(project / "node_modules" / ".bin")
    fake_npm_file(tmp_path)  # the project's parent, reachable through a relative ".." entry
    real = fake_npm_file(tmp_path / "nodejs")
    entries = [
        "..",
        ".",
        "",
        "node_modules/.bin",
        str(project),
        str(project / "node_modules" / ".bin"),
        str(real.parent),
    ]
    path = os.pathsep.join(entries)
    assert installer.find_npm(project, {"PATH": path}) == real


def test_an_npm_outside_the_project_that_links_into_it_is_skipped(project, tmp_path, monkeypatch):
    inside = fake_npm_file(project / "tools")
    link = fake_npm_file(tmp_path / "linked")
    real = fake_npm_file(tmp_path / "nodejs")
    resolve = Path.resolve

    # Stands in for a symbolic link: Windows lets only some accounts create real ones.
    def resolve_link(self, strict=False):
        return inside if self == link else resolve(self, strict)

    monkeypatch.setattr(Path, "resolve", resolve_link)
    path = os.pathsep.join([str(link.parent), str(real.parent)])
    assert installer.find_npm(project, {"PATH": path}) == real


def test_a_real_symbolic_link_into_the_project_is_not_used(project, tmp_path):
    inside = fake_npm_file(project / "tools")
    folder = tmp_path / "linked"
    folder.mkdir()
    try:
        (folder / inside.name).symlink_to(inside)
    except OSError:
        pytest.skip("this account cannot create symbolic links")
    with pytest.raises(InstallError):
        installer.find_npm(project, {"PATH": str(folder)})


def test_npm_missing_is_reported(project):
    with pytest.raises(InstallError) as caught:
        installer.find_npm(project, {"PATH": str(project)})
    assert caught.value.kind == "tool"


@pytest.mark.skipif(os.name != "nt", reason="cmd.exe only runs npm.cmd on Windows")
def test_an_npm_path_cmd_exe_would_misread_is_refused(project, tmp_path):
    folder = tmp_path / "a&calc"
    fake_npm_file(folder)
    with pytest.raises(InstallError):
        installer.find_npm(project, {"PATH": str(folder)})


# The lockfile check


def lock(project, packages):
    (project / "package-lock.json").write_text(
        json.dumps({"lockfileVersion": 3, "packages": packages})
    )


def test_the_post_check_passes_only_for_the_scanned_version_and_integrity(project):
    sri = compute_sri(b"scanned bytes")
    lock(project, {"node_modules/x": {"version": "1.0.0", "integrity": sri}})
    data, reason = installer.read_lockfile(project)
    assert installer.post_check(data, reason, "x", "1.0.0", sri).status == "passed"
    assert installer.post_check(data, reason, "x", "1.0.1", sri).status == "failed"
    other = compute_sri(b"other bytes")
    assert installer.post_check(data, reason, "x", "1.0.0", other).status == "failed"
    assert installer.post_check(data, reason, "y", "1.0.0", sri).status == "failed"


def test_the_strongest_shared_algorithm_decides():
    sha512_a, sha512_b = compute_sri(b"a"), compute_sri(b"b")
    sha1 = compute_sri(b"a", "sha1")
    # The sha1 digests agree, but the stronger sha512 digests do not.
    assert not installer.same_integrity(f"{sha512_b} {sha1}", f"{sha512_a} {sha1}")
    assert installer.same_integrity(sha512_a, f"{sha512_a} {sha1}")
    assert not installer.same_integrity(None, sha512_a)
    assert not installer.same_integrity(compute_sri(b"a", "sha256"), sha512_a)


def test_a_weaker_hash_in_the_lockfile_never_confirms_a_stronger_scan():
    sha512, sha1 = compute_sri(b"a"), compute_sri(b"a", "sha1")
    # The lockfile and the scan share only the sha1, which matches; the scan verified sha512.
    assert not installer.same_integrity(sha1, f"{sha512} {sha1}")
    assert not installer.same_integrity(f"sha512-AAAA {sha1}", f"{sha512} {sha1}")
    assert installer.same_integrity(f"{sha512} {sha1}", sha512)
    assert installer.same_integrity(sha1, sha1)


@pytest.mark.parametrize(
    ("content", "reason"),
    [
        (None, "there is no package-lock.json"),
        (b"{not json", "not valid JSON"),
        (b"[" * 100_000 + b"]" * 100_000, "not valid JSON"),
        (b'{"lockfileVersion": 1, "dependencies": {}}', "no packages map"),
    ],
)
def test_an_unusable_lockfile_skips_the_check_with_a_reason(project, content, reason):
    if content is not None:
        (project / "package-lock.json").write_bytes(content)
    data, why = installer.read_lockfile(project)
    assert data is None
    assert reason in why
    check = installer.post_check(data, why, "x", "1.0.0", compute_sri(b"x"))
    assert check.status == "skipped"


def test_an_oversized_lockfile_is_not_read(project, monkeypatch):
    monkeypatch.setattr(installer, "_MAX_LOCKFILE_BYTES", 10)
    lock(project, {})
    data, reason = installer.read_lockfile(project)
    assert data is None
    assert "larger than" in reason


def test_unscanned_packages_counts_only_added_or_changed_entries():
    before = {"packages": {"": {}, "node_modules/kept": {"version": "1.0.0"}}}
    after = {
        "packages": {
            "": {"name": "app"},
            "node_modules/x": {"version": "1.0.0"},
            "node_modules/kept": {"version": "1.0.0"},
            "node_modules/new-dep": {"version": "2.0.0"},
            "node_modules/x/node_modules/nested": {"version": "3.0.0"},
        }
    }
    assert installer.unscanned_packages(before, after, "x") == 2
    changed = {"packages": {**after["packages"], "node_modules/kept": {"version": "1.0.1"}}}
    assert installer.unscanned_packages(before, changed, "x") == 3
    assert installer.unscanned_packages(None, None, "x") == 0


# The gate, through the CLI


def install(runner, *args):
    return runner.invoke(cli.main, ["install", "npm", *args, "--json"])


def test_allow_with_execute_installs_exactly_the_scanned_version(runner, project, monkeypatch):
    sri = served(monkeypatch, "bs-fixture-benign")
    fake = FakeNpm(
        lock_entry=("bs-fixture-benign", "1.0.0", sri),
        extra_packages={"node_modules/dep": {"version": "1.0.0"}},
    )
    use_npm(monkeypatch, fake)

    result = install(runner, "bs-fixture-benign@1.0.0", "--execute")
    report = json.loads(result.stdout)
    assert result.exit_code == 0, result.stderr
    [(argv, kwargs)] = fake.installs
    expected = installer.install_argv(str(NPM), "bs-fixture-benign", "1.0.0", REGISTRY)
    assert argv == expected
    assert "--ignore-scripts" in argv
    assert kwargs["env"]["npm_config_ignore_scripts"] == "true"
    assert Path(kwargs["cwd"]) == project
    assert kwargs["stdin"] is subprocess.DEVNULL
    assert kwargs["timeout"] == 600

    assert report["command"] == "install"
    assert report["install"]["attempted"] is True
    assert report["install"]["argv"] == argv
    assert report["install"]["npm_version"] == "11.19.0"
    assert report["install"]["installer"] == "npm 11.19.0"
    assert (report["install"]["scripts"], report["install"]["requirements"]) == ("ignored", [])
    assert report["install"]["post_check"]["status"] == "passed"
    assert report["install"]["unscanned_packages"] == 1
    [stage] = [s for s in report["stages"] if s["id"] == "install"]
    assert stage["status"] == "ok"
    assert report["decision"]["effective_action"] == "allow"


class _StderrWithFd:
    def fileno(self):
        return 2


class _StderrWithoutFd:
    def __init__(self):
        self.written = []

    def write(self, text):
        self.written.append(text)

    def flush(self):
        pass


def test_npm_writes_to_stderr_when_it_is_a_real_descriptor(monkeypatch):
    monkeypatch.setattr(sys, "stderr", _StderrWithFd())
    assert programs._output() == 2


def test_npm_output_is_copied_to_stderr_otherwise_never_to_stdout(project, monkeypatch):
    stderr = _StderrWithoutFd()
    monkeypatch.setattr(sys, "stderr", stderr)
    seen = {}

    def npm(argv, **kwargs):
        seen.update(kwargs)
        return subprocess.CompletedProcess(argv, 0, stdout=b"added 1 package\n")

    monkeypatch.setattr(installer.subprocess, "run", npm)
    code, _ = programs.run_install("npm", ["npm"], cwd=project, env={}, timeout_s=60)
    assert code == 0
    assert seen["stdout"] == subprocess.PIPE
    assert stderr.written == ["added 1 package\n"]


def test_the_install_uses_the_chosen_output(runner, project, monkeypatch):
    sri = served(monkeypatch, "bs-fixture-benign")
    fake = FakeNpm(lock_entry=("bs-fixture-benign", "1.0.0", sri))
    use_npm(monkeypatch, fake)
    monkeypatch.setattr(programs, "_output", lambda: 99)
    install(runner, "bs-fixture-benign@1.0.0", "--execute")
    [(_, kwargs)] = fake.installs
    assert kwargs["stdout"] == 99


def test_without_execute_nothing_runs(runner, project, monkeypatch):
    served(monkeypatch, "bs-fixture-benign")
    fake = FakeNpm()
    use_npm(monkeypatch, fake)
    result = install(runner, "bs-fixture-benign@1.0.0")
    report = json.loads(result.stdout)
    assert result.exit_code == 0
    assert fake.calls == []
    assert report["install"]["attempted"] is False
    assert report["install"]["argv"][0] == "npm"
    assert any("dry run" in note for note in report["limitations"])


def test_block_installs_nothing(runner, project, monkeypatch):
    served(monkeypatch, "bs-fixture-install-remote")
    fake = FakeNpm()
    use_npm(monkeypatch, fake)
    result = install(runner, "bs-fixture-install-remote@1.0.0", "--execute")
    assert result.exit_code == 4
    assert fake.calls == []
    report = json.loads(result.stdout)
    assert report["install"] is None
    assert report["decision"]["effective_action"] == "block"


def test_a_warn_in_a_dry_run_shows_the_command_and_says_it_would_ask(runner, project, monkeypatch):
    served(monkeypatch, "expresz")
    result = install(runner, "expresz@1.0.0")
    assert result.exit_code == 3
    report = json.loads(result.stdout)
    [stage] = [s for s in report["stages"] if s["id"] == "install"]
    assert "dry run" in stage["detail"]
    assert report["decision"]["effective_action"] == "block"
    assert report["install"]["attempted"] is False
    assert report["install"]["argv"][:3] == ["npm", "install", "expresz@1.0.0"]
    text = runner.invoke(cli.main, ["install", "npm", "expresz@1.0.0"]).stdout
    assert "--execute and a confirmed Warn would run npm install expresz@1.0.0" in text


def test_a_warn_is_not_confirmed_without_a_terminal(runner, project, monkeypatch):
    served(monkeypatch, "expresz")
    fake = FakeNpm()
    use_npm(monkeypatch, fake)
    result = install(runner, "expresz@1.0.0", "--execute")
    assert result.exit_code == 3
    assert fake.installs == []
    assert json.loads(result.stdout)["decision"]["confirmed_by_user"] is False


@pytest.mark.parametrize(
    ("answer", "installed"),
    [("y\n", True), ("YES\n", True), ("\n", False), ("n\n", False), ("yep\n", False), ("", False)],
)
def test_a_warn_asks_in_a_terminal_and_defaults_to_no(
    runner, project, monkeypatch, answer, installed
):
    sri = served(monkeypatch, "expresz")
    fake = FakeNpm(lock_entry=("expresz", "1.0.0", sri))
    use_npm(monkeypatch, fake)
    monkeypatch.setattr(commands, "_interactive", lambda: True)
    result = runner.invoke(
        cli.main, ["install", "npm", "expresz@1.0.0", "--execute", "--json"], input=answer
    )
    assert "WARN: expresz@1.0.0, risk " in result.stderr.partition("Install anyway? [y/N]")[0]
    assert bool(fake.installs) is installed
    assert result.exit_code == (0 if installed else 3)
    report = json.loads(result.stdout)
    assert report["decision"]["confirmed_by_user"] is installed


def test_yes_warn_confirms_in_developer_mode_only(runner, project, monkeypatch):
    sri = served(monkeypatch, "expresz")
    fake = FakeNpm(lock_entry=("expresz", "1.0.0", sri))
    use_npm(monkeypatch, fake)
    assert install(runner, "expresz@1.0.0", "--execute", "--yes-warn").exit_code == 0
    assert len(fake.installs) == 1
    # In CI the policy turns the Warn into a Block, and --yes-warn cannot override that.
    assert install(runner, "expresz@1.0.0", "--execute", "--yes-warn", "--ci").exit_code == 4
    assert len(fake.installs) == 1


def test_a_failing_npm_is_exit_5(runner, project, monkeypatch):
    served(monkeypatch, "bs-fixture-benign")
    use_npm(monkeypatch, FakeNpm(exit_code=1))
    result = install(runner, "bs-fixture-benign@1.0.0", "--execute")
    assert result.exit_code == 5
    done = json.loads(result.stdout)["install"]
    assert (done["exit_code"], done["installer"]) == (1, "npm 11.19.0")


def test_an_npm_that_does_not_say_its_version(runner, project, monkeypatch):
    sri = served(monkeypatch, "bs-fixture-benign")
    use_npm(monkeypatch, FakeNpm(lock_entry=("bs-fixture-benign", "1.0.0", sri)))
    monkeypatch.setattr(installer, "npm_version", lambda *args: None)
    result = install(runner, "bs-fixture-benign@1.0.0", "--execute")
    done = json.loads(result.stdout)["install"]
    assert (result.exit_code, done["npm_version"], done["installer"]) == (0, None, None)


def test_a_hanging_npm_is_stopped_and_exit_5(runner, project, monkeypatch):
    served(monkeypatch, "bs-fixture-benign")
    use_npm(monkeypatch, FakeNpm(timeout=True))
    result = install(runner, "bs-fixture-benign@1.0.0", "--execute")
    assert result.exit_code == 5
    assert "was stopped" in json.loads(result.stdout)["install"]["detail"]


def test_a_lockfile_that_disagrees_with_the_scan_is_an_integrity_alarm(
    runner, project, monkeypatch
):
    served(monkeypatch, "bs-fixture-benign")
    other = compute_sri(b"different bytes from the registry")
    use_npm(monkeypatch, FakeNpm(lock_entry=("bs-fixture-benign", "1.0.0", other)))
    result = install(runner, "bs-fixture-benign@1.0.0", "--execute")
    report = json.loads(result.stdout)
    assert result.exit_code == 5
    assert report["install"]["post_check"]["status"] == "failed"
    assert any("Integrity alarm" in note for note in report["limitations"])


def test_npm_shrinkwrap_json_is_the_lockfile_checked_when_present(runner, project, monkeypatch):
    sri = served(monkeypatch, "bs-fixture-benign")
    # npm ignores package-lock.json when npm-shrinkwrap.json exists, so this matching entry
    # says nothing about the install.
    lock(project, {"node_modules/bs-fixture-benign": {"version": "1.0.0", "integrity": sri}})
    (project / "npm-shrinkwrap.json").write_text('{"lockfileVersion": 3, "packages": {"": {}}}')
    other = compute_sri(b"different bytes from the registry")
    entry = ("bs-fixture-benign", "1.0.0", other)
    use_npm(monkeypatch, FakeNpm(lock_entry=entry, lockfile="npm-shrinkwrap.json"))
    result = install(runner, "bs-fixture-benign@1.0.0", "--execute")
    assert result.exit_code == 5
    detail = json.loads(result.stdout)["install"]["post_check"]["detail"]
    assert "npm-shrinkwrap.json" in detail


def test_an_install_the_lockfile_cannot_confirm_is_exit_5(runner, project, monkeypatch):
    served(monkeypatch, "bs-fixture-benign")
    use_npm(monkeypatch, FakeNpm())  # npm succeeds but leaves no lockfile
    result = install(runner, "bs-fixture-benign@1.0.0", "--execute")
    report = json.loads(result.stdout)
    assert result.exit_code == 5
    assert report["install"]["post_check"]["status"] == "skipped"
    [stage] = [s for s in report["stages"] if s["id"] == "install"]
    assert stage["status"] == "failed"
    assert any(note.startswith("Install not verified") for note in report["limitations"])
    assert not any(note.startswith("Installed ") for note in report["limitations"])


def test_a_local_tarball_cannot_be_installed(runner, project, tmp_path, monkeypatch):
    fake = FakeNpm()
    use_npm(monkeypatch, fake)
    path = tmp_path / "pkg.tgz"
    path.write_bytes(build("bs-fixture-benign"))
    result = install(runner, str(path), "--execute")
    assert result.exit_code == 2
    assert fake.calls == []


def test_no_project_fails_before_the_scan(runner, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    def must_not_scan(*args, **kwargs):
        raise AssertionError("scanned without a project")

    monkeypatch.setattr(commands, "run_scan", must_not_scan)
    result = install(runner, "express@5.2.1", "--execute")
    assert result.exit_code == 2
    assert "npm init -y" in result.stderr


def test_no_npm_fails_before_the_scan(runner, project, monkeypatch):
    monkeypatch.setenv("PATH", str(project))

    def must_not_scan(*args, **kwargs):
        raise AssertionError("scanned without npm")

    monkeypatch.setattr(commands, "run_scan", must_not_scan)
    result = install(runner, "express@5.2.1", "--execute")
    assert result.exit_code == 5
    assert "npm was not found" in result.stderr


def served_with_integrity(monkeypatch, integrity):
    """Serve bs-fixture-benign with ``dist.integrity`` replaced, or removed when None."""
    data = build("bs-fixture-benign")
    fetcher = serve("bs-fixture-benign", {"1.0.0": data})
    url = f"{REGISTRY}/bs-fixture-benign"
    doc = json.loads(fetcher.responses[url])
    dist = doc["versions"]["1.0.0"]["dist"]
    dist.pop("shasum", None)
    if integrity is None:
        del dist["integrity"]
    else:
        dist["integrity"] = integrity
    fetcher.responses[url] = json.dumps(doc).encode()
    monkeypatch.setattr(scan, "RequestsFetcher", lambda *args, **kwargs: fetcher)


def test_an_unverified_package_is_not_installed(runner, project, monkeypatch):
    served_with_integrity(monkeypatch, None)
    fake = FakeNpm()
    use_npm(monkeypatch, fake)
    # A missing hash makes the default policy Warn; even a confirmed Warn is not installed.
    result = install(runner, "bs-fixture-benign@1.0.0", "--execute", "--yes-warn")
    assert result.exit_code == 5
    assert fake.installs == []
    [stage] = [s for s in json.loads(result.stdout)["stages"] if s["id"] == "install"]
    assert "integrity was not verified" in stage["detail"]


def test_a_broken_sha512_beside_a_matching_sha1_is_not_installed(runner, project, monkeypatch):
    sha1 = compute_sri(build("bs-fixture-benign"), "sha1")
    served_with_integrity(monkeypatch, f"sha512-not*base64 {sha1}")
    fake = FakeNpm()
    use_npm(monkeypatch, fake)
    result = install(runner, "bs-fixture-benign@1.0.0", "--execute", "--yes-warn")
    report = json.loads(result.stdout)
    assert report["package"]["integrity_verified"] is False
    assert result.exit_code == 5
    assert fake.installs == []


def test_integrity_verified_follows_the_hash_check_not_the_findings(runner, monkeypatch):
    served_with_integrity(monkeypatch, "sha512-not*base64")
    # Even with no finding raised for the unusable hash, the bytes were not verified.
    monkeypatch.setattr(pipeline, "integrity_finding", lambda result: None)
    result = runner.invoke(cli.main, ["scan", "bs-fixture-benign@1.0.0", "--json"])
    assert json.loads(result.stdout)["package"]["integrity_verified"] is False


@pytest.mark.parametrize(
    "integrity",
    [
        None,
        "",
        "sha512-not*base64",
        "md5-AAAA",
        "sha512-AAAA",
        f"sha512-AAAA {compute_sri(b'x', 'sha1')}",
    ],
)
def test_a_hash_the_lockfile_check_cannot_use_never_reaches_npm(project, monkeypatch, integrity):
    fake = FakeNpm()
    use_npm(monkeypatch, fake)
    package = {
        "name": "x",
        "version": "1.0.0",
        "integrity": integrity,
        "integrity_verified": True,
    }
    npm = installer.NpmInstaller(package, REGISTRY, project, timeout_s=60, npm=NPM, environ={})
    outcome = gate("allow", None, npm, execute=True)
    assert (outcome.exit_code, outcome.execution) == (5, None)
    assert fake.calls == []


def test_nobody_is_asked_to_confirm_a_package_that_cannot_be_installed(
    runner, project, monkeypatch
):
    served_with_integrity(monkeypatch, None)
    fake = FakeNpm()
    use_npm(monkeypatch, fake)
    monkeypatch.setattr(commands, "_interactive", lambda: True)
    result = runner.invoke(
        cli.main, ["install", "npm", "bs-fixture-benign@1.0.0", "--execute", "--json"], input="y\n"
    )
    assert "Install anyway" not in result.stderr
    assert result.exit_code == 5
    assert fake.installs == []


def test_the_install_is_in_the_audit_event(runner, project, monkeypatch, audit_log):
    sri = served(monkeypatch, "bs-fixture-benign")
    use_npm(monkeypatch, FakeNpm(lock_entry=("bs-fixture-benign", "1.0.0", sri)))
    install(runner, "bs-fixture-benign@1.0.0", "--execute")
    [line] = audit_log.read_text(encoding="ascii").splitlines()
    event = json.loads(line)
    assert event["command"] == "install"
    assert event["install"]["post_check"]["status"] == "passed"
    assert event["exit_code"] == 0


def test_the_audit_event_keeps_no_install_diagnostics(runner, project, monkeypatch, audit_log):
    served(monkeypatch, "bs-fixture-benign")

    def cannot_start(argv, **kwargs):
        if argv[1:] == ["--version"]:
            return subprocess.CompletedProcess(argv, 0, stdout="11.19.0\n")
        raise OSError(2, "private-diagnostic-text")

    monkeypatch.setattr(installer.subprocess, "run", cannot_start)
    monkeypatch.setattr(installer, "find_npm", lambda project, environ: NPM)
    result = install(runner, "bs-fixture-benign@1.0.0", "--execute")
    assert result.exit_code == 5
    # The report explains the failure; the log keeps only what happened.
    assert "private-diagnostic-text" in json.loads(result.stdout)["install"]["detail"]
    line = audit_log.read_text(encoding="ascii")
    assert "private-diagnostic-text" not in line
    event = json.loads(line)
    assert "detail" not in event["install"]
    assert "detail" not in event["install"]["post_check"]
    assert (event["install"]["exit_code"], event["exit_code"]) == (None, 5)


def test_an_install_without_an_audit_trail_does_not_report_success(
    runner, project, tmp_path, monkeypatch
):
    sri = served(monkeypatch, "bs-fixture-benign")
    use_npm(monkeypatch, FakeNpm(lock_entry=("bs-fixture-benign", "1.0.0", sri)))
    blocker = tmp_path / "not-a-folder"
    blocker.write_bytes(b"")
    monkeypatch.setattr("boomstack.audit.default_log_path", lambda: blocker / "events.log")
    result = install(runner, "bs-fixture-benign@1.0.0", "--execute")
    assert result.exit_code == 1
    assert json.loads(result.stdout)["exit_code"] == 1


def test_the_text_report_shows_the_command_that_ran(runner, project, monkeypatch):
    sri = served(monkeypatch, "bs-fixture-benign")
    use_npm(monkeypatch, FakeNpm(lock_entry=("bs-fixture-benign", "1.0.0", sri)))
    result = runner.invoke(cli.main, ["install", "npm", "bs-fixture-benign@1.0.0", "--execute"])
    assert result.stdout.startswith("BOOM STACK install: bs-fixture-benign@1.0.0")
    assert "Install:   ran npm install bs-fixture-benign@1.0.0 --ignore-scripts" in result.stdout
    assert "with the scanned integrity" in result.stdout


# pip


def test_pip_has_no_execute_option(runner):
    result = runner.invoke(cli.main, ["install", "pip", "requests", "--execute"])
    assert result.exit_code == 2
    assert "No such option" in result.stderr


@pytest.mark.parametrize("name", ["../simple", "a/b", "requests?x=1", "-r", "", "a b"])
def test_pip_refuses_names_that_could_change_the_url(runner, name, monkeypatch):
    def must_not_fetch(*args, **kwargs):
        raise AssertionError("fetched")

    monkeypatch.setattr(commands, "RequestsFetcher", must_not_fetch)
    result = runner.invoke(cli.main, ["install", "pip", name])
    assert result.exit_code == 2


def test_pip_shows_sanitised_metadata_and_installs_nothing(runner, monkeypatch):
    from tests.conftest import FakeFetcher

    body = {
        "info": {
            "name": "Demo_Pkg",
            "version": "1.2.3",
            "summary": "fake\N{RIGHT-TO-LEFT OVERRIDE} verdict\rALLOW",
            "author": "someone",
            "requires_dist": ["a", "b"],
        },
        "releases": {"1.2.3": []},
    }
    fetcher = FakeFetcher({"https://pypi.org/pypi/demo-pkg/json": json.dumps(body).encode()})
    monkeypatch.setattr(commands, "RequestsFetcher", lambda *args, **kwargs: fetcher)
    result = runner.invoke(cli.main, ["install", "pip", "Demo_Pkg"])
    assert result.exit_code == 0
    assert fetcher.requests == ["https://pypi.org/pypi/demo-pkg/json"]
    assert "\N{RIGHT-TO-LEFT OVERRIDE}" not in result.stdout
    assert "\r" not in result.stdout
    assert "Nothing was installed" in result.stdout


@pytest.mark.parametrize(
    ("body", "reason"),
    [
        (b"<html>502 Bad Gateway</html>", "not valid JSON"),
        (b"{}", "no project information"),
        (b'{"info": 1}', "no project information"),
        (b"[]", "no project information"),
    ],
)
def test_pip_reports_an_unusable_answer_as_a_failure(runner, monkeypatch, body, reason):
    from tests.conftest import FakeFetcher

    fetcher = FakeFetcher({"https://pypi.org/pypi/requests/json": body})
    monkeypatch.setattr(commands, "RequestsFetcher", lambda *args, **kwargs: fetcher)
    result = runner.invoke(cli.main, ["install", "pip", "requests"])
    assert result.exit_code == 1
    assert "could not fetch the PyPI metadata" in result.stderr
    assert reason in result.stderr
    assert "latest version" not in result.stdout


def test_the_final_character_check_stands_on_its_own(monkeypatch):
    # Even if the name validator let something through, no argument reaches npm unless every
    # character is one cmd.exe treats literally.
    monkeypatch.setattr(installer, "is_valid_name", lambda name: True)
    monkeypatch.setattr(installer, "is_exact_version", lambda version: True)
    for name in ("a&calc", "a%PATH%", "a b", 'a"b', "a^b", "a|b", "a!b"):
        with pytest.raises(InstallError):
            installer.install_argv("npm", name, "1.0.0", REGISTRY)
    # cmd.exe ends the command at a newline, which would drop --ignore-scripts.
    with pytest.raises(InstallError, match="unsafe npm argument"):
        installer.install_argv("npm", "a", "1.0.0\n", REGISTRY)


def test_a_warn_left_by_a_ci_policy_is_never_confirmed():
    package = {"integrity": compute_sri(b"x"), "integrity_verified": True}
    npm = installer.NpmInstaller(package, REGISTRY, Path(), timeout_s=60, npm=NPM, environ={})
    report = {"decision": {"action": "warn"}, "package": package}
    assert commands._confirm_warn(report, npm, "ci", execute=True, yes_warn=True) is False
    assert commands._confirm_warn(report, npm, "developer", execute=False, yes_warn=True) is None


# Found in the final review


def test_an_interrupted_install_is_audited(runner, project, monkeypatch, audit_log):
    served(monkeypatch, "bs-fixture-benign")

    def interrupted(argv, **kwargs):
        if argv[1:] == ["--version"]:
            return subprocess.CompletedProcess(argv, 0, stdout="11.19.0\n")
        raise KeyboardInterrupt

    monkeypatch.setattr(installer.subprocess, "run", interrupted)
    monkeypatch.setattr(installer, "find_npm", lambda project, environ: NPM)
    result = install(runner, "bs-fixture-benign@1.0.0", "--execute")
    assert result.exit_code == 1
    assert "may be incomplete" in result.stderr
    [line] = audit_log.read_text(encoding="ascii").splitlines()
    event = json.loads(line)
    assert (event["command"], event["error"]) == ("install", "KeyboardInterrupt")


def test_an_unwritable_json_out_after_an_install_keeps_the_install_exit_code(
    runner, project, tmp_path, monkeypatch, audit_log
):
    sri = served(monkeypatch, "bs-fixture-benign")
    use_npm(monkeypatch, FakeNpm(lock_entry=("bs-fixture-benign", "1.0.0", sri)))
    out = tmp_path / "missing-dir" / "report.json"
    result = runner.invoke(
        cli.main,
        ["install", "npm", "bs-fixture-benign@1.0.0", "--execute", "--json-out", str(out)],
    )
    assert result.exit_code == 0
    assert "cannot write" in result.stderr
    assert "Install:   ran npm install" in result.stdout
    [line] = audit_log.read_text(encoding="ascii").splitlines()
    assert json.loads(line)["exit_code"] == 0


def test_install_notes_are_kept_when_the_scan_note_is_absent(config, tmp_path):
    from boomstack.report import as_install_report
    from tests.unit.test_report import local_report

    report = local_report(config, tmp_path, "bs-fixture-benign")
    report["limitations"] = ["something else"]
    npm = installer.NpmInstaller(None, REGISTRY, tmp_path, timeout_s=60, npm=None, environ={})
    outcome = gate("block", None, npm, execute=False)
    as_install_report(report, outcome)
    assert report["limitations"][-1].startswith("Nothing was installed")


def test_an_install_without_npm_does_not_start(project, monkeypatch):
    fake = FakeNpm()
    use_npm(monkeypatch, fake)
    package = {
        "name": "x",
        "version": "1.0.0",
        "integrity": compute_sri(b"x"),
        "integrity_verified": True,
    }
    npm = installer.NpmInstaller(package, REGISTRY, project, timeout_s=60, npm=None, environ={})
    with pytest.raises(InstallError, match="npm was not found"):
        gate("allow", None, npm, execute=True)
    assert fake.calls == []
