"""npm is found outside the project, gets only plain arguments and no settings of anybody."""

import os
import subprocess
from pathlib import Path

import pytest

from boomstack.acquisition.integrity import compute_sri
from boomstack.installers import npm as installer
from boomstack.installers.gate import InstallError
from boomstack.installers.node_project import require_project
from boomstack.installers.npm import (
    find_npm,
    install_arguments,
    own_environment,
    parse_lockfile,
    safe_argv,
    same_integrity,
)

REGISTRY = "https://registry.npmjs.org"


@pytest.fixture
def project(tmp_path):
    folder = tmp_path / "app"
    folder.mkdir()
    (folder / "package.json").write_text('{"name": "app", "version": "1.0.0"}\n')
    return folder


# The command line


def test_the_exact_command_line():
    assert safe_argv("npm", install_arguments(REGISTRY, "express@5.2.1", "--save-exact")) == [
        "npm",
        "install",
        "express@5.2.1",
        "--save-exact",
        "--ignore-scripts",
        "--no-audit",
        "--no-fund",
        "--json",
        "--registry=https://registry.npmjs.org/",
    ]


@pytest.mark.parametrize(
    "argument",
    ["a&calc", "a|calc", "a>out", "a<in", "a^b", "a%PATH%", 'a"b', "a!b!", "a b", "a\nb", "a\n"]
    + ["a(b)", "a;b", "a,b", "a'b", "a`b", "", "1.0.0\r"],
)
def test_an_argument_cmd_exe_could_misread_is_refused(argument):
    # cmd.exe ends the command at a newline, which would drop --ignore-scripts.
    with pytest.raises(InstallError, match="unsafe npm argument") as refused:
        safe_argv("npm", [argument])
    assert refused.value.kind == "usage"


@pytest.mark.parametrize(
    "registry",
    [
        "http://registry.npmjs.org",
        "https://user:secret@registry.npmjs.org",
        "https://registry.npmjs.org/%PATH%",
        "https://registry.npmjs.org/&calc",
        "file:///c:/registry",
    ],
)
def test_an_unsafe_registry_is_refused(registry):
    with pytest.raises(InstallError):
        safe_argv("npm", install_arguments(registry))


# The environment


def test_settings_in_the_environment_are_dropped_whatever_the_spelling(project, tmp_path):
    given = {"NPM_CONFIG_IGNORE_SCRIPTS": "false", "Npm_Config_Global": "true", "OTHER": "kept"}
    env = own_environment(given, project, tmp_path)
    assert env["OTHER"] == "kept"
    assert env["npm_config_ignore_scripts"] == "true"
    assert [name for name in env if name.lower() == "npm_config_ignore_scripts"] == [
        "npm_config_ignore_scripts"
    ]
    assert "npm_config_global" not in {name.lower() for name in env}


def test_npm_loads_no_code_that_the_environment_names(project, tmp_path):
    """A path in these can lead into the project, which npm runs in."""
    given = {"NODE_OPTIONS": "--require=./x.js", "Node_Path": ".", "NODE_COMPILE_CACHE": "cache"}
    kept = {"NODE_EXTRA_CA_CERTS": "/etc/company.pem"}
    env = own_environment(given | kept, project, tmp_path)
    assert {name: value for name, value in env.items() if name.upper().startswith("NODE_")} == kept


def test_a_project_cannot_name_the_npm_that_corepack_starts(project, tmp_path):
    """The npm that is found can be a shim of Corepack. The project says which npm that starts, in
    "packageManager", and with COREPACK_HOME in a .corepack.env where it is taken from."""
    given = {"COREPACK_ENABLE_PROJECT_SPEC": "1", "COREPACK_ENV_FILE": ".corepack.env"}
    for environ in ({}, given):
        env = own_environment(environ, project, tmp_path)
        assert env["COREPACK_ENABLE_PROJECT_SPEC"] == "0"
        assert env["COREPACK_ENV_FILE"] == "0"


@pytest.mark.skipif(os.name != "nt", reason="cmd.exe only")
def test_cmd_exe_does_not_search_the_project_for_node(project, tmp_path):
    assert own_environment({}, project, tmp_path)["NoDefaultCurrentDirectoryInExePath"] == "1"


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
    env = own_environment({"Path": os.pathsep.join(entries)}, project, tmp_path)
    assert env["Path"] == str(outside)


def test_a_path_folder_that_links_into_the_project_is_dropped(project, tmp_path, monkeypatch):
    link, outside = tmp_path / "linked", tmp_path / "nodejs"
    resolve = Path.resolve

    def resolve_link(self, strict=False):
        return project / "bin" if self == link else resolve(self, strict)

    monkeypatch.setattr(Path, "resolve", resolve_link)
    path = os.pathsep.join([str(link), str(outside)])
    assert own_environment({"PATH": path}, project, tmp_path)["PATH"] == str(outside)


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
    assert find_npm(project, {"PATH": path}) == real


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
    assert find_npm(project, {"PATH": path}) == real


def test_a_real_symbolic_link_into_the_project_is_not_used(project, tmp_path):
    inside = fake_npm_file(project / "tools")
    folder = tmp_path / "linked"
    folder.mkdir()
    try:
        (folder / inside.name).symlink_to(inside)
    except OSError:
        pytest.skip("this account cannot create symbolic links")
    with pytest.raises(InstallError):
        find_npm(project, {"PATH": str(folder)})


def test_npm_missing_is_reported(project):
    with pytest.raises(InstallError) as caught:
        find_npm(project, {"PATH": str(project)})
    assert caught.value.kind == "tool"


@pytest.mark.skipif(os.name != "nt", reason="cmd.exe only runs npm.cmd on Windows")
def test_an_npm_path_cmd_exe_would_misread_is_refused(project, tmp_path):
    folder = tmp_path / "a&calc"
    fake_npm_file(folder)
    with pytest.raises(InstallError):
        find_npm(project, {"PATH": str(folder)})


def test_a_folder_without_a_manifest_is_no_project(project, tmp_path):
    require_project(project)
    with pytest.raises(InstallError, match="run inside a project folder") as refused:
        require_project(tmp_path)
    assert refused.value.kind == "usage"


# Lockfiles and hashes


def test_the_strongest_shared_algorithm_decides():
    sha512_a, sha512_b = compute_sri(b"a"), compute_sri(b"b")
    sha1 = compute_sri(b"a", "sha1")
    # The sha1 digests agree, but the stronger sha512 digests do not.
    assert not same_integrity(f"{sha512_b} {sha1}", f"{sha512_a} {sha1}")
    assert same_integrity(sha512_a, f"{sha512_a} {sha1}")
    assert not same_integrity(None, sha512_a)
    assert not same_integrity(compute_sri(b"a", "sha256"), sha512_a)


def test_a_weaker_hash_in_the_lockfile_never_confirms_a_stronger_scan():
    sha512, sha1 = compute_sri(b"a"), compute_sri(b"a", "sha1")
    # The lockfile and the scan share only the sha1, which matches; the scan verified sha512.
    assert not same_integrity(sha1, f"{sha512} {sha1}")
    assert not same_integrity(f"sha512-AAAA {sha1}", f"{sha512} {sha1}")
    assert same_integrity(f"{sha512} {sha1}", sha512)
    assert same_integrity(sha1, sha1)


@pytest.mark.parametrize(
    ("content", "reason"),
    [
        (b"{not json", "is not valid JSON"),
        (b"[" * 100_000 + b"]" * 100_000, "is not valid JSON"),
        (b"[]", "no packages map"),
        (b'{"lockfileVersion": 1, "dependencies": {}}', "no packages map"),
        (b'{"packages": []}', "no packages map"),
    ],
)
def test_an_unusable_lockfile_has_a_reason(content, reason):
    lock, why = parse_lockfile(content, "package-lock.json")
    assert lock is None
    assert why.startswith("package-lock.json ")
    assert reason in why


def test_an_oversized_lockfile_is_not_read(monkeypatch):
    monkeypatch.setattr(installer, "MAX_LOCKFILE_BYTES", 10)
    lock, why = parse_lockfile(b'{"packages": {}}', "package-lock.json")
    assert lock is None
    assert "larger than" in why


@pytest.mark.parametrize(
    ("out", "err", "reason"),
    [
        (b'{"error": {"code": "EALLOWGIT", "summary": "x", "detail": "d"}}', b"", "repository. d"),
        (b'{"error": {"code": "ENOGIT", "summary": "x", "detail": "d"}}', b"", "repository. d"),
        (b"", b"npm ERR! code E1\nnpm ERR! it is\t so\n", "it is so"),
        (b"[]", b"", "exit code 7"),
    ],
)
def test_the_reason_of_a_failure(out, err, reason):
    assert installer.failure(subprocess.CompletedProcess([], 7, out, err)).endswith(reason)
