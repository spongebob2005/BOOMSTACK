"""Programs that install packages, in install scripts: what they get from an address is run."""

import json
import time

import pytest
from hypothesis import given
from hypothesis import strategies as st

from boomstack.features.install_commands import installed_files, pip_arguments, runs_address
from boomstack.features.package_files import Copy, PackageFiles
from boomstack.features.schema import (
    KIND_SCRIPT_REMOTE_EXEC,
    KIND_SCRIPT_RUNS_EXTERNAL,
    KIND_SCRIPT_RUNS_FILE,
    KIND_SCRIPT_RUNS_JS,
    KIND_SCRIPT_RUNS_UNREADABLE,
)
from boomstack.features.scripts import analyse_scripts

URL = "https://files.example.test/x"


def observe(hook, files=None, **scripts):
    manifest = {"name": "p", "scripts": {**scripts, "postinstall": hook}}
    files = {**(files or {}), "package.json": json.dumps(manifest)}
    copies = {f"package/{name}": [Copy(f"package/{name}", text)] for name, text in files.items()}
    files = PackageFiles("package", copies, name="p")
    path = "package/package.json"
    return analyse_scripts(manifest, json.dumps(manifest), path, "package", files, False)


def details(observations, kind):
    return {o.detail for o in observations if o.kind == kind}


def is_remote(observations):
    return bool(details(observations, KIND_SCRIPT_REMOTE_EXEC))


@pytest.mark.parametrize(
    "hook",
    [
        f"npm install {URL}.tgz",
        f"npm i -f {URL}",
        f"npm inst {URL}",
        f"npm it {URL}",
        f"npm installTest {URL}",
        f"npm {URL} install",
        f"npm install alias@{URL}",
        f"npm install @scope/alias@{URL}",
        f"npm install left-pad git+{URL}.git#main",
        "npm install git@git.example.test:a/b.git",
        "npm install user/project",
        "npm install alias@user/project#branch",
        "npm install github:user/project",
        "npm install https:files.example.test/x",
        "npm install user%2fproject/x",
        f"node /usr/lib/node_modules/npm/bin/npm-cli.js install {URL}",
        f"node $npm_execpath install {URL}",
        f"node /usr/lib/node_modules/npm/bin/npx-cli.js {URL}",
        f"echo {URL} | xargs npm install",
        f"echo {URL} | xargs rpm -i",
        f"cargo install --git {URL}",
        f"conda install -y {URL}.tar.bz2",
        r"rundll32 \\files.example.test\share\x.dll,Run",
        r"\\files.example.test\share\x.exe",
        r"start \\files.example.test@SSL\share\x.exe",
        "npm init user/project",
        f"npm link {URL}",
        f"npm --tag x install left-pad {URL}",
        f"npm --tag x --other y exec {URL}",
        f"npm exec --package={URL} -- x",
        f"npm exec --package {URL} -- x",
        f"npx -y {URL}",
        f"npx -p {URL} x",
        "npx user/project",
        f"yarn add {URL}",
        f"yarn global add {URL}",
        f"yarn dlx {URL}",
        f"pnpm add {URL}",
        f"bun add {URL}",
        f"bun a {URL}",
        "HTTPS=1 npm install HTTPS://files.example.test/x",
        f"rpm -i {URL}.rpm",
        f"rpm -Uvh {URL}",
        f"rpm --nodeps --force -ivh {URL}",
        f"rpm --install {URL}",
        f"sudo rpm --reinstall {URL}",
        f"doas rpm -i {URL}",
        f"dnf install -y {URL}.rpm",
        f"yum -y localinstall {URL}",
        f"zypper in {URL}",
        f"pacman -U {URL}.pkg.tar.zst",
        f"yay --noconfirm -U {URL}",
        f"pacman -yU {URL}",
        f"pacman --upgrade {URL}",
        f"flatpak install {URL}.flatpakref",
        f"brew install {URL}.rb",
        f"pip install {URL}",
        f"pip3.12 install -q {URL}",
        f"pip install 'x @ {URL}'",
        f"pip install 'x[extra] @ {URL}'",
        f"pip install x @ {URL}",
        f"pip install -r {URL}",
        f"pip install -r{URL}",
        f"pip install -c {URL} x",
        f"pip install -c{URL} x",
        f"pip install --constraint={URL} x",
        f"pip install --requirement={URL}",
        f"pip install -e git+{URL}#egg=x",
        f"pip wheel {URL}",
        f"python -m pip install {URL}",
        f"python3 -mpip install {URL}",
        f"uv pip install {URL}",
        f"uv run {URL}.py",
        f"uv run --python 3.12 {URL}.py",
        f"uvx --from {URL} x",
        f"uv tool run {URL}",
        f"pipx install {URL}",
        f"pipx run {URL}.py",
        f"deno run -A {URL}.js",
        f"deno {URL}.js",
        f"deno eval \"import '{URL}.js'\"",
        f"msiexec /i {URL}.msi /qn",
        f"msiexec.exe /quiet /i{URL}",
        r"msiexec /i \\files.example.test\share\x.msi",
        f"mshta {URL}.hta",
        f"regsvr32 /s /u /i:{URL}.sct scrobj.dll",
        f"powershell \"Start-Process msiexec -ArgumentList '/i {URL}'\"",
        f"powershell \"Start-Process msiexec -ArgumentList '/i','{URL}'\"",
        f"timeout 5 rpm -i {URL}",
        f"powershell Start-Process msiexec -ArgumentList '/i {URL}'",
        f'sh -c "rpm -i {URL}"',
        f"URL={URL}; rpm -i $URL",
        f"if true; then pip install {URL}; fi",
        f"node -e \"require('child_process').execSync('rpm -i {URL}')\"",
    ],
)
def test_installing_from_an_address_runs_what_is_there(hook):
    assert is_remote(observe(hook))


@pytest.mark.parametrize(
    "hook",
    [
        "npm install left-pad",
        "npm install @scope/name@1.0.0",
        "npm install alias@npm:left-pad@1",
        "npm install --prefix client/app",
        "npm --prefix client/app install left-pad",
        "npm install ./folder",
        "npm install ../a/b",
        "npm install --https-proxy https://proxy.example.test left-pad",
        f"npm view {URL}",
        "npm run build/all",
        f"npx open-cli {URL}",
        f"npx -y wait-on {URL}",
        f"npm exec -y -- wait-on {URL}",
        "yarn --cwd client/app install",
        "pnpm -C packages/a install",
        # These do not take an address.
        f"dpkg -i {URL}.deb",
        f"apt-get install -y {URL}.deb",
        f"apk add {URL}.apk",
        # Here, nothing is installed.
        f"rpm --import {URL}.key",
        f"rpm -qip {URL}.rpm",
        f"rpm -Kv {URL}.rpm",
        f"dnf config-manager --add-repo {URL}",
        f"flatpak remote-add --if-not-exists x {URL}",
        "apt-get install -y libfoo",
        "pacman -S --noconfirm libfoo",
        "brew install user/tap/libfoo",
        f"uvx ruff {URL}",
        f"uv run x.py {URL}",
        f"deno run --allow-net={URL} x.ts",
        f"deno run x.ts {URL}",
        "msiexec /x {0-0} /passive",
        f"echo run npm install {URL}",
        f"node -e \"console.log('run npm install {URL}')\"",
        f"open {URL}",
        f"rundll32 url.dll,FileProtocolHandler {URL}",
        "cargo build --release",
    ],
)
def test_other_commands_with_names_and_addresses(hook):
    assert not is_remote(observe(hook))


@pytest.mark.parametrize(
    "command",
    [
        "dpkg -i x",
        "dpkg --install ./x",
        "rpm -i x",
        "pacman -U x",
        "pacman -U x.pkg.tar.zst",
        "apk add --allow-untrusted x.apk",
        "snap install --dangerous x.snap",
        "flatpak install x.flatpak",
        "msiexec /i x /qn",
        r"msiexec /i C:\x",
        "installer -pkg x.pkg -target /",
        "dnf install -y x.RPM",
        "pip install x.whl",
        "python -m pip install ./x.whl",
    ],
)
def test_a_downloaded_package_is_run_when_it_is_installed(command):
    assert is_remote(observe(f"curl -so x {URL} && {command}"))
    assert not is_remote(observe(command))


@pytest.mark.parametrize(
    "command",
    [
        "dpkg -s libfoo",
        "rpm -q x",
        "pacman -Q x",
        "msiexec /x {0-0} /passive",
        "apt install libfoo",
    ],
)
def test_a_download_is_not_run_by_other_commands(command):
    assert not is_remote(observe(f"curl -so x {URL} && {command}"))


@pytest.mark.parametrize(
    ("command", "file"),
    [
        ("sudo dpkg -i ./a.deb", "a.deb"),
        ("rpm -i a", "a"),
        ("pip install ./a.whl", "a.whl"),
        ("pip install ./lib", "lib/pyproject.toml"),
    ],
)
def test_a_package_in_the_package_was_not_analysed(command, file):
    found = observe(command, {file: ""})
    assert f"package/{file}" in details(found, KIND_SCRIPT_RUNS_UNREADABLE)


@pytest.mark.parametrize(
    ("command", "file"),
    [
        ("pip install .", "setup.py"),
        ("pip install -e '.[all]'", "setup.py"),
        ("pip install --editable=./lib", "lib/setup.py"),
        ("python3 -m pip install -q ./lib", "lib/setup.py"),
        ("cd lib && pip install .", "lib/setup.py"),
    ],
)
def test_pip_runs_the_setup_of_a_folder(command, file):
    found = observe(command, {file: "import os"})
    assert f"package/{file}" in {o.path for o in found if o.kind == KIND_SCRIPT_RUNS_FILE}


@pytest.mark.parametrize("option", ["-r", "-c"])
def test_pip_follows_the_addresses_in_a_list(option):
    lines = f"left\n--index-url https://pypi.org/simple\n# {URL}\nright @ {URL}\n"
    found = observe(f"pip install {option} list.txt x", {"list.txt": lines})
    (remote,) = [o for o in found if o.kind == KIND_SCRIPT_REMOTE_EXEC]
    assert (remote.path, remote.line) == ("package/list.txt", 4)


@pytest.mark.parametrize("option", ["-r", "-c"])
def test_a_list_that_is_not_in_the_package_is_reported(option):
    command = f"pip install {option} list.txt"
    assert "list.txt" in details(observe(command), KIND_SCRIPT_RUNS_EXTERNAL)
    found = observe(f"echo x > list.txt; {command}", {"list.txt": "x"})
    assert "list.txt" in str(details(found, KIND_SCRIPT_RUNS_UNREADABLE))
    assert not details(observe(command, {"list.txt": "x"}), KIND_SCRIPT_RUNS_EXTERNAL)


@pytest.mark.parametrize(
    "command",
    ["npm inst left-pad", "npm in left-pad", "bun a left-pad", "pnpm it left-pad"]
    + ["pip install left"],
)
def test_another_package_is_reported_by_its_name(command):
    assert command in details(observe(command), KIND_SCRIPT_RUNS_EXTERNAL)


def test_only_what_pip_installs_is_reported():
    found = observe("pip install --index-url https://pypi.org/simple left")
    assert details(found, KIND_SCRIPT_RUNS_EXTERNAL) == {"pip install left"}
    assert not details(observe("pip install .", {"setup.py": ""}), KIND_SCRIPT_RUNS_EXTERNAL)


@pytest.mark.parametrize(
    ("name", "args", "files"),
    [
        ("apt", ["install", "a.deb", "b.deb.sig", "c"], ["a.deb"]),
        ("msiexec", ["/i", URL, "/qn"], []),
        ("msiexec", ["/iC:a", "/i", "b", "c.msi"], ["c.msi", "C:a", "b"]),
    ],
)
def test_the_files_that_an_installer_gets(name, args, files):
    assert installed_files(name, args) == files


@pytest.mark.parametrize(
    ("command", "file"), [("ruby s.rb", "s.rb"), ("perl s.pl", "s.pl"), ("python s.py", "s.py")]
)
def test_a_command_in_the_comment_of_a_program_is_none(command, file):
    text = f"=begin\npip install {URL}\n=end\n=cut\n"
    text = f'"""\npip install {URL}\n"""\n' if file == "s.py" else text
    assert not is_remote(observe(command, {file: text}))


@pytest.mark.parametrize("command", ["it", "install-test", "installTest", "cit", "tes", "res"])
def test_other_names_of_commands_that_run_a_script(command):
    found = observe(f"npm {command}", {"a.js": ""}, test="node a.js", restart="node a.js")
    assert details(found, KIND_SCRIPT_RUNS_JS)


def test_scripts_with_the_names_that_only_npm_has_for_install():
    files = {"a.js": ""}
    found = observe("yarn in", files, **{"in": "node a.js"})
    assert details(found, KIND_SCRIPT_RUNS_JS)
    assert not details(observe("yarn it", files, test="node a.js"), KIND_SCRIPT_RUNS_JS)


def test_a_makefile_that_installs_from_an_address():
    assert is_remote(observe("make", {"Makefile": f"all:\n\tpip install {URL}\n"}))


@pytest.mark.parametrize(
    "command",
    [
        "pip install " + "a " * 300 + ".",
        "npm install " + "a " * 300 + "./lib",
        "rpm -i " + "a " * 300 + "b",
    ],
)
def test_more_packages_than_are_followed_are_reported(command):
    found = observe(command, {"setup.py": "", "lib/package.json": "{}", "b": ""})
    assert "more packages than are followed per command" in details(
        found, KIND_SCRIPT_RUNS_UNREADABLE
    )


WORDS = st.sampled_from(
    ["npm", "npx", "pip", "rpm", "deno", "uv", "msiexec", "install", "x", "in", "run", "-i", "-U"]
    + ["/i", "-p", "--package=", "--", "-", "", "=", "@", "a/b", URL, "--tag", "\\\\", "-r", "."]
)


@given(name=WORDS, args=st.lists(WORDS | st.text(max_size=5), max_size=8))
def test_any_words_are_read(name, args):
    assert runs_address(name, args) in (True, False)
    assert set(installed_files(name, args)) <= {*args, *(a[2:] for a in args)}
    assert all(isinstance(word, str) for word, _ in pip_arguments(args))


@pytest.mark.parametrize("name", ["npm", "npx", "pip", "uv", "deno", "rpm", "msiexec", "other"])
@pytest.mark.parametrize(
    "piece", ["x -a ", "a/b- ", "install ", "/i ", "rpm ", "-p= ", "a@", "-i", "a@b.c", "[", "a "]
)
def test_long_commands_take_no_time(name, piece):
    args = (piece * 100_000).split(" ")
    start = time.monotonic()
    runs_address(name, args)
    installed_files(name, args)
    list(pip_arguments(args))
    assert time.monotonic() - start < 5
