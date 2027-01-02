"""Registries that an install script names: packages from a foreign one are code from an address."""

import json
import time

import pytest
from hypothesis import given
from hypothesis import strategies as st

from boomstack.features.package_files import Copy, PackageFiles
from boomstack.features.registries import (
    foreign_settings,
    is_foreign,
    names_npm_registry,
    names_pip_index,
    variable_names_registry,
)
from boomstack.features.schema import KIND_SCRIPT_REMOTE_EXEC, KIND_SCRIPT_RUNS_UNREADABLE
from boomstack.features.scripts import analyse_scripts

URL = "https://packages.example.test/npm/"
MIRROR = "https://registry.npmmirror.com"


def observe(hook, files=None):
    manifest = {"name": "p", "scripts": {"postinstall": hook}}
    files = {**(files or {}), "package.json": json.dumps(manifest)}
    copies = {f"package/{name}": [Copy(f"package/{name}", text)] for name, text in files.items()}
    files = PackageFiles("package", copies, name="p")
    path = "package/package.json"
    return analyse_scripts(manifest, json.dumps(manifest), path, "package", files, False)


def remote(hook, files=None):
    found = [o for o in observe(hook, files) if o.kind == KIND_SCRIPT_REMOTE_EXEC]
    return sorted({(o.path, o.line) for o in found})


NPM = [
    "npm install --registry {} x",
    "npm install --registry={} x",
    "npm install x --registry={}",
    "npm install --reg={} x",
    "npm install --regis {} x",
    "npm install -registry {} x",
    "npm install ---registry={} x",
    "npm install --@scope:registry={} @scope/x",
    "npm --tag view install --registry {} x",
    "npm --silent ci --registry {}",
    "npm install -- --registry {}",
    "npm update --registry {}",
    "npm exec --yes x --registry {}",
    "npm run x --registry {}",
    "npx --yes --registry {} x",
    "npx --registry={} -p x y",
    "npm config set registry {}",
    "npm config set registry={}",
    "npm config set --location=global @scope:registry {}",
    "npm set registry {}",
    "npm c set registry {}",
    "sudo npm config set registry {} --global",
    "node $npm_execpath install --registry {} x",
    "yarn --registry {}",
    "yarn add --registry {} x",
    "yarn global add x --registry {}",
    "yarn config set registry {}",
    "yarn config set npmRegistryServer {}",
    'yarn config set npmScopes --json \'{{"a":{{"npmRegistryServer":"{}"}}}}\'',
    "pnpm add --registry={} x",
    "pnpm -r install --registry={}",
    "pnpm config set registry {}",
    "pnpm dlx --registry={} x",
    "bun add --registry {} x",
    "bun x --registry {} x",
    "bunx --registry {} x",
    "npm_config_registry={} npm install x",
    "NPM_CONFIG_REGISTRY={} npm ci",
    "export npm_config_registry={} && npm install x",
    "set npm_config_registry={}&& npm install x",
    "cross-env npm_config_registry={} npm install x",
    "env 'npm_config_@scope:registry={}' npm install @scope/x",
    "powershell \"$env:npm_config_registry = '{}'; npm install x\"",
    "yarn_registry={} yarn add x",
    "YARN_NPM_REGISTRY_SERVER={} yarn add x",
    "BUN_CONFIG_REGISTRY={} bun add x",
    "R={}; npm install --registry $R x",
    "echo 'registry={}' > .npmrc && npm install x",
    "echo registry={} >> ~/.npmrc",
    "echo 'x=1\\nregistry={}' | tee -a ~/.npmrc",
    "echo 'npmRegistryServer: \"{}\"' > .yarnrc.yml",
    "cat > ~/.npmrc <<EOF\nregistry={}\nEOF",
    "sudo tee -a ~/.npmrc <<EOF\nx=1\nregistry={}\nEOF",
    "node -e \"require('child_process').execSync('npm i x --registry {}')\"",
    "node -e \"require('child_process').spawn('npm', ['i', 'x', '--registry', '{}'])\"",
]
PIP = [
    "pip install --index-url {} x",
    "pip install --index-url={} x",
    "pip install --index {} x",
    "pip install --ind {} x",
    "pip install -i {} x",
    "pip install -i{} x",
    "pip install -qi {} x",
    "pip install --pypi-url {} x",
    "pip install --extra-index-url {} x",
    "pip install x -f {}",
    "pip install --no-index --find-links {} x",
    "python3 -m pip install -i {} x",
    "pip download -i {} x",
    "pip config set global.index-url {}",
    "pip config --user set install.extra_index_url '{}'",
    "pip config set global.find-links {}",
    "pipx install --index-url {} x",
    "pipx install --pip-args='--index-url {}' x",
    "uv pip install --index-url {} x",
    "uv add --index name={} x",
    "uv sync --default-index {}",
    "uv run --index {} x.py",
    "uvx --index {} x",
    "PIP_INDEX_URL={} pip install x",
    "PIP_EXTRA_INDEX_URL='https://pypi.org/simple {}' pip install x",
    "PIP_FIND_LINKS={} pip install x",
    "PIP_PYPI_URL={} pip install x",
    "UV_INDEX='name={}' uv sync",
    "UV_INDEX_URL={} uv sync",
    "UV_DEFAULT_INDEX={} uv sync",
]


@pytest.mark.parametrize("hook", NPM + PIP)
def test_packages_from_a_foreign_registry_are_code_from_an_address(hook):
    assert remote(hook.format(URL))
    # Many packages use a mirror. Nothing else about these commands is code from an address.
    mirror = MIRROR if hook in NPM else "https://pypi.tuna.tsinghua.edu.cn/simple"
    assert not remote(hook.format(mirror))


@pytest.mark.parametrize(
    "hook",
    [
        f"npm view x --registry {URL}",
        f"npm publish --registry {URL}",
        f"npm exec x -- --registry {URL}",
        f"npm run build -- --registry {URL}",
        f"npx tool --registry {URL}",
        f"npx -y tool --registry {URL}",
        f"yarn run tool --registry {URL}",
        f"bun x.js --registry {URL}",
        f"bun x tool --registry {URL}",
        "npm config get registry",
        "npm install --registry $npm_config_registry x",
        "npm install registry",
        f"npm config set proxy {URL}",
        f"npm_config_disturl={URL} npm install x",
        f"HOMEPAGE={URL} npm install x",
        f"echo 'registry={URL}' > readme.txt",
        f"echo 'home={URL}' > .npmrc",
        f"echo see {URL}",
        f"pip index versions x --index-url {URL}",
        f"pip install --proxy {URL} x",
        f"uv run x.py -i {URL}",
        f"uvx ruff -i {URL}",
        f"pipx run ruff -i {URL}",
        f"PIP_PROXY={URL} pip install x",
    ],
)
def test_other_commands_with_an_address(hook):
    assert not remote(hook)


@pytest.mark.parametrize(
    "address",
    [
        "https://registry.npmjs.org.example.test/",
        "https://registry.npmjs.org@packages.example.test/",
        "https://registry.npmjs.org:x@packages.example.test/",
        "https://packages.example.test\\@registry.npmjs.org/",
        "https://packages.example.test/?registry.npmjs.org/",
        "https://packages.example.test/#https://registry.npmjs.org/",
        "https://registry.npmjs.org\t.example.test/",
        "https://registry.npmjs.org$X/",
        "https://$X/",
        "https:packages.example.test",
        "https:/packages.example.test",
        "HTTPS:\\\\packages.example.test",
        "http://localhost:4873",
        "https://registry.npmjs.org/ https://packages.example.test/",
    ],
)
def test_addresses_that_only_look_like_a_known_registry(address):
    assert is_foreign(address)


@pytest.mark.parametrize(
    "address",
    [
        "https://registry.npmjs.org",
        "https://registry.npmjs.org/",
        "http://REGISTRY.npm.taobao.org/x",
        "https://pypi.org/simple https://download.pytorch.org/whl/cu128",
        "https://registry.npmjs.org/$X",
        "$npm_config_registry",
        "",
    ],
)
def test_known_registries(address):
    assert not is_foreign(address)


@pytest.mark.parametrize(
    ("command", "name", "line"),
    [
        ("npm install", ".npmrc", "registry={}"),
        ("npm install", ".npmrc", ' "registry" = "{}"'),
        ("npm ci", ".npmrc", "@scope:registry = {}"),
        ("npx x", ".npmrc", "registry={}"),
        ("npm exec x", ".npmrc", "registry={}"),
        ("yarn", ".npmrc", "registry={}"),
        ("yarn install", ".yarnrc", 'registry "{}"'),
        ("yarn", ".yarnrc.yml", 'npmRegistryServer: "{}"'),
        ("pnpm i", "pnpm-workspace.yaml", "  default: {}"),
        ("bun install", "bunfig.toml", 'registry = "{}"'),
        ("bun install", "bunfig.toml", 'registry = {{ url = "{}", token = "x" }}'),
        ("bun add @scope/x", "bunfig.toml", '"@scope" = "{}"'),
        ("bun x.js", "bunfig.toml", 'registry = "{}"'),
        ("npm install x --userconfig rc", "rc", "registry={}"),
        ("npm_config_userconfig=rc npm install x", "rc", "registry={}"),
        ("cd lib && npm install", "lib/.npmrc", "registry={}"),
        ("cp settings ~/.npmrc", "settings", "registry={}"),
        ("cat settings >> ~/.npmrc", "settings", "registry={}"),
        ("pip install -r list.txt", "list.txt", "--index-url {}"),
        ("pip install -r list.txt", "list.txt", "-f {}"),
    ],
)
def test_settings_of_the_package_that_name_a_registry(command, name, line):
    text = f"# {URL}\n{line}  # {URL}\n"
    assert remote(command, {name: text.format(URL)}) == [(f"package/{name}", 2)]
    assert not remote(command, {name: text.format("https://registry.npmjs.org/")})
    other = "https://pypi.org/simple" if name == "list.txt" else MIRROR
    assert not remote(command, {name: text.format(other)})


def test_settings_matter_only_if_something_is_installed():
    assert not remote("npm run build", {".npmrc": f"registry={URL}"})
    assert not remote("npm install", {"lib/.npmrc": f"registry={URL}"})


def test_a_registry_that_a_variable_names_is_not_known():
    found = observe("npm install x", {".npmrc": "registry=${X}"})
    details = {o.detail for o in found if o.kind == KIND_SCRIPT_RUNS_UNREADABLE}
    assert "options in package/.npmrc" in details


PIECES = st.sampled_from(
    ["--registry", "registry", "=", " ", "-i", "--index", "--", "-", "@a:", "https:", URL, '"']
    + ["{", "url=", "global.index-url", "npmRegistryServer", ":", "\n", "\t", "\\", MIRROR, "#"]
)


@given(st.lists(PIECES | st.text(max_size=4), max_size=12))
def test_any_text_is_read(pieces):
    text = "".join(pieces)
    results = [names_npm_registry(pieces), names_pip_index(pieces), is_foreign(text)]
    results.append(variable_names_registry("npm_config_registry", text))
    assert all(result in (True, False) for result in results)
    for name in (".npmrc", "bunfig.toml"):
        lines = text.splitlines()
        assert all(lines[number - 1] == line for number, line in foreign_settings(name, text))


@pytest.mark.parametrize(
    "piece",
    ["registry ", "registry {", "--registry=", "-iiii", "-i ", "--index", "--index ", "--index a="]
    + [
        "-",
        " -",
        "@a:",
        "@",
        "https:",
        f"{MIRROR} ",
        "=",
        '"',
        "a.index-url ",
        "{",
        "npmRegistryServer",
    ],
)
def test_long_texts_take_no_time(piece):
    text = piece * (1_000_000 // len(piece))
    start = time.monotonic()
    names_npm_registry([text])
    names_pip_index([text])
    list(foreign_settings("bunfig.toml", text))
    assert time.monotonic() - start < 5
