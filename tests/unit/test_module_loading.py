"""Which files of a package a loader can run.

Each accepted form was tried with Node itself, which runs the file.
"""

import json
import time

import pytest

from boomstack.acquisition.unpack import read_archive
from boomstack.features.npm_extract import extract
from boomstack.features.schema import KIND_MODULE, KIND_SCRIPT_RUNS_EXTERNAL
from tests.conftest import ExpiresAfter
from tests.fixtures.build_fixtures import Member, make_tgz, manifest

EXEC = "require('child_process').exec('echo harmless');\n"


def extracted(config, files, deadline=None, **fields):
    """The hook runs i.js, so whatever that file loads is code that runs at install time."""
    package_json = manifest("p", scripts={"postinstall": "node i.js"}, **fields)
    members = [Member("package/package.json", package_json)]
    members += [Member(f"package/{name}", text.encode()) for name, text in files.items()]
    contents = read_archive(make_tgz(members), config.limits)
    options = {} if deadline is None else {"deadline": deadline}
    return extract(contents, config.limits, **options)


def runs_at_install_time(extraction):
    return {path.removeprefix("package/") for path in extraction.script_files} - {"i.js"}


@pytest.mark.parametrize(
    ("loader", "fields", "file"),
    [
        ("require('p/sub')", {"exports": {"./sub": "./x.txt"}}, "x.txt"),
        ("require('p/sub')", {"exports": {"./sub": {"node": {"default": "./x.txt"}}}}, "x.txt"),
        ("require('p/sub')", {"exports": {"./sub": [{"import": "./n.js"}, "./x.txt"]}}, "x.txt"),
        ("require('p/a')", {"exports": {"./*": "./lib/*.txt"}}, "lib/a.txt"),
        ("require('p/a')", {"exports": {"./*": "./lib/*/*.txt"}}, "lib/a/a.txt"),
        ("require('p/a/b')", {"exports": {"./*": "./lib/*.txt"}}, "lib/a/b.txt"),
        ("import('p/sub?v=1')", {"exports": {"./sub?v=1": "./x.txt"}}, "x.txt"),
        ("require('#x')", {"imports": {"#x": "./x.txt"}}, "x.txt"),
        ("require('#x')", {"imports": {"#x": "./x\t.t\nxt"}}, "x.txt"),
        ("require('#x')", {"imports": {"#x": "./%78.txt?v=1"}}, "x.txt"),
        ("require('#x')", {"imports": {"#x": {"development": "./x.txt"}}}, "x.txt"),
        ("require('#a')", {"imports": {"#*": "./lib/*.txt"}}, "lib/a.txt"),
        ("require('#x')", {"imports": {"#x": "p/x.txt"}}, "x.txt"),
        ("import('./x.txt?v=1')", {}, "x.txt"),
        ("import('./%78.txt')", {}, "x.txt"),
        ("import('./x\\t.txt')", {}, "x.txt"),
        ("require('./x%20y?.txt')", {}, "x%20y?.txt"),
        ("require('../p/x.txt')", {}, "x.txt"),
        ("require('.')", {"main": "x.txt"}, "x.txt"),
        ("require('./lib/..')", {"main": "x.txt"}, "x.txt"),
    ],
)
def test_a_specifier_leads_to_the_file_that_node_runs(config, loader, fields, file):
    extraction = extracted(config, {"i.js": loader, file: EXEC, "n.js": ""}, **fields)
    assert file in runs_at_install_time(extraction)
    assert extraction.features.values["useProcessInScript"].value


@pytest.mark.parametrize(
    ("loader", "nested", "file"),
    [
        ("require('dep')", {"exports": "./x.txt"}, "node_modules/dep/x.txt"),
        ("require('dep/sub')", {"exports": {"./sub": "./x.txt"}}, "node_modules/dep/x.txt"),
        ("import('dep/%78.txt')", {}, "node_modules/dep/x.txt"),
        ("require('#x')", {}, "node_modules/dep/x.txt"),
    ],
)
def test_bundled_packages_have_a_table_of_their_own(config, loader, nested, file):
    files = {
        "i.js": loader,
        "node_modules/dep/package.json": json.dumps({"name": "dep", "version": "1.0.0", **nested}),
        file: EXEC,
    }
    extraction = extracted(config, files, imports={"#x": "dep/x.txt"})
    assert file in runs_at_install_time(extraction)


def test_the_nearest_bundled_copy_is_the_one_that_loads(config):
    files = {
        "i.js": "require('./lib/a')",
        "lib/a.js": "require('dep')",
        "lib/node_modules/dep/index.js": "",
        "node_modules/dep/index.js": "",
    }
    found = runs_at_install_time(extracted(config, files))
    assert found == {"lib/a.js", "lib/node_modules/dep/index.js"}


@pytest.mark.parametrize("specifier", ["#x", "inner/x"])
def test_the_nearest_manifest_applies(config, specifier):
    nested = {"name": "inner", "exports": {"./x": "./x.txt"}, "imports": {"#x": "./x.txt"}}
    files = {
        "i.js": "require('./lib/a')",
        "lib/package.json": json.dumps(nested),
        "lib/a.js": f"require('{specifier}')",
        "lib/x.txt": EXEC,
        "x.txt": "",
    }
    found = runs_at_install_time(extracted(config, files, imports={"#x": "./x.txt"}))
    assert found == {"lib/a.js", "lib/x.txt"}


@pytest.mark.parametrize("target", ["child_process", "node:child_process"])
def test_a_module_of_node_can_have_another_name(config, target):
    extraction = extracted(config, {"i.js": "require('#x')"}, imports={"#x": target})
    (found,) = [o for o in extraction.observations if o.detail == "child_process"]
    assert (found.kind, found.path, found.in_script) == (KIND_MODULE, "package/i.js", True)
    assert found.excerpt == "#x is child_process in package.json"


@pytest.mark.parametrize("specifier", ["../../evil/x", "/x.js", "C:\\\\x.js", "file:///x.js"])
def test_loading_a_file_from_outside_the_package_is_reported(config, specifier):
    extraction = extracted(config, {"i.js": f"require('{specifier}')"})
    (found,) = [o for o in extraction.observations if o.kind == KIND_SCRIPT_RUNS_EXTERNAL]
    assert (found.path, found.in_script) == ("package/i.js", True)


@pytest.mark.parametrize("specifier", ["../../package.json", "fs", "other-package", "p/none"])
def test_data_and_other_packages_are_not_files_from_outside(config, specifier):
    extraction = extracted(config, {"i.js": f"require('{specifier}')"})
    assert KIND_SCRIPT_RUNS_EXTERNAL not in {o.kind for o in extraction.observations}


def test_type_declarations_are_not_code_that_runs(config):
    table = {"./sub": {"types@>=5": "./x.txt", "types": "./x.txt", "default": "./n.js"}}
    files = {"i.js": "require('p/sub')", "x.txt": EXEC, "n.js": ""}
    assert runs_at_install_time(extracted(config, files, exports=table)) == {"n.js"}


# A table is package data, so its size and shape must not be able to hold up a scan

PADDING = 20_000


@pytest.mark.parametrize(
    ("specifier", "key", "target"),
    [
        ("#x", "#x", "./x" + "\t" * PADDING + ".txt"),
        ("#x", "#x", "./x.txt" + " " * PADDING),
        ("#x", "#x", "./" + "/" * PADDING + "x.txt"),
        ("#x", "#x", "./x.txt?" + "a" * PADDING),
        ("#x?" + "a" * PADDING, "#x*", "./x.txt*"),
        ("#" + "/" * PADDING + "x.txt", "#*", "./*"),
    ],
)
def test_padding_does_not_hide_a_target(config, specifier, key, target):
    files = {"i.js": f"require('{specifier}')", "x.txt": EXEC}
    assert "x.txt" in runs_at_install_time(extracted(config, files, imports={key: target}))


def test_a_target_of_many_wildcards_is_not_filled_in(config):
    table = {"#*": "./" + "*" * 500_000}
    loaders = "".join(f"require('#{'a' * 150}{n}');" for n in range(2_000))
    started = time.perf_counter()
    extraction = extracted(config, {"i.js": loaders, "x.txt": EXEC}, imports=table)
    assert time.perf_counter() - started < 20  # 150 GB of text if each were filled in
    assert "x.txt" in runs_at_install_time(extraction)


def test_a_large_table_stops_at_the_deadline(config):
    table = {f"#{n}*": "./x.js" for n in range(5_000)}
    loaders = "".join(f"require('#a{n}');" for n in range(200))
    late = ExpiresAfter(10**9)
    extracted(config, {"i.js": loaders}, deadline=late, imports=table)
    assert late.checked > 200 * 5_000
    partial = extracted(
        config, {"i.js": loaders}, deadline=ExpiresAfter(late.checked // 2), imports=table
    )
    assert partial.unfinished == ("package/i.js",)
