"""Install scripts that run TypeScript, with Bun or with another program."""

import pytest

from boomstack.acquisition.unpack import read_archive
from boomstack.deadline import NO_DEADLINE
from boomstack.features.npm_extract import extract, extract_for_bun
from boomstack.features.schema import KIND_SCRIPT_RUNS_EXTERNAL, KIND_SCRIPT_RUNS_UNREADABLE
from tests.fixtures.build_fixtures import Member, make_tgz, manifest


def extracted(config, files, scripts, extractor=extract):
    members = [Member("package/package.json", manifest("p", scripts=scripts))]
    members += [Member(f"package/{name}", text.encode()) for name, text in files.items()]
    return extractor(read_archive(make_tgz(members), config.limits), config.limits, NO_DEADLINE)


def names(extraction):
    return {path.removeprefix("package/") for path in extraction.script_files}


@pytest.mark.parametrize("extractor", [extract, extract_for_bun])
@pytest.mark.parametrize(
    "hook",
    [
        "bun x.ts",
        "bun ./x",
        "bun run x.ts",
        "bun --smol run ./x.ts --flag",
        "bun --cwd=. --env-file e.txt x.ts",
        "bun -r ./x.ts y.js",
        "bun --preload=./x.ts y.js",
        "bun -e \"import './x'\"",
        "bun run setup",
        "bun setup",
        "bun exec 'bun x.ts'",
        "cat x.ts | bun -",
        "npx --yes ls; tsx x.ts",
        "tsx --tsconfig t.json x.ts",
        "ts-node -T x",
        "node --import tsx x.ts",
        "sh setup.sh",
        "./x.ts",
    ],
)
def test_install_scripts_that_run_typescript_are_followed(config, extractor, hook):
    files = {"x.ts": "import { b } from './b.js'; b as any;", "b.ts": "eval(x)", "y.js": ""}
    files |= {"setup.sh": "bun x.ts", "e.txt": "", "t.json": "{}"}
    scripts = {"postinstall": hook, "setup": "bun x.ts"}
    extraction = extracted(config, files, scripts, extractor)
    assert {"x.ts", "b.ts"} <= names(extraction)
    assert KIND_SCRIPT_RUNS_UNREADABLE not in {o.kind for o in extraction.observations}


@pytest.mark.parametrize(
    "hook",
    [
        "bun --config x.ts",
        "bun --cwd=in ../x.ts",
        "bun --cwd in run ../x.ts",
        "bun --cwd=in run setup",
        "cd in && bun ../x",
        "bun --import ./x.ts y.js",
        "bun --env-file x.ts",
        "BUN_OPTIONS=--preload=./x.ts bun y.js",
        "export BUN_OPTIONS='--preload ./x.ts'; bun y.js",
        "BUN_INSPECT_PRELOAD=./x.ts bun y.js",
    ],
)
def test_what_options_of_bun_run_is_followed(config, hook):
    files = {"x.ts": "", "y.js": "", "in/package.json": '{"scripts": {"setup": "bun ../x.ts"}}'}
    extraction = extracted(config, files, {"postinstall": hook})
    assert "x.ts" in names(extraction)
    assert KIND_SCRIPT_RUNS_UNREADABLE not in {o.kind for o in extraction.observations}


@pytest.mark.parametrize(
    ("hook", "shown"),
    [
        ("bun --config=c.toml y.js", "options in c.toml"),
        ("bun -c=c.toml run y.js", "options in c.toml"),
        ("BUN_OPTIONS=--config=c.toml bun y.js", "options in c.toml"),
        ("bun --cwd=in ../y.js", "options in package/in/bunfig.toml"),
        ("cd in && bun ../y.js", "options in package/in/bunfig.toml"),
        ("bun --loader .dat:ts y.js", "code changed by --loader"),
        ("bun --tsconfig-override=t.json y.js", "code changed by --tsconfig-override"),
        ("bun --jsx-import-source=./x y.js", "code changed by --jsx-import-source"),
    ],
)
def test_options_of_bun_that_change_what_runs_are_reported(config, hook, shown):
    files = {"y.js": "", "c.toml": 'preload = ["./x"]', "in/bunfig.toml": 'preload = ["./x"]'}
    found = extracted(config, files, {"postinstall": hook}).observations
    assert shown in {o.detail for o in found if o.kind == KIND_SCRIPT_RUNS_UNREADABLE}


def test_a_package_with_such_a_script_is_read_as_for_bun(config):
    files = {"x.ts": "", "other.ts": "eval(x)"}
    assert extracted(config, files, {"postinstall": "bun x.ts"}).files_analysed == 2
    assert extracted(config, files, {"postinstall": "node x.js"}).files_analysed == 0


def test_a_missing_program_and_settings_for_bun_are_reported(config):
    extraction = extracted(
        config, {"bunfig.toml": 'preload = ["./x"]'}, {"postinstall": "bun gone.ts"}
    )
    found = {(o.kind, o.detail) for o in extraction.observations}
    assert (KIND_SCRIPT_RUNS_EXTERNAL, "gone.ts") in found
    assert (KIND_SCRIPT_RUNS_UNREADABLE, "options in package/bunfig.toml") in found


@pytest.mark.parametrize("hook", ["bun install", "bun pm trust", "bun build ./a.ts", "bun upgrade"])
def test_other_commands_of_bun_run_no_file(config, hook):
    extraction = extracted(config, {"a.ts": ""}, {"postinstall": hook})
    assert names(extraction) == set()
