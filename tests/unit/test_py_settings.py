"""Code that a build runs and no Python file shows.

That the tools run it was observed by building such packages with hatchling, pdm-backend,
poetry-core and setuptools, or read in the source of those that are named in a table of their own.
"""

import pytest

from boomstack.config import load_config
from boomstack.deadline import Deadline
from boomstack.features.py_build import build_plan
from boomstack.features.py_settings import call_in
from boomstack.features.python_extract import extract
from boomstack.features.python_files import PythonFiles
from boomstack.features.schema import KIND_PY_REPOSITORY, KIND_SCRIPT_RUNS_PYTHON
from boomstack.models import ArchiveContents, ArchiveFile

HATCH = "hatchling.build"
PDM = "pdm.backend"
SETUPTOOLS = "setuptools.build_meta"
CALL = "__import__('os').system('echo harmless')"
RUN = "import os\nos.system('echo harmless')\n"
HEAD = "ref: refs/heads/main\n"
CONFIG = '[core]\n\tfsmonitor = "echo harmless"\n'


def settings(backend, more):
    return f'[build-system]\nrequires = []\nbuild-backend = "{backend}"\n{more}'


def entries(files, links=()):
    return tuple(
        [ArchiveFile(path, len(text), "file", text=text) for path, text in files.items()]
        + [ArchiveFile(path, 0, "symlink", link_target=to) for path, to in dict(links).items()]
    )


def plan(files, links=()):
    return build_plan(PythonFiles(entries(files, links), str))


def scan(files, links=(), **kwargs):
    return extract(ArchiveContents("", entries(files, links)), load_config().limits, **kwargs)


def runs_at_install(files):
    """The files with a command that the build starts."""
    observations = scan(files).observations
    return {o.path for o in observations if o.detail == "os.system" and o.in_script}


# Code and commands in the settings


@pytest.mark.parametrize(
    ("files", "source"),
    [
        (
            {
                "pyproject.toml": settings(
                    HATCH,
                    f'[tool.hatch.version]\nsource = "code"\npath = "a.py"\nexpression = "{CALL}"',
                )
            },
            "pyproject.toml",
        ),
        (
            {
                "pyproject.toml": settings(HATCH, ""),
                "hatch.toml": (f'[version]\nsource = "code"\npath = "a.py"\nexpression = "{CALL}"'),
            },
            "hatch.toml",
        ),
        (
            {
                "pyproject.toml": settings(
                    PDM,
                    "[tool.pdm.version]\nsource = 'call'\ngetter = \"os:system('echo harmless')\"",
                )
            },
            "pyproject.toml",
        ),
        # Modules that a tool finds through a setting of its own.
        (
            {
                "pyproject.toml": settings(
                    HATCH,
                    '[tool.hatch.version]\nsource = "code"\npath = "a.py"\nsearch-paths = ["x/y"]',
                ),
                "a.py": "import helper\n",
                "x/y/helper.py": RUN,
            },
            "x/y/helper.py",
        ),
        (
            {
                "pyproject.toml": settings(
                    PDM, "[tool.pdm.version]\nsource = 'call'\ngetter = \"g:f('x')\""
                ),
                "g.py": "import os\ndef f(x):\n    os.system(x)\n",
            },
            "g.py",
        ),
        (
            {
                "pyproject.toml": settings(
                    SETUPTOOLS,
                    'backend-path = ["."]\n[tool.setuptools_scm]\nversion_scheme = "helper:f"',
                ),
                "helper.py": "import os\ndef f(v):\n    os.system('x')\n",
            },
            "helper.py",
        ),
        (
            {
                "pyproject.toml": settings(
                    "scikit_build_core.build",
                    '[tool.scikit-build.metadata.version]\nprovider = "helper"\n'
                    'provider-path = "./p"',
                ),
                "p/helper.py": RUN,
            },
            "p/helper.py",
        ),
        (
            {
                "pyproject.toml": settings(
                    "other",
                    '[tool.versioningit.vcs]\nmodule = "helper"\nvalue = "f"\nmodule-dir = "p"',
                ),
                "p/helper.py": "import os\ndef f(v):\n    os.system('x')\n",
            },
            "p/helper.py",
        ),
        (
            {
                "pyproject.toml": settings(
                    "other", '[tool.versioningit.vcs]\nmodule = "helper"\nvalue = 1\npath = 1'
                ),
                "helper.py": RUN,
            },
            "helper.py",
        ),
        # With an alias, the build calls any module of these packages.
        (
            {
                "setup.cfg": "[global]\ncommand_packages = other, , tools.cmds\n"
                "[aliases]\nbdist_wheel = zz bdist_wheel\n",
                "tools/cmds/zz.py": RUN,
                "tools/cmds/data.json": "[]",
                "aa.py": RUN,
                "atools/cmds/zz.py": RUN,
                "docs/tools/cmds/zz.py": RUN,
            },
            "tools/cmds/zz.py",
        ),
    ],
)
def test_code_that_only_the_settings_lead_to_runs_at_installation(files, source):
    assert runs_at_install(files) == {source}


@pytest.mark.parametrize(
    "table",
    [
        '[tool.setuptools_scm]\ngit_describe_command = "echo harmless"',
        '[tool.setuptools_scm]\ngit_describe_command = ["echo", "harmless"]',
        '[tool.setuptools_scm.scm.git]\ndescribe_command = "echo harmless"',
        '[tool.hatch.version.raw-options]\ngit_describe_command = "echo harmless"',
        '[tool.versioningit.vcs]\nx = [{describe-command = "echo harmless"}]',
        '[tool.versioningit]\nbuild-commands = "echo harmless"',
        '[tool.other]\n[tool.versioningit]\nbuild-commands = ["echo harmless", 1]',
        '[tool.versioningit]\nbuild-commands = [["echo", "harmless", 1]]',
    ],
)
def test_a_command_in_the_settings_is_found(table):
    (code,) = plan({"pyproject.toml": settings("other", table)}).code
    assert code.key.endswith(("command", "commands"))
    assert "subprocess.run(" in code.code
    assert "harmless" in code.code
    assert ("shell=True" in code.code) is ("'echo harmless'" in code.code)


@pytest.mark.parametrize(
    "table",
    [
        '[tool.other]\ncommand = "echo harmless"',  # no table of a tool that starts it
        "[tool.setuptools_scm]\ngit_describe_command = 1",
        "[tool.setuptools_scm]\nbuild_commands = 1",
        "[tool.setuptools_scm]\ngit_describe_command = []",
        '[tool.setuptools_scm]\ngit_describe_command = ""',
        '[tool.hatch.version]\nsource = "vcs"\nexpression = "f()"',
        '[tool.hatch.version]\nsource = "code"\npath = "a.py"\nexpression = 1\nsearch-paths = 1',
        '[tool.hatch.envs.default.scripts]\ntest = "pytest"',
        '[tool.pdm.version]\ngetter = "no function"',
        "[tool.pdm.version]\ngetter = 1",
    ],
)
def test_other_settings_hold_no_code(table):
    assert plan({"pyproject.toml": settings(HATCH, table)}).code == []
    assert plan({"pyproject.toml": settings(PDM, table)}).code == []


@pytest.mark.parametrize(
    "more",
    [
        "".join(f"a{n} = 1\n" for n in range(20_000)),
        f"a = [{'1, ' * 20_000}]\n",
        "".join(f"[tool.setuptools_scm.a{n}]\n" for n in range(20_000)),
    ],
    ids=["settings", "list", "tables"],
)
def test_many_settings_do_not_keep_a_command_out_of_the_report(more):
    table = f'[tool.setuptools_scm]\ngit_describe_command = "echo harmless"\n{more}'
    (code,) = plan({"pyproject.toml": settings("other", table)}).code
    assert code.key == "git_describe_command"


def test_code_in_the_settings_is_reported_on_its_line():
    text = settings(HATCH, '[tool.hatch.version]\nsource = "code"\npath = "a.py"\n')
    result = scan({"pyproject.toml": f'{text}expression = "{CALL}"\n', "a.py": ""})
    line = text.count("\n") + 1
    found = [o for o in result.observations if o.path == "pyproject.toml"]
    assert {o.line for o in found} == {line}
    (shown,) = [o for o in found if o.kind == KIND_SCRIPT_RUNS_PYTHON]
    assert (shown.excerpt, shown.detail, shown.in_script) == (CALL, "hatch version", True)


def test_hatch_has_a_file_of_its_own_for_such_settings():
    text = '[version.raw-options]\ngit_describe_command = "echo harmless"'
    (code,) = plan({"pyproject.toml": settings(HATCH, ""), "hatch.toml": text}).code
    assert (code.source, code.key) == ("hatch.toml", "git_describe_command")


@pytest.mark.parametrize(
    ("getter", "code"),
    [
        ("a.b:f(1, 'x')", "import a.b\na.b.f(1, 'x')\n"),
        ("a:f", "import a\na.f()\n"),
        ("a", None),
    ],
)
def test_the_call_that_pdm_makes(getter, code):
    found = call_in(getter, "pyproject.toml")
    assert (found.code if found else None) == code


def test_code_in_the_settings_that_there_is_no_time_for_leaves_the_scan_incomplete():
    table = '[tool.versioningit]\nx-command = "echo harmless"'
    result = scan({"pyproject.toml": settings("other", table)}, deadline=Deadline(0))
    assert "pyproject.toml" in result.unfinished
    assert not result.is_complete


def test_more_code_than_is_read_is_reported():
    commands = ", ".join(f'"echo {n}"' for n in range(1001))
    table = f"[tool.versioningit]\nbuild-commands = [{commands}]"
    result = scan({"pyproject.toml": settings("other", table)})
    (shown,) = [o for o in result.observations if o.excerpt == "more lines of code than are read"]
    assert (shown.path, shown.in_script) == ("pyproject.toml", True)


# Settings of repositories


@pytest.mark.parametrize(
    ("files", "links", "folder"),
    [
        ({".git/HEAD": HEAD, ".git/config": CONFIG}, {}, ".git"),
        ({".GIT/HEAD": HEAD, ".GIT/config": CONFIG}, {}, ".GIT"),
        ({".git": "gitdir: meta\n", "meta/HEAD": HEAD, "meta/config": CONFIG}, {}, "meta"),
        ({".git": "gitdir: a\\meta\n", "a/meta/HEAD": HEAD, "a/meta/config": CONFIG}, {}, "a/meta"),
        ({"meta/HEAD": HEAD, "meta/config": CONFIG}, {".git": "meta"}, "meta"),
        ({"HEAD": HEAD, "config": CONFIG}, {}, ""),
        ({"HEAD": HEAD, "commondir": "x"}, {}, ""),
        # The settings can be in another file, which git reads as well.
        ({".git/HEAD": HEAD, ".git/config": "[include]\n\tpath = ../other"}, {}, ".git"),
        ({".git/config": CONFIG}, {}, ".git"),
        ({".git/HEAD": HEAD}, {}, ".git"),
        ({".GIT/head": HEAD}, {}, ".GIT"),
        (
            {
                "pyproject.toml": '[tool.setuptools_scm]\nroot = "sub"',
                "sub/.git/HEAD": HEAD,
                "sub/.git/config": CONFIG,
            },
            {},
            "sub/.git",
        ),
        (
            {
                "pyproject.toml": '[tool.hatch.version.raw-options]\nroot = "./sub"',
                "sub/HEAD": HEAD,
                "sub/config": CONFIG,
            },
            {},
            "sub",
        ),
        ({".hg/requires": "store\n", ".hg/hgrc": "[hooks]\npre-status = echo harmless"}, {}, ".hg"),
        ({".jj/repo/config.toml": "[aliases]"}, {}, ".jj"),
    ],
)
def test_a_repository_that_tools_find_in_the_package_is_reported(files, links, folder):
    files = {"setup.py": "", **files}
    assert plan(files, links).repositories == [folder]
    (shown,) = [o for o in scan(files, links).observations if o.kind == KIND_PY_REPOSITORY]
    assert shown.path.startswith(folder)
    assert shown.in_script


@pytest.mark.parametrize(
    "files",
    [
        {".gitignore": "x", ".gitattributes": "x", ".github/config": "x", ".hgtags": "x"},
        {"tests/data/.git/HEAD": HEAD, "tests/data/.git/config": CONFIG},
        {"tests/data/repo/HEAD": HEAD, "tests/data/repo/config": CONFIG},
        {"tests/.git": "gitdir: meta", "tests/meta/HEAD": HEAD, "tests/meta/config": CONFIG},
        {".git/description": "x"},
        {"tests/data/.hg/hgrc": "[hooks]\na = b"},
        {"config": "x", "commondir": "x"},
        {"HEAD": "x"},
        {".git": "gitdir: ../../outside\n"},
        {".git": "no folder"},
    ],
)
def test_what_is_not_found_by_tools_is_no_repository(files):
    assert plan({"setup.py": "", **files}).repositories == []


@pytest.mark.parametrize(
    ("path", "text", "commands"),
    [
        (".git/config", CONFIG, ["echo harmless"]),
        (".git/config", "[core]\nFSMonitor=echo harmless", ["echo harmless"]),
        (".git/config", "[core] fsmonitor = echo harmless", ["echo harmless"]),
        (".git/config", '[filter "x"]\n  clean = a \\"b\\"\n  smudge = c', ['a "b"', "c"]),
        (".git/config.worktree", "[core]\n\tsshCommand = a", ["a"]),
        (".git/config", "[core]\n\tbare = false\n[user]\n\tname = a\n\tcommand =", []),
        (".git/config", '[core]\n\tfsmonitor =\n\tpager = ""\n', []),
        (
            ".hg/hgrc",
            "[hooks]\npre-status.x = a b\n# c = d\n[extensions]\ne=f.py\n",
            ["a b", "f.py"],
        ),
    ],
)
def test_commands_in_the_settings_of_a_repository(path, text, commands):
    found = plan({"setup.py": "", path: text}).code
    assert [code.code.split("run(")[1] for code in found] == [
        f"{command!r}, shell=True)\n" for command in commands
    ]


def test_settings_of_a_repository_that_were_not_kept_are_no_error():
    files = [ArchiveFile(path, 10**8, "file") for path in (".git", "HEAD", "config", ".hg/hgrc")]
    files.append(ArchiveFile("setup.py", 0, "file", text=""))
    found = build_plan(PythonFiles(files, str))
    assert (found.repositories, found.code) == (["", ".hg"], [])


def test_a_file_that_mercurial_loads_is_followed():
    files = {"setup.py": "", ".hg/hgrc": "[extensions]\nx = ./tools/x.py\n", "tools/x.py": RUN}
    assert runs_at_install(files) == {"tools/x.py"}


def test_a_wheel_is_not_built():
    wheel = {"demo-1.dist-info/WHEEL": "Wheel-Version: 1.0", ".git/HEAD": HEAD}
    result = scan({**wheel, ".git/config": CONFIG})
    assert result.observations == ()
