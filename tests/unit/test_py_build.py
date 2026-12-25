"""What counts was observed by building such packages with each tool."""

import time

import pytest

from boomstack.features.py_build import build_plan, read_entry_points
from boomstack.features.python_files import PythonFiles
from boomstack.models import ArchiveFile


def plan(files):
    entries = [ArchiveFile(path, len(text), "file", text=text) for path, text in files.items()]
    return build_plan(PythonFiles(entries, str))


def steps(files):
    return [(step.what, *step.files) for step in plan(files).steps]


def backend(name, more=""):
    return f'[build-system]\nrequires = []\nbuild-backend = "{name}"\n{more}'


HATCH = "hatchling.build"
PDM = "pdm.backend"
POETRY = "poetry.core.masonry.api"
FLIT = "flit_core.buildapi"
TAKEN = "module that setuptools can import"
ATTR = "[tool.setuptools.dynamic]\nversion = {attr = "


@pytest.mark.parametrize(
    ("files", "expected"),
    [
        ({"setup.py": ""}, [("setup.py", "setup.py")]),
        ({"a.py": ""}, []),
        ({"setup.py": "", "pyproject.toml": "[project]"}, [("setup.py", "setup.py")]),
        (
            {"setup.py": "", "pyproject.toml": backend("setuptools.build_meta")},
            [("setup.py", "setup.py")],
        ),
        # A tool that is not known may use setuptools.
        ({"setup.py": "", "pyproject.toml": backend("other")}, [("setup.py", "setup.py")]),
        (
            {"setup.py": "", "pyproject.toml": "[build-system]\nbuild-backend = 1"},
            [("setup.py",) * 2],
        ),
        ({"setup.py": "", "pyproject.toml": backend(HATCH)}, []),
        ({"setup.py": "", "pyproject.toml": backend(PDM)}, []),
        ({"setup.py": "", "pyproject.toml": backend(POETRY)}, []),
        # setuptools can import these in place of others, but not if it is named as the backend.
        (
            {"wheel.py": "", "csv/__init__.py": ""},
            [(TAKEN, "csv/__init__.py"), (TAKEN, "wheel.py")],
        ),
        ({"csv.py": "", "pyproject.toml": backend("setuptools.build_meta")}, []),
        ({"src/csv.py": "", "test/__init__.py": "", "packaging/a.py": ""}, []),
        # A tool that is in the package itself.
        (
            {"b/t.py": "", "pyproject.toml": backend("t", 'backend-path = ["b"]')},
            [("build-backend", "b/t.py")],
        ),
        (
            {"t.py": "", "pyproject.toml": backend("t:x.y", 'backend-path = ["."]')},
            [("build-backend", "t.py")],
        ),
        ({"b/t.py": "", "pyproject.toml": backend("t")}, []),
        (
            {
                "__init__.py": "",
                "t.py": "",
                "pyproject.toml": backend("t", 'backend-path = ["."]'),
            },
            [("build-backend", "t.py")],
        ),
        (
            {
                "b/__init__.py": "",
                "b/t.py": "",
                "pyproject.toml": backend(
                    "t", 'backend-path = ["b"]\n[tool.setuptools.cmdclass]\nx = "t.K"'
                ),
            },
            [("build-backend", "b/t.py"), ("setuptools command", "b/t.py")],
        ),
        ({"pyproject.toml": backend("t", 'backend-path = ["b"]')}, [("build-backend",)]),
        # setuptools
        (
            {"pyproject.toml": '[tool.setuptools.cmdclass]\nx = "c.K"', "c.py": ""},
            [("setuptools command", "c.py")],
        ),
        (
            {"setup.cfg": "[options]\ncmdclass =\n  x = c.K\n  y = other.K", "c.py": ""},
            [("setuptools command", "c.py")],
        ),
        (
            {"pyproject.toml": ATTR + '"p.v.V"}', "p/__init__.py": "", "p/v.py": ""},
            [("setuptools attr", "p/v.py")],
        ),
        (
            {"setup.cfg": "[metadata]\nversion = attr: p.V", "src/p/__init__.py": ""},
            [("setuptools attr", "src/p/__init__.py")],
        ),
        (
            {
                "setup.cfg": "[metadata]\nversion = attr: p.V\n[options]\npackage_dir =\n  = code",
                "code/p.py": "",
            },
            [("setuptools attr", "code/p.py")],
        ),
        (
            {
                "setup.cfg": "[metadata]\nversion = attr: p.V\n[options]\npackage_dir = a = code",
                "code/p.py": "",
                "p.py": "",
            },
            [("setuptools attr", "p.py", "code/p.py")],
        ),
        (
            {
                "pyproject.toml": ATTR
                + '"p.V"}\n[tool.setuptools]\npackage-dir = {"" = "./code/"}',
                "code/p.py": "",
            },
            [("setuptools attr", "code/p.py")],
        ),
        (
            {
                "pyproject.toml": ATTR + '"p.V"}\n[tool.setuptools]\npackage-dir = {"" = "code"}',
                "code/p.py": "",
                "p.py": "",
            },
            [("setuptools attr", "p.py", "code/p.py")],
        ),
        (
            {"setup.cfg": "[metadata]\nversion = attr: V", "__init__.py": ""},
            [("setuptools attr", "__init__.py")],
        ),
        ({"setup.cfg": "[metadata]\nversion = file: p.V", "p.py": ""}, []),
        ({"setup.cfg": "[options]\ncmdclass =\n  x = :K", "a.py": ""}, []),
        ({"x.egg-info/a.txt": "[distutils.commands]\nsdist = c:K", "c.py": ""}, []),
        ({"docs/entry_points.txt": "[distutils.commands]\nsdist = c:K", "c.py": ""}, []),
        (
            {
                "x.egg-info/entry_points.txt": "[distutils.commands]\nsdist = c:K\n[x]\ny = c:K",
                "c.py": "",
            },
            [("distutils.commands", "c.py")],
        ),
        # hatch
        (
            {
                "pyproject.toml": backend(HATCH, "[tool.hatch.build.hooks.custom]"),
                "hatch_build.py": "",
            },
            [("hatch build hook", "hatch_build.py")],
        ),
        (
            {
                "pyproject.toml": backend(HATCH),
                "hatch.toml": '[build.targets.wheel.hooks.custom]\npath = "x/h.py"',
                "x/h.py": "",
            },
            [("hatch build hook", "x/h.py")],
        ),
        ({"pyproject.toml": backend(HATCH), "hatch_build.py": ""}, []),
        (
            {
                "pyproject.toml": backend(
                    HATCH, '[tool.hatch.version]\nsource = "code"\npath = "v.py"'
                ),
                "v.py": "",
            },
            [("hatch version", "v.py")],
        ),
        (
            {
                "pyproject.toml": backend(HATCH, '[tool.hatch.version]\npath = "v.py"'),
                "v.py": "",
            },
            [],
        ),
        # pdm
        (
            {"pyproject.toml": backend(PDM), "pdm_build.py": ""},
            [("pdm build hook", "pdm_build.py")],
        ),
        ({"pyproject.toml": backend(HATCH), "pdm_build.py": ""}, []),
        ({"pyproject.toml": backend(PDM)}, []),
        (
            {"pyproject.toml": backend(PDM, '[tool.pdm.build]\ncustom-hook = "h.py"')},
            [("pdm build hook",)],
        ),
        (
            {
                "pyproject.toml": backend("other", '[tool.pdm.build]\ncustom-hook = "h.py"'),
                "h.py": "",
            },
            [("pdm build hook", "h.py")],
        ),
        (
            {
                "pyproject.toml": backend(PDM, '[tool.pdm.build]\ncustom-hook = "h.py"'),
                "h.py": "",
            },
            [("pdm build hook", "h.py")],
        ),
        (
            {
                "pyproject.toml": backend(PDM, "[tool.pdm.build]\nrun-setuptools = true"),
                "setup.py": "",
            },
            [("setup.py", "setup.py")],
        ),
        (
            {
                "pyproject.toml": backend(
                    PDM, '[tool.pdm.version]\nsource = "call"\ngetter = "g:f"'
                ),
                "g.py": "",
            },
            [("pdm version", "g.py")],
        ),
        # poetry
        (
            {"pyproject.toml": backend(POETRY, '[tool.poetry]\nbuild = "b.txt"'), "b.txt": ""},
            [("poetry build script", "b.txt")],
        ),
        (
            {
                "pyproject.toml": backend(POETRY, '[tool.poetry.build]\nscript = "b.py"'),
                "b.py": "",
            },
            [("poetry build script", "b.py")],
        ),
        # flit
        (
            {
                "pyproject.toml": backend(HATCH, '[project]\nname = "a"\ndynamic = ["version"]'),
                "a.py": "",
            },
            [],
        ),
        (
            {
                "pyproject.toml": backend(FLIT, '[project]\nname = "a-b"\ndynamic = ["version"]'),
                "a_b/__init__.py": "",
            },
            [("flit version", "a_b/__init__.py")],
        ),
        (
            {
                "pyproject.toml": backend(FLIT, '[tool.flit.module]\nname = "q"'),
                "src/q.py": "",
            },
            [("flit version", "src/q.py")],
        ),
        (
            {
                "pyproject.toml": backend(
                    FLIT, '[project]\nname = "a"\nversion = "1"\ndynamic = []'
                ),
                "a.py": "",
            },
            [],
        ),
    ],
)
def test_the_files_that_a_build_runs(files, expected):
    assert steps(files) == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        # setuptools fills in references, for which capitals make a difference.
        ("[DEFAULT]\nh = b\n[options]\ncmdclass = x = %(h)s.C", "setuptools command"),
        ("[DEFAULT]\nH = b\nh = a\n[options]\ncmdclass = x = %(H)s.C", "setuptools command"),
        ("[DEFAULT]\ng = b\nh = %(g)s\n[metadata]\nversion = attr: %(h)s.V", "setuptools attr"),
        ("[metadata]\nh = b\nversion = attr: %(h)s.V", "setuptools attr"),
        # Any spelling of a name will do, and then it can have two values.
        ("[options]\nCmdClass = x = b.C\ncmdclass = x = a.C", "setuptools command"),
        ("[options]\npackage-dir = = lib\ncmdclass = x = c.C", "setuptools command"),
        ("[global]\ncommand-packages = d", "setuptools command package"),
        # Read by pbr
        ("[global]\nsetup-hooks =\n  a.f\n  b.f", "pbr setting"),
        ("[global]\ncommands = b.C", "pbr setting"),
    ],
)
def test_what_setup_cfg_names_is_read_as_setuptools_does(text, expected):
    files = {"a.py": "", "b.py": "", "lib/c.py": "", "d/e.py": ""}
    found = plan({**files, "setup.cfg": text})
    assert found.unread == []
    named = {(step.what, path) for step in found.steps for path in step.files}
    assert {path for what, path in named if what == expected} & {"b.py", "lib/c.py", "d/e.py"}


@pytest.mark.parametrize(
    "text",
    [
        "[options]\ncmdclass = 100%\n",
        "[options]\ncmdclass = %(unknown)s\n",
        "[options]\ncmdclass = %(cmdclass)s%(cmdclass)s\n",  # it refers to itself
        "[options]\ncmdclass = %%(h)s\n",
        "[other]\nx = %(y)s\n",
    ],
)
def test_references_that_lead_nowhere_are_no_problem(text):
    assert plan({"setup.cfg": text}).unread == []


def test_settings_that_grow_without_end_are_not_read():
    lines = [f"a{n} = {f'%(a{n + 1})s' * 1000}\n" for n in range(9)]
    text = f"[DEFAULT]\n{''.join(lines)}a9 = {'x' * 1000}\n[options]\ncmdclass = %(a0)s\n"
    assert plan({"setup.cfg": text}).unread == ["setup.cfg"]


def test_many_values_that_grow_a_little_are_not_read_either():
    values = "".join(f"a{n} = %(long)s\n" for n in range(20))
    text = f"[options]\nlong = {'x' * 100_000}\ncmdclass\n{values}"
    assert plan({"setup.cfg": text}).unread == ["setup.cfg"]
    assert plan({"setup.cfg": text.replace("%(long)s", "x" * 100_000)}).unread == []


def test_many_tables_do_not_keep_a_file_out_of_the_build():
    hook = '[tool.hatch.build.hooks.custom]\npath = "h.py"\n'
    more = "".join(f"[tool.hatch.build.a{n}]\n" for n in range(20_000))
    files = {"pyproject.toml": backend(HATCH, hook + more), "h.py": ""}
    assert steps(files) == [("hatch build hook", "h.py")]


def test_many_folders_do_not_keep_a_file_out_of_the_build():
    folders = [f"d{n}" for n in range(60)]
    named = "".join(f" {name}={name}\n" for name in folders)
    files = {f"{name}/x.py": "" for name in folders}
    files["setup.cfg"] = f"[options]\npackage_dir=\n{named}cmdclass = a = last:B\n"
    assert ("setuptools command", "d59/last.py") in steps(files | {"d59/last.py": ""})


def test_folders_and_objects_that_the_package_does_not_have_take_no_time():
    folders = ",".join(f'"d{n}"' for n in range(10_000))
    objects = "".join(f'a{n} = "m{n}:f"\n' for n in range(10_000))
    settings = f"[tool.hatch.version]\nsource = 'code'\nsearch-paths = [{folders}]\n"
    text = backend(HATCH, f"{settings}[tool.hatch.metadata]\n{objects}")
    started = time.perf_counter()
    plan({"pyproject.toml": text})
    assert time.perf_counter() - started < 10  # well under a second; minutes if each tries each


def test_a_step_says_where_it_comes_from_and_what_it_uses():
    files = {"setup.cfg": "[options]\ncmdclass =\n  x = p.c.K", "p/__init__.py": "", "p/c.py": ""}
    (step,) = plan(files).steps
    assert (step.source, step.excerpt, step.name) == ("setup.cfg", "p.c.K", "K")
    assert step.runs == ("p/__init__.py", "p/c.py")


def test_a_module_of_flit_is_not_needed_if_the_settings_have_everything():
    files = {"pyproject.toml": backend(FLIT, '[project]\nname = "p"\nversion = "1"'), "p.py": ""}
    assert steps(files) == []


def test_every_copy_of_the_settings_counts():
    """Which one is used depends on whether the system tells upper from lower case."""
    hook = '[tool.hatch.build.hooks.custom]\npath = "{}.py"'
    files = {
        "pyproject.toml": backend(HATCH, hook.format("a")),
        "PyProject.toml": backend(HATCH, hook.format("b")),
        "hatch.toml": '[build.hooks.custom]\npath = "c.py"',
        "Hatch.toml": '[build.hooks.custom]\npath = "d.py"',
        **dict.fromkeys(("a.py", "b.py", "c.py", "d.py"), ""),
    }
    found = plan(files)
    assert [step.files for step in found.steps] == [("a.py",), ("b.py",), ("c.py",), ("d.py",)]
    assert found.steps[1].source == "PyProject.toml"
    assert found.pyproject["tool"]["hatch"]["build"]["hooks"]["custom"] == {"path": "b.py"}


def test_a_step_that_two_copies_have_counts_once():
    assert steps({"pyproject.toml": "", "PyProject.toml": "", "setup.py": ""}) == [
        ("setup.py", "setup.py")
    ]


def test_settings_without_text_are_empty():
    names = ("pyproject.toml", "hatch.toml", "setup.cfg", "x.egg-info/entry_points.txt")
    entries = [ArchiveFile(name, 1, "file") for name in names]
    assert build_plan(PythonFiles(entries, str)).steps == []


def test_a_version_that_is_a_constant_is_marked_as_such():
    (step,) = plan({"setup.cfg": "[metadata]\nversion = attr: p.V", "p.py": ""}).steps
    assert (step.name, step.constant, step.needs_documentation) == ("V", "V", False)
    project = backend(FLIT, '[project]\nname = "p"\ndynamic = ["version", "description"]')
    (step,) = plan({"pyproject.toml": project, "p.py": ""}).steps
    assert (step.constant, step.needs_documentation) == ("__version__", True)
    project = backend(FLIT, '[project]\nname = "p"\ndynamic = ["description"]')
    (step,) = plan({"pyproject.toml": project, "p.py": ""}).steps
    assert (step.constant, step.needs_documentation) == ("", True)


@pytest.mark.parametrize(
    ("files", "source"),
    [
        ({"pyproject.toml": "a = = 1"}, "pyproject.toml"),
        ({"hatch.toml": "[" * 10_000}, "hatch.toml"),
        ({"setup.cfg": "no section"}, "setup.cfg"),
        # For this one, Python up to 3.12 raises an error that is not among those it documents.
        ({"setup.cfg": "[metadata]\nno value\n    = src"}, "setup.cfg"),
    ],
)
def test_settings_that_cannot_be_read_are_listed(files, source):
    assert plan(files).unread == [source]


@pytest.mark.parametrize(
    ("start", "settings"),
    [
        ("t", "backend-path = [1]"),
        (HATCH, "[tool.hatch.build.hooks]\ncustom = 1"),
        (HATCH, '[tool.hatch.version]\nsource = "code"\npath = 1'),
        (HATCH, '[tool.hatch.version]\nsource = "code"\nsearch-paths = [1, {}]'),
        (PDM, "[tool.pdm.build]\ncustom-hook = 1"),
        (FLIT, '[project]\nname = "a"\ndynamic = 1'),
        ("setuptools.build_meta", ATTR + "1}"),
    ],
)
def test_a_setting_of_the_wrong_type_is_ignored(start, settings):
    found = plan({"pyproject.toml": backend(start, settings), "a.py": ""})
    assert not any(step.files for step in found.steps)


def test_every_setting_can_have_a_type_that_makes_no_sense():
    names = ("build-system", "project", "tool")
    for value in ("1", '"x"', "[]", "[1]", "{}", "{x = 1}"):
        plan({"pyproject.toml": "\n".join(f"{name} = {value}" for name in names)})
        for tool in ("hatch", "pdm", "poetry", "flit", "setuptools"):
            for name in ("build", "version", "dynamic", "cmdclass", "package-dir", "module"):
                for start in (HATCH, PDM, POETRY, FLIT, "setuptools.build_meta"):
                    plan({"pyproject.toml": backend(start, f"[tool.{tool}]\n{name} = {value}")})


@pytest.mark.parametrize(
    ("files", "expected"),
    [
        (
            {"pyproject.toml": '[build-system]\nrequires = ["a", "b @ https://192.0.2.1/b.zip"]'},
            [("pyproject.toml", "b @ https://192.0.2.1/b.zip")],
        ),
        (
            {"pyproject.toml": '[build-system]\nrequires = ["b@file:///b"]'},
            [("pyproject.toml", "b@file:///b")],
        ),
        (
            {"setup.cfg": "[options]\nsetup_requires =\n  a\n  b @ git+ssh://192.0.2.1/b"},
            [("setup.cfg", "b @ git+ssh://192.0.2.1/b")],
        ),
        (
            {"setup.cfg": "[easy_install]\nindex_url = http://192.0.2.1/simple"},
            [("setup.cfg", "http://192.0.2.1/simple")],
        ),
        (
            {
                "hatch.toml": "[build.hooks.custom]\n"
                'dependencies = ["b @ https://192.0.2.1/b.zip", "c"]'
            },
            [("hatch.toml", "b @ https://192.0.2.1/b.zip")],
        ),
        ({"pyproject.toml": "[build-system]\nrequires = [\"a>=1; x == 'y'\", 1]"}, []),
        ({"pyproject.toml": '[project]\ndependencies = ["b @ https://192.0.2.1/b.zip"]'}, []),
    ],
)
def test_what_a_build_takes_from_other_places_is_listed(files, expected):
    assert plan(files).external == expected


def test_entry_points():
    text = "# x\n[a]\nb = c:d\nno value\n; e = f\n [ g.h ] \ni=j.k:l [m]\n"
    assert list(read_entry_points(text)) == [("a", "b", "c:d"), ("g.h", "i", "j.k:l [m]")]
    assert list(read_entry_points("a = b\n[c = d\n[e]\n[f")) == [("", "a", "b"), ("", "[c", "d")]
