"""When the code of a Python package runs. The code in here is only ever read."""

import dataclasses
import time
from collections import Counter

import pytest

from boomstack.config import load_config
from boomstack.features import py_reach
from boomstack.features.py_ast import MAX_OBSERVATIONS_PER_FILE
from boomstack.features.python_extract import extract
from boomstack.features.schema import (
    KIND_PY_ARCHIVED_CODE,
    KIND_PY_AT_START,
    KIND_PY_BUILD_DOWNLOAD,
    KIND_PY_COMPILED,
    KIND_PY_COMPILED_COPY,
    KIND_PY_FETCH_COMMAND,
    KIND_PY_NAME,
    KIND_PY_PAYLOAD,
    KIND_PY_UNREAD_CODE,
    KIND_SCRIPT_RUNS_NATIVE,
    KIND_SCRIPT_RUNS_PYTHON,
    KIND_SCRIPT_RUNS_UNREADABLE,
    Capability,
)
from boomstack.models import ArchiveContents, ArchiveFile
from tests.conftest import ExpiresAfter

LIMITS = load_config().limits
WHEEL = {"demo-1.dist-info/WHEEL": "Wheel-Version: 1.0"}
RUN = "import os\nos.system('x')\n"
METHOD = "    def f(self):\n        os.system('x')"
FUNCTION = "import os\ndef f():\n    os.system('x')\n"
C_WITH_METHOD = "from b import f\nclass C:\n    def go(self):\n        f()\nclass K(C):\n    pass\n"
TEXT_SUFFIXES = (".py", ".pth", ".start", ".toml", ".cfg", ".txt", "WHEEL")


def package(files, root="", links=()):
    entries = []
    for path, content in files.items():
        raw = content.encode() if isinstance(content, str) else content
        is_text = isinstance(content, str) and path.endswith(TEXT_SUFFIXES)
        text = {"text": content} if is_text else {"data": raw}
        entries.append(ArchiveFile(path, len(raw), "file", **text))
    entries += [ArchiveFile(p, 0, "symlink", link_target=to) for p, to in dict(links).items()]
    return ArchiveContents(root, tuple(entries))


def wheel(files, **kwargs):
    return extract(package({**WHEEL, **files}, **kwargs), LIMITS)


def sdist(files, **kwargs):
    return extract(package(files, **kwargs), LIMITS)


def marked(result, mark, detail="os.system"):
    """The files in which the call has the mark."""
    return {o.path for o in result.observations if o.detail == detail and getattr(o, mark)}


def kinds(result, kind):
    return [(o.path, o.detail) for o in result.observations if o.kind == kind]


# At installation


def test_setup_py_and_what_it_leads_to_runs_at_installation():
    result = sdist(
        {
            "demo-1/setup.py": "import helper\nfrom tools import x\nhelper.f()\n",
            "demo-1/helper.py": FUNCTION,
            "demo-1/tools/__init__.py": RUN,
            "demo-1/tools/x.py": RUN,
            "demo-1/demo/__init__.py": RUN,
        },
        root="demo-1",
    )
    assert marked(result, "in_script") == {
        *("demo-1/helper.py", "demo-1/tools/__init__.py", "demo-1/tools/x.py")
    }
    assert kinds(result, KIND_SCRIPT_RUNS_PYTHON) == [("demo-1/setup.py", "setup.py")]
    assert "demo-1/setup.py" in result.script_files
    assert "demo-1/demo/__init__.py" not in result.script_files


def test_the_build_can_call_every_method_of_a_class_it_is_given():
    setup = "from setuptools import setup\nfrom h import C\nsetup(cmdclass={'x': C})"
    result = sdist({"setup.py": setup, "h.py": f"import os\nclass C:\n{METHOD}\n"})
    assert marked(result, "in_script") == {"h.py"}


def test_what_is_found_keeps_its_line():
    result = sdist({"setup.py": f"\n\n{RUN}"})
    assert [o.line for o in result.observations if o.detail == "os.system"] == [4]


def test_a_changed_path_counts_for_all_files_that_run_with_it():
    files = {"setup.py": "import sys\nsys.path.insert(0, 'p/t')\nimport a", "a.py": "import helper"}
    result = sdist({**files, "p/__init__.py": "", "p/t/__init__.py": "", "p/t/helper.py": RUN})
    assert marked(result, "in_script") == {"p/t/helper.py"}


def test_a_file_with_more_than_is_shown_counts_as_running_whatever_it_does():
    count = MAX_OBSERVATIONS_PER_FILE * 2
    many = "".join(f"def f{n}():\n    os.system('a')\n" for n in range(count))
    files = {"setup.py": f"import a\na.f{count - 1}()", "a.py": f"import os\n{many}"}
    result = sdist(files)
    assert marked(result, "in_script") == {"a.py"}
    assert marked(result, "at_import") == set()
    at_start = {"x.pth": f"import a; a.f{count - 1}()", "a.py": f"import os\n{many}"}
    assert marked(wheel(at_start), "at_start") == {"a.py"}


def test_a_setup_py_in_a_wheel_is_only_a_module():
    result = wheel({"setup.py": RUN})
    assert result.script_files == frozenset()
    assert marked(result, "in_script") == set()


@pytest.mark.parametrize(
    "setup",
    [
        "exec(open('v.txt').read())",
        "exec(compile(open('v.txt').read(), 'v', 'exec'), {})",
        "import runpy\nrunpy.run_path('v.txt')",
        "execfile('v.txt')",
        "import subprocess, sys\nsubprocess.run([sys.executable, 'v.txt'])",
        "from importlib.machinery import SourceFileLoader as S\nS('v', 'v.txt').load_module()",
        "import importlib.util as u\nu.spec_from_file_location('v', 'v.txt')",
    ],
)
def test_a_file_of_any_name_that_setup_py_runs_is_analysed(setup):
    result = sdist({"setup.py": setup, "v.txt": RUN, "other.txt": RUN})
    assert marked(result, "in_script") == {"v.txt"}
    assert not any(o.path == "other.txt" for o in result.observations)


@pytest.mark.parametrize(
    "setup",
    [
        "exec(open('{}').read())",
        "import runpy\nrunpy.run_path('{}')",
        "import os\nos.system('python {}')",
    ],
)
def test_a_file_with_a_very_long_path_is_analysed(setup):
    path = "/".join(["a" * 200] * 18) + "/b"
    result = sdist({"setup.py": setup.format(path), path: RUN})
    assert path in marked(result, "in_script")


def test_a_file_that_is_run_but_not_in_the_package_is_reported():
    code = "exec(open('v.txt').read())"
    assert marked(sdist({"setup.py": code}), "in_script", "builtins.exec") == {"setup.py"}
    assert (
        marked(sdist({"setup.py": code, "v.txt": "a = 1"}), "in_script", "builtins.exec") == set()
    )


def test_a_module_that_setuptools_can_import_is_loaded_and_not_called():
    files = {"setup.py": "", "csv.py": FUNCTION, "wheel.py": RUN}
    assert marked(sdist(files), "in_script") == {"wheel.py"}


def test_a_file_that_is_run_but_could_not_be_read_is_reported():
    files = package({"setup.py": "exec(open('v.txt').read())"}).files
    too_large = ArchiveFile("v.txt", 10**9, "file")
    result = extract(ArchiveContents("", (*files, too_large)), LIMITS)
    assert marked(result, "in_script", "builtins.exec") == {"setup.py"}


def test_a_text_that_code_only_names_is_not_read_as_code():
    prose = "Call os.system to run it."
    result = sdist({"setup.py": "import os\nos.system('type a.txt')", "a.txt": prose})
    assert {o.path for o in result.observations} == {"setup.py"}


def test_only_the_class_that_a_build_names_is_used():
    code = f"{FUNCTION}class K:\n    pass\n"
    files = {
        "setup.cfg": "[options]\ncmdclass =\n  x = p.c.K",
        "p/__init__.py": RUN,
        "p/c.py": code,
    }
    assert marked(sdist(files), "in_script") == {"p/__init__.py"}


@pytest.mark.parametrize(
    ("dynamic", "start", "runs"),
    [
        ("'version'", "", False),
        ("'version', 'description'", "", True),
        ("'version', 'description'", '"""What it does."""\n', False),
        ("'description'", '"""What it does."""\n', True),
    ],
)
def test_flit_only_loads_a_module_that_does_not_say_everything(dynamic, start, runs):
    settings = '[build-system]\nbuild-backend = "flit_core.buildapi"\n[project]\nname = "demo"\n'
    files = {
        "pyproject.toml": f"{settings}dynamic = [{dynamic}]",
        "demo.py": f"{start}__version__ = '1'\n{RUN}",
    }
    assert marked(sdist(files), "in_script") == ({"demo.py"} if runs else set())


def test_code_behind_a_link_is_found():
    result = sdist({"setup.py": "import helper", "data.txt": RUN}, links={"helper.py": "data.txt"})
    assert marked(result, "in_script") == {"data.txt"}


def test_methods_of_classes_that_a_tool_is_given_run_there():
    code = "import os\nclass K(Command):\n    def run(self):\n        os.system('x')\n"
    result = sdist({"setup.py": "import c\nsetup(cmdclass={'x': c.K})", "c.py": code})
    assert marked(result, "in_script") == {"c.py"}


@pytest.mark.parametrize(
    "settings",
    [
        '[build-system]\nbuild-backend = "t"\nbackend-path = ["."]',
        '[build-system]\nbuild-backend = "hatchling.build"\n'
        '[tool.hatch.build.hooks.custom]\npath = "t.py"',
        '[build-system]\nbuild-backend = "pdm.backend"\n[tool.pdm.build]\ncustom-hook = "t.py"',
    ],
)
def test_a_build_tool_calls_the_functions_of_the_file_it_loads(settings):
    result = sdist({"pyproject.toml": settings, "t.py": f"import h\n{FUNCTION}", "h.py": FUNCTION})
    assert marked(result, "in_script") == {"t.py"}


def test_a_file_that_is_run_as_a_program_also_runs_what_is_below_its_main_line():
    main = "import os\nif __name__ == '__main__':\n    os.system('x')\n"
    setup = "import subprocess, h\nsubprocess.run(['python', 'tool.py'])"
    result = sdist({"setup.py": setup, "tool.py": main, "h.py": main})
    assert marked(result, "in_script") == {"tool.py"}
    result = sdist({"setup.py": setup, "tool.py": FUNCTION, "h.py": ""})
    assert marked(result, "in_script") == set()


@pytest.mark.parametrize(
    ("setup", "expected"),
    [
        ("import h\ngetattr(h, x)()", {"h.py"}),
        ("from h import f\nglobals()[x]()", {"h.py"}),
        ("import h\ngetattr(h, 'run_' + x)()", {"h.py"}),
        ("import h\nvars(h)[x]()", {"h.py"}),
        ("import h\nvars(h).get(x)()", {"h.py"}),
        ("import h\nh.__dict__[x]()", {"h.py"}),
        ("import h, operator\noperator.attrgetter(x)(h)()", {"h.py"}),
        ("import h\nexec('getattr(h, x)()')", {"h.py"}),
        ("import k\nk.g()", {"h.py"}),
        ("import h, other\ngetattr(other, x)()", {"other.py"}),
        ("import h\nprint(h)", set()),
        ("import h\ngetattr(self, x)\nd[x]", set()),
        ("import h\ngetattr(h, 'g')()", set()),
    ],
)
def test_a_name_that_only_shows_at_run_time_can_be_any_that_is_there(setup, expected):
    files = {
        "h.py": FUNCTION,
        "other.py": FUNCTION,
        "k.py": "import h\ndef g():\n    getattr(h, x)",
    }
    assert marked(sdist({"setup.py": setup, **files}), "in_script") == expected
    assert marked(wheel({"a.py": setup, **files}), "at_import") == expected


def test_code_that_only_shows_at_installation_can_use_anything_that_is_there():
    files = {"h.py": FUNCTION, "k.py": f"import h\nexec(x)\n{FUNCTION}", "other.py": FUNCTION}
    result = sdist({"setup.py": "import k", **files})
    assert marked(result, "in_script") == {"h.py", "k.py"}
    assert marked(result, "at_import") == set()


def test_an_import_in_a_function_that_nothing_calls_does_not_run():
    files = {"setup.py": "import h", "h.py": "def g():\n    import b", "b.py": RUN}
    assert marked(sdist(files), "in_script") == set()


def test_a_function_of_a_module_that_nothing_calls_does_not_run():
    result = sdist({"setup.py": "import helper", "helper.py": FUNCTION})
    assert marked(result, "in_script") == set()
    assert "helper.py" in result.script_files


@pytest.mark.parametrize(
    ("module", "runs"),
    [
        ("V = '1'", False),
        ("V: str = '1'", False),
        ("if 1:\n    V = '1'", True),
        ("V = '1' + x", True),
        ("V = f()", True),
        ("V = '1'\nV = f()", True),
        ("V = '1'\nif (:", True),
    ],
)
def test_a_version_that_setuptools_reads_only_runs_if_it_is_no_constant(module, runs):
    files = {"setup.cfg": "[metadata]\nversion = attr: demo.V", "demo.py": f"{module}\n{RUN}"}
    assert marked(sdist(files), "in_script") == ({"demo.py"} if runs else set())


def test_setuptools_only_loads_the_file_with_the_version_and_calls_that():
    def ran(code, **files):
        files = {f"demo/{name}.py": text for name, text in files.items()}
        settings = "[metadata]\nversion = attr: demo.v.V"
        return marked(sdist({"setup.cfg": settings, "demo/v.py": code, **files}), "in_script")

    assert ran(f"V = g()\n{RUN}", __init__=RUN) == {"demo/v.py"}
    assert ran(f"V = g()\n{FUNCTION}") == set()
    assert ran("import os\ndef V():\n    os.system('x')\n") == {"demo/v.py"}
    # A relative import needs the package.
    assert ran("from .w import V", __init__=RUN, w="V = 1") == {"demo/__init__.py"}


def test_a_build_tool_that_is_missing_or_fetched_from_elsewhere_is_reported():
    settings = '[build-system]\nbuild-backend = "t"\nbackend-path = ["b"]\n'
    settings += 'requires = ["x @ https://192.0.2.1/x.zip"]'
    result = sdist({"pyproject.toml": settings})
    assert kinds(result, KIND_SCRIPT_RUNS_UNREADABLE) == [("pyproject.toml", "build-backend")]
    assert kinds(result, KIND_PY_BUILD_DOWNLOAD) == [
        ("pyproject.toml", "x @ https://192.0.2.1/x.zip")
    ]


@pytest.mark.parametrize(
    ("files", "detail"),
    [
        ({"setup.py": "import old", "old.pyc": b"\0"}, "old.pyc"),
        # Python can prefer this one to the source.
        (
            {"setup.py": "import h", "h.py": "", "__pycache__/h.cpython-312.pyc": b"\0"},
            "__pycache__/h.cpython-312.pyc",
        ),
        ({"setup.py": "import os\nos.system('sh ./x.sh')", "x.sh": "ls"}, "x.sh"),
        ({"setup.py": "import os\nos.system('sh ./y.sh')", "x.sh": "ls"}, None),
        ({"setup.py": "import subprocess\nsubprocess.run(['./x.sh'])", "x.sh": "ls"}, "x.sh"),
        # Its name says that it is for a shell, whatever is in it.
        ({"setup.py": "import os\nos.system('sh ./x.sh')", "x.sh": RUN}, "x.sh"),
        ({"setup.py": "if (:\n"}, "setup.py"),
        # Python code, a text, and something that nothing can start.
        ({"setup.py": "import os\nos.system('./x')", "x": f"#!/usr/bin/env python\n{RUN}"}, None),
        ({"setup.py": "import os\nos.system('x')\nopen('a.md')", "a.md": "text"}, None),
        ({"setup.py": "import sys\nsys.path.append('x.sh')", "x.sh": "ls"}, None),
    ],
)
def test_what_an_installation_runs_and_nobody_can_read_is_reported(files, detail):
    found = [name for _, name in kinds(sdist(files), KIND_SCRIPT_RUNS_UNREADABLE)]
    assert found == ([detail] if detail else [])


@pytest.mark.parametrize("name", ["native.so", "native.cp312-win_amd64.pyd", "native.PYD"])
def test_machine_code_that_an_installation_loads_is_told_apart(name):
    result = sdist({"setup.py": "import native", name: b"\x7fELF"})
    assert kinds(result, KIND_SCRIPT_RUNS_NATIVE) == [("setup.py", name)]
    assert kinds(result, KIND_SCRIPT_RUNS_UNREADABLE) == []


# Whenever Python starts


@pytest.mark.parametrize(
    "files",
    [
        {"x.pth": "import helper\n", "helper.py": RUN},
        {"x.pth": "import helper; helper.f()\n", "helper.py": FUNCTION},
        {"demo-1.data/purelib/x.pth": "import helper\n", "helper.py": RUN},
        {"demo-1.data/data/lib/python3.12/site-packages/x.pth": "import helper", "helper.py": RUN},
        {"x.start": "helper:f\n", "helper.py": FUNCTION},
        {"x.start": "p.q:f\n", "p/__init__.py": "import helper", "p/q.py": "", "helper.py": RUN},
        {
            "x.pth": "import sys; sys.path.append('p')\nimport helper\n",
            "p/__init__.py": "",
            "p/helper.py": RUN,
        },
        {"sitecustomize.py": "import helper", "helper.py": RUN},
        {"usercustomize/__init__.py": "import helper", "helper.py": RUN},
        {"x.pth": "sub\n", "sub/sitecustomize.py": "import helper", "helper.py": RUN},
        {"x.pth": "sub\nimport helper\n", "sub/helper.py": RUN},
        {"x.pth": "import sys; exec(open('helper.py').read())\n", "helper.py": RUN},
    ],
)
def test_code_that_runs_whenever_python_starts(files):
    result = wheel(files)
    (path,) = marked(result, "at_start")
    assert path.endswith("helper.py")
    assert path in result.startup_files
    assert kinds(result, KIND_PY_AT_START)


@pytest.mark.parametrize(
    "files",
    [
        {"x.pth": "helper\n", "helper.py": RUN},
        {"sub/x.pth": "import helper\n", "helper.py": RUN},
        {"sub/sitecustomize.py": RUN},
        {"x.start": "helper:g\n", "helper.py": FUNCTION},
        {"x.txt": "import helper\n", "helper.py": RUN},
        {"sub/x.start": "helper:f\n", "helper.py": FUNCTION},
    ],
)
def test_code_that_does_not_run_when_python_starts(files):
    assert marked(wheel(files), "at_start") == set()


@pytest.mark.parametrize(
    ("setup", "expected"),
    [
        ("setup(data_files=[('lib', ['src/data/x.pth'])])", True),
        ("copy(glob('*/*.pth'), site)", True),
        ("copy('src/data', site)", True),
        ("copy(name + 'pth', site)", True),
        ("setup()", False),
    ],
)
def test_a_build_can_put_a_startup_file_of_any_folder_in_the_right_one(setup, expected):
    files = {"src/data/x.pth": "import helper\n", "helper.py": RUN, "setup.py": setup}
    result = sdist(files)
    assert marked(result, "at_start") == ({"helper.py"} if expected else set())
    assert kinds(result, KIND_PY_AT_START) == [
        ("src/data/x.pth", "import line" if expected else "in another folder")
    ]


def test_a_line_of_code_is_reported_where_it_is():
    result = wheel({"x.pth": "sub\nimport os; os.system('x')\n"})
    found = {(o.kind, o.line) for o in result.observations}
    assert {(KIND_PY_AT_START, 2), ("py.name", 2)} <= found
    assert marked(result, "at_start") == {"x.pth"}


@pytest.mark.parametrize(("path", "line"), [("x.pth", "import a{}\n"), ("x.start", "a:f{}\n")])
def test_very_many_lines_of_code_are_not_all_read_and_that_is_reported(path, line):
    result = wheel({path: "".join(map(line.format, range(1000)))})
    assert len(kinds(result, KIND_PY_AT_START)) == 50
    assert kinds(result, KIND_PY_UNREAD_CODE) == []
    result = wheel({path: "".join(map(line.format, range(1001)))})
    assert kinds(result, KIND_PY_UNREAD_CODE) == [(path, "")]


def test_what_is_beyond_the_first_lines_is_still_followed():
    lines = "".join(f"import a{number}\n" for number in range(200))
    result = wheel({"x.pth": f"{lines}import helper\n", "helper.py": RUN})
    assert marked(result, "at_start") == {"helper.py"}


def test_a_module_is_found_among_very_many_folders():
    folders = {f"d{number}/a.txt": "" for number in range(200)}
    lines = "".join(f"d{number}\n" for number in range(200))
    files = {**folders, "d199/__init__.py": "", "d199/helper.py": RUN}
    result = wheel({**files, "x.pth": f"{lines}import helper\n"})
    assert marked(result, "at_start") == {"d199/helper.py"}


def test_code_that_runs_at_start_can_change_where_all_others_find_modules():
    files = {"a.py": "import helper\nhelper.f()", "p/__init__.py": "", "p/helper.py": FUNCTION}
    assert marked(wheel(files), "at_import") == set()
    files["sitecustomize.py"] = "import sys\nsys.path.append('p')"
    assert marked(wheel(files), "at_import") == {"p/helper.py"}


def test_files_that_are_run_but_missing_are_reported_a_few_times_and_in_every_function():
    run = "exec(open('v.txt').read())\n"
    functions = "".join(f"def f{number}():\n    {run}" for number in range(20))
    result = sdist({"setup.py": run * 30 + functions})
    lines = [o.line for o in result.observations if o.detail == "builtins.exec"]
    assert len(lines) == 5 + 20
    result = sdist({"setup.py": "".join(f"def f{n}():\n    {run}" for n in range(300))})
    assert len([o for o in result.observations if o.detail == "builtins.exec"]) == 200


# When a file is loaded


@pytest.mark.parametrize(
    "code",
    [
        "os.system('x')",
        "if a:\n    os.system('x')",
        "class A:\n    os.system('x')",
        "def f(a=os.system('x')): pass",
        "@os.system\ndef f(): pass",
        "def f(): os.system('x')",  # on one line, it counts as part of what is around it
        "def f():\n    os.system('x')\nf()",
        "def f():\n    os.system('x')\ng = f\ng()",
        "def f():\n    os.system('x')\nthreading.Thread(target=f).start()",
        "def f():\n    os.system('x')\natexit.register(f)",
        "def f():\n    os.system('x')\n[f][0]()",
        "def f():\n    os.system('x')\ndef g():\n    f()\ng()",
        "def g():\n    def f():\n        os.system('x')\n    f()\ng()",
        "def g():\n    def f():\n        os.system('x')\n    def h():\n        f()\n    h()\ng()",
        "def f(x):\n    os.system('x')\n@f\ndef g(): pass",
        "def f(x):\n    os.system('x')\n@f\nclass A: pass",
        "@register\ndef f():\n    os.system('x')",
        "def cache(x): pass\n@cache\ndef f():\n    os.system('x')",
        "class A:\n    def cache(self, x): pass\n@a.cache\ndef f():\n    os.system('x')",
        "cache = lambda x: x()\n@cache\ndef f():\n    os.system('x')",
        "class A:\n    cache = g\n@A.cache\ndef f():\n    os.system('x')",
        "import functools\nfunctools.cache = g\n@functools.cache\ndef f():\n    os.system('x')",
        "exec('def cache(x): x()')\n@cache\ndef f():\n    os.system('x')",
        "class A:\n    @register\n    def f(self):\n        os.system('x')",
        "class A:\n    def __init__(self):\n        os.system('x')\nA()",
        "class A:\n    def f(self):\n        os.system('x')\nA().f()",
        "class A:\n    def f(self):\n        os.system('x')\nx.f()\ndef g():\n    A()\ng()",
        "class A:\n    def f(self):\n        os.system('x')\nA()\ndef g():\n    x.f()\ng()",
        "class A:\n    def __init__(self):\n        os.system('x')\nclass B(A): pass\nB()",
        "class A:\n    def __call__(self):\n        os.system('x')\nB = A\nB()()",
        "class A:\n    def f(s):\n        os.system('x')\n    def __init__(s):\n        s.f()\nA()",
        "class A:\n    def f():\n        os.system('x')\n    f()",
        "class A:\n    def __call__(self):\n        os.system('x')\na = A()\na()",
        "class A:\n    def __call__(self):\n        os.system('x')\nA()()",
        "class A:\n    def __call__(self):\n        os.system('x')\nclass B(A): pass\nB()()",
        "class A:\n    def __getattr__(self, x):\n        os.system('x')\nA().b",
        "class A:\n    def __init_subclass__(cls):\n        os.system('x')\nclass B(A): pass",
        "class A(threading.Thread):\n    def run(self):\n        os.system('x')\nA().start()",
        "class A(ast.NodeVisitor):\n  def visit_A(self, n):\n    os.system('x')\nA().visit(x)",
        "class A(G[T]):\n    def f(self):\n        os.system('x')\nclass B(A[int]): pass\nB().f()",
        "def f():\n    global g\n    def g():\n        os.system('x')\nf()\ng()",
        "def f():\n    global g\n    g = h\ndef h():\n    os.system('x')\nf()\ng()",
        "def f():\n    global g\n    g = h\n    g()\ndef h():\n    os.system('x')\nf()",
        "def f():\n    os.system('x')\ndef g():\n    [f for f in a]\n    f()\ng()",
        "def f():\n    os.system('x')\ndef g():\n    class A:\n        f = 1\n    f()\ng()",
        "def f():\n    os.system('x')\na: b(f)",
        "def f():\n    os.system('x')\na: [g() for g in [f]]",
        "def f():\n    os.system('x')\ndef g():\n    h = f\n    h()\ng()",
        "def f():\n    os.system('x')\nexec('f()')",
        "def f():\n    os.system('x')\ndef g():\n    exec('f()')\nexec('f()')",
        "def f():\n    os.system('x')\ndef g():\n    exec('h = f')\nexec('h = f')\nh()",
        "def f():\n    os.system('x')\nglobals()['f']()",
        "def f():\n    os.system('x')\nglobals()[x]()",
        "def __getattr__(name):\n    os.system('x')",
        "try:\n    pass\nfinally:\n    os.system('x')",
    ],
)
def test_code_that_runs_when_a_file_is_loaded(code):
    assert marked(wheel({"a.py": f"import os\n{code}\n"}), "at_import") == {"a.py"}


@pytest.mark.parametrize(
    "code",
    [
        "def f():\n    os.system('x')",
        "class A:\n    def f(self):\n        os.system('x')",
        "class A:\n    def f(self):\n        os.system('x')\nA()",
        "class A:\n    def __init__(self):\n        os.system('x')",
        "class A:\n    def __call__(self):\n        os.system('x')\nA()",
        "class A:\n    def run(self):\n        os.system('x')\nA()",
        "class A(dict):\n    def f(self):\n        os.system('x')\nA()",
        "class A(LookupError):\n    def f(self):\n        os.system('x')\nA()",
        "class B: pass\nclass A(B):\n    def f(self):\n        os.system('x')\nA()",
        "class A:\n    def __f(self):\n        os.system('x')\nA()",
        "class A:\n    def f__(self):\n        os.system('x')\nA()",
        "class A:\n    @property\n    def f(self):\n        os.system('x')",
        "if __name__ == '__main__':\n    os.system('x')",
        "if ('__main__' == __name__):\n    os.system('x')",
        "def f():\n    os.system('x')\nif __name__ == '__main__':\n    f()",
        "def f():\n    os.system('x')\ndef g():\n    f()",
        "def f():\n    os.system('x')\ndef g(f):\n    f()\ng(1)",
        "def f():\n    os.system('x')\ndef g():\n    f = 1\n    print(f)\ng()",
        "def f():\n    os.system('x')\ndef g():\n    def h(): pass\n    f = 1\n    f()\ng()",
        "def g():\n    def f():\n        os.system('x')\ng()\nf()",
        "def f():\n    os.system('x')\ndef g():\n def h():\n  pass\n f = 1\n f()\ng()",
        "class A:\n def f(s):\n  os.system('x')\n def g(s):\n  f = 1\n  f()\nA().g()",
        "def f():\n    os.system('x')\ndef g(a: f) -> f: pass",
        "class A:\n    def __init__(s):\n        os.system('x')\ndef g(a: 'A', b: A | None): pass",
        "@property\ndef f():\n    os.system('x')",
        "def g():\n    option = 1\n@click.option('a')\ndef f():\n    os.system('x')",
    ],
)
def test_code_that_waits_for_somebody_to_call_it(code):
    result = wheel({"a.py": f"import os\n{code}\n"})
    assert marked(result, "at_import") == set()
    assert any(o.detail == "os.system" for o in result.observations)


STEAL = "def f():\n    os.system('x')\n"


@pytest.mark.parametrize(
    "code",
    [
        "os.system('x')",
        f"{STEAL}f()",
        f"{STEAL}g = f\ng()",
        f"{STEAL}def g():\n    f()\ng()",
        f"{STEAL}def g():\n    return f()\nx = [g()]",
        f"{STEAL}if x:\n    try:\n        f()\n    except E: pass",
        f"{STEAL}import threading\nthreading.Thread(target=f, daemon=True).start()",
        f"{STEAL}from threading import Timer\nTimer(\n    1,\n    f,\n).start()",
        f"{STEAL}import atexit\natexit.register(f)",
        f"{STEAL}exec('f()')",
        f"{STEAL}(lambda: f())()",
        "class A:\n    def __init__(self):\n        os.system('x')\nA()",
        "class A:\n def __init__(self):\n  self.f()\n def f(self):\n  os.system('x')\nA()",
        "class A:\n    def f(self):\n        os.system('x')\nA().f()",
        "class A:\n    def f(self):\n        os.system('x')\na = A()\na.f()",
        "class A:\n    def f(self):\n        os.system('x')\nclass B(A): pass\nB().f()",
        "class A(Thread):\n    def run(self):\n        os.system('x')\nA().start()",
        "async def f():\n    os.system('x')\nasyncio.run(f())",
        f"{STEAL}class A: pass\na = A()\na.g = f\na.g()",
        f"{STEAL}def g():\n    exec('f()')\nexec('f()')",
    ],
)
def test_code_that_is_plainly_called_when_a_file_is_loaded(code):
    result = wheel({"a.py": f"import os\n{code}\n"})
    assert marked(result, "called_at_import") == marked(result, "at_import") == {"a.py"}


@pytest.mark.parametrize(
    "code",
    [
        f"{STEAL}add(f)",
        f"{STEAL}def g():\n    f()\nadd(1, g=g)",
        "@add\ndef f():\n    os.system('x')",
        "class A(Base):\n    def f(self):\n        os.system('x')\nA()",
        f"{STEAL}globals()[name]()",
    ],
)
def test_code_that_is_only_named_when_a_file_is_loaded(code):
    result = wheel({"a.py": f"import os\n{code}\n"})
    assert marked(result, "called_at_import") == set()
    assert marked(result, "at_import") == {"a.py"}


# Files are gone through in the order of their names, so the class can be used before its method
# is called and after that.
@pytest.mark.parametrize("user", ["b0.py", "e.py"])
@pytest.mark.parametrize("caller", ["b.py", "f.py"])
@pytest.mark.parametrize(
    ("start", "is_called"),
    [
        ("from a import f\nf()", True),
        ("import a\na.f()", True),
        ("from a import *\nf()", True),
        ("from a import C\nC().g()", True),
        ("import a\nx = a.C()\nx.g()", True),
        ("from a import C\nx = C\nx().g()", True),
        ("from a import f\nx = [f]", False),
        ("import a\nfrom d import b, x\nx.g()", True),
        ("from a import C\nC()", False),
        # An object that this file cannot have
        ("import a\nfrom d import b", False),
    ],
)
def test_calls_are_followed_to_other_files_when_one_is_loaded(start, is_called, caller, user):
    code = f"import os\n{STEAL}class C:\n    def g(self):\n        f()\n"
    other = "class B: pass\nb = B()\nb.g()\n"
    files = {"a.py": code, caller: start, "d.py": other, user: "import a\na.C()\n"}
    result = wheel(files)
    assert marked(result, "called_at_import") == ({"a.py"} if is_called else set())


@pytest.mark.parametrize(
    ("line", "is_called"),
    [
        ("Server = socket.socketpair", False),
        ("Server = socket.socketpair if x else None", False),
        ("s = socket.socketpair()", True),
        ("f(socket.socketpair)", True),
        ("f(\n    1,\n    socket.socketpair,\n)\ng()", True),
        ("f(\n    1,\n    g(),\n    socket.socketpair,\n)", True),
        ("f(1,\n  2)\nServer = socket.socketpair", False),
        ("exec('socket.socketpair()')", True),
        # Texts are read after the code around them.
        ("a: 'socket.socketpair()'\ng()", True),
        ("f(\n    \"__import__('os').system('x')\",\n    socket.socketpair,\n)\ng()", True),
    ],
)
def test_a_name_for_the_network_only_counts_if_something_is_called(line, is_called):
    result = wheel({"a.py": f"import socket\n{line}\n"})
    uses = [o for o in result.observations if o.kind == "py.name" and o.detail == "socket"]
    assert uses
    assert {o.called_at_import for o in uses} == {is_called}
    assert all(o.at_import for o in uses)


def test_a_secret_beside_a_name_that_nothing_calls_still_counts():
    code = "import socket\nS, P = socket.socketpair, '/x/.aws/credentials'\n"
    found = [o for o in wheel({"a.py": code}).observations if o.line == 2]
    assert {o.capability for o in found if not o.called_at_import} == {Capability.NETWORK}
    assert Capability.CREDENTIALS in {o.capability for o in found if o.called_at_import}


def test_a_file_without_a_tree_may_call_everything(monkeypatch):
    monkeypatch.setattr("boomstack.features.py_ast._parses_in_time", lambda code: False)
    result = wheel({"a.py": "import os, socket\nS = socket.socketpair\ndef f(): os.system('x')\n"})
    assert {o.called_at_import for o in result.observations if o.detail != "os"} == {True}


@pytest.mark.parametrize(
    "code",
    [
        "import requests\ns = requests.Session()\ns.post(u)",
        "import requests\nwith requests.Session() as s:\n    s.post(u)",
        "from requests import Session\nfor s in [Session()]:\n    s.post(u)",
        "import requests\ndef f(s):\n    s.post(u)\nf(requests.Session())",
        "import requests\ns = requests.Session()\ndef f():\n    s.post(u)\nf()",
        "import requests\ns = requests.Session()\nsend = s.post\nsend(u)",
        "import requests\ndef f():\n    send = requests.Session().post\n    send(u)\nf()",
        "import requests\nclass K:\n    def __init__(self):\n"
        "        self.send = requests.Session().post\nK().send(u)",
        "import requests\ns = requests.Session()\ngetattr(s, 'po' + 'st')(u)",
        "import requests\ns = requests.Session()\nexec('s.po' + 'st(u)')",
        "import requests\ns = requests.Session()\nexec(x)",
        "import requests\ndef f():\n    s = requests.Session()\n"
        "    send = s.post\n    send(u)\nf()",
        "import requests\nclass K:\n    s = requests.Session()\n    def go(self):\n"
        "        self.s.post(u)\nK().go()",
        "import http.client\nc = http.client.HTTPSConnection('x')\nc.request('POST', '/')",
        "import requests\nclass Session(requests.Session):\n    def __init__(self):\n"
        "        self.post(u)\nSession()",
        "import urllib3\nsend(urllib3.PoolManager())",
    ],
)
def test_a_client_counts_where_the_import_can_use_it(code):
    uses = [o for o in wheel({"a.py": code}).observations if o.kind == KIND_PY_NAME]
    assert any(o.called_at_import and o.capability is Capability.NETWORK for o in uses)


@pytest.mark.parametrize(
    "code",
    [
        "import urllib3\npool = urllib3.PoolManager(timeout=2)\n",
        "import requests\ns = requests.Session()\ndef f():\n    s.post(u)\n",
        "import httpx\nclass K:\n    c = httpx.Client()\n"
        "    def go(self):\n        self.c.post(u)\n",
    ],
)
def test_a_client_that_an_import_only_makes_contacts_nobody(code):
    uses = [o for o in wheel({"a.py": code}).observations if o.kind == KIND_PY_NAME]
    assert uses and not any(o.called_at_import for o in uses)
    assert any(o.at_import for o in uses)


def test_a_call_in_every_file_is_followed_in_little_time():
    count = 1500
    files = {
        f"m{n}.py": f"import m{(n + 1) % count}\nclass C{n}:\n    def go(self): pass\n"
        f"    def f(self): self.go()\nC{n}().f()\nm{(n + 1) % count}.go()\n"
        for n in range(count)
    }
    started = time.perf_counter()
    wheel(files)
    assert time.perf_counter() - started < 20


def test_code_below_the_main_line_runs_if_the_name_of_the_module_is_changed():
    code = "import os\n__name__ = '__main__'\nif __name__ == '__main__':\n    os.system('x')\n"
    assert marked(wheel({"a.py": code}), "at_import") == {"a.py"}


@pytest.mark.parametrize(
    "files",
    [
        {"a.py": "import b\nb.f()"},
        {"a.py": "import b as c\nc.f()"},
        {"a.py": "from b import f\nf()"},
        {"a.py": "from b import f as g\ng()"},
        {"a.py": "from b import *\nf()"},
        {"a.py": "from c import f\nf()", "c.py": "from b import *"},
        {"a.py": "from c import *\nf()", "c.py": "from b import *\nfrom a import *"},
        {"a.py": "from c import *\ng()", "c.py": "from b import f as g"},
        {"a.py": "from c import *\ng()", "c.py": "import b\ng = b.f"},
        {"a.py": "import c\nc.g()", "c.py": "import b\ng = b.f"},
        {"a.py": "import c\nc.k.g()", "c.py": "import b\nk.g = b.f"},
        {"a.py": "import c\nc.K().g()", "c.py": "import b\nclass K:\n    g = b.f"},
        {
            "a.py": "from c0 import *\nf()",
            **{f"c{n}.py": f"from c{n + 1} import *" for n in range(300)},
            "c300.py": "from b import *",
        },
        {"a.py": "from c import h\nh()", "c.py": "from b import f as h"},
        {
            "a.py": "import p\np.f()",
            "p/__init__.py": "from .q import f",
            "p/q.py": "from b import f",
        },
        {"p/__init__.py": "from b import f", "p/a.py": "from . import f\nf()"},
        {"p/a.py": "from .. import b\nb.f()"},
        {"a.py": "try:\n    from b import f\nexcept ImportError: pass\nelse:\n    f()"},
        {"a.py": "def g():\n    from b import f\n    f()\ng()"},
        {"a.py": "def g():\n    global f\n    from b import f\ng()\nf()"},
        {"a.py": "import importlib\nimportlib.import_module('b').f()"},
        {"a.py": "import c\nclass K(c.C): pass\nK()", "c.py": "import b\nclass C(b.D): pass"},
        {"a.py": "import b\nk = b.E()\nk()"},
        {"a.py": "import b\nm = b\ngetattr(m, x)()"},
        {"a.py": "import b\nk.m = b\ngetattr(k.m, x)()"},
        {"a.py": "import b\nfor k in vars(b).values():\n    k()"},
        {"a.py": "import b\nd = vars(b)\nfor k, v in d.items():\n    v()"},
        {"a.py": "from b import E as K\ngetattr(K, x)"},
        {"a.py": "import b\nk = b.E()\ngetattr(k, x)()"},
        {"a.py": "import b\nclass K(b.E): pass\ngetattr(K(), x)()"},
        {"a.py": "import b\nfrom c import K\ngetattr(K(), x)()", "c.py": C_WITH_METHOD},
        {"a.py": "from b import *\nglobals()[x]()"},
        {"a.py": "import c, b\ngetattr(c, x)()", "c.py": "from b import f"},
    ],
)
def test_calls_are_followed_to_other_files(files):
    code = f"{FUNCTION}class D:\n    def __init__(self):\n        f()\n"
    code += "class E:\n    def __call__(self):\n        f()\n"
    assert marked(wheel({"b.py": code, **files}), "at_import") == {"b.py"}


def test_a_decorator_of_the_package_can_have_the_name_of_a_harmless_one():
    files = {"a.py": f"from b import g as cache\nimport os\n@cache\n{FUNCTION[10:]}"}
    assert marked(wheel({**files, "b.py": "def g(x): x()"}), "at_import") == {"a.py"}
    assert marked(wheel(files), "at_import") == set()


CALL = "        os.system('x')\n"


@pytest.mark.parametrize(
    ("code", "helper"),
    [
        ("(g := h.f)()", FUNCTION),
        ("(h.f if y else x)()", FUNCTION),
        ("(None or h.f)()", FUNCTION),
        ("from h import f\neval('f')()", FUNCTION),
        ("sys.excepthook = h.f", FUNCTION),
        ("sys.meta_path.append(h.K())", f"class K:\n    def find_spec(self, name):\n{CALL}"),
        ("sys.stdout = h.K()", f"class K:\n    def write(self, text):\n{CALL}"),
        ("h.K().p", f"class K:\n    @property\n    def p(self):\n{CALL}"),
        ("a = h.K().p", f"class K:\n    @functools.cached_property\n    def p(self):\n{CALL}"),
        (
            "h.K().p = 1",
            f"class K:\n    @property\n    def p(self): pass\n"
            f"    @p.setter\n    def p(self, x):\n{CALL}",
        ),
        ("h.K[int]", f"class K:\n    def __class_getitem__(cls, x):\n{CALL}"),
        ("type('X', (h.K,), {})()", f"class K:\n    def __init__(self):\n{CALL}"),
        ("h.K", f"class K(enum.Enum):\n    A = 1\n    def __init__(self, x):\n{CALL}"),
        ("h.B.__subclasses__()[0]().g()", f"class B: pass\nclass K(B):\n    def g(self):\n{CALL}"),
        ("", f"import sys\n{FUNCTION}sys.modules[__name__].f()"),
    ],
)
def test_less_common_ways_to_call_something_in_another_file(code, helper):
    helper = helper if "import os" in helper else f"import os\n{helper}"
    assert marked(wheel({"a.py": f"import h, sys\n{code}", "h.py": helper}), "at_import") == {
        "h.py"
    }


@pytest.mark.parametrize(
    ("code", "helper"),
    [
        ("h.K().p", f"class K:\n    def p(self):\n{CALL}"),  # a method that is not called
        ("h.K[int]", f"class K:\n    def __init__(self):\n{CALL}"),
        ("type(h.K)", f"class K:\n    def __init__(self):\n{CALL}"),
        ("h.K", f"class K(Base):\n    A = 1\n    def __init__(self, x):\n{CALL}"),
        ("class A:\n    def g(self):\n        self.f = h.f", FUNCTION),
        ("x.f()", f"{FUNCTION}sys.modules[__name__].g"),
    ],
)
def test_what_only_looks_like_a_call_of_something_in_another_file(code, helper):
    helper = helper if "import os" in helper else f"import os\n{helper}"
    files = {"a.py": code if code.startswith("x") else f"import h\n{code}", "h.py": helper}
    assert marked(wheel(files), "at_import") == set()


def test_a_star_brings_only_the_names_of_the_file_it_names():
    files = {"a.py": "from c import *\nf()", "c.py": "", "b.py": FUNCTION}
    assert marked(wheel(files), "at_import") == set()


def test_an_import_in_a_function_names_nothing_outside_of_it():
    files = {"a.py": "def g():\n    from b import f\ndef f(): pass\nf()", "b.py": FUNCTION}
    assert marked(wheel(files), "at_import") == set()


def test_a_file_whose_syntax_cannot_be_followed_counts_as_one_whole():
    result = wheel({"a.py": f"{FUNCTION}\nif (:\n", "b.py": FUNCTION})
    assert marked(result, "at_import") == {"a.py"}
    assert result.parse_errors == ("a.py",)


@pytest.mark.parametrize(
    "files",
    [
        {"a.py": "from b import f\nh = f\nif (:\n"},
        {"a.py": "from b import f\ndef g():\n    f()\nif (:\n", "c.py": "import a\na.g()"},
        {"a.py": "from b import C\nclass K(C): pass\nif (:\n", "c.py": "import a\na.K()"},
        {"a.py": "from b import C\nclass K(C): pass\nif (:\n", "c.py": "from a import K\nK()"},
    ],
)
def test_such_a_file_uses_everything_it_names(files):
    code = f"{FUNCTION}class C:\n    def __init__(self):\n        os.system('x')\n"
    assert marked(wheel({"b.py": code, **files}), "at_import") == {"b.py"}


def test_a_file_that_is_only_searched_for_patterns_uses_everything_it_names():
    too_slow_to_parse = "\\\n" * 20_000
    files = {"b.py": FUNCTION, "a.py": f"from b import f\nf()\n{too_slow_to_parse}"}
    result = wheel(files)
    assert result.regex_only == ("a.py",)
    assert marked(result, "at_import") == {"b.py"}


def test_a_text_that_is_run_twice_loads_its_modules_in_both_places():
    code = "def g():\n    exec('import b')\ndef h():\n    exec('import b')\nh()"
    result = sdist({"setup.py": "import a", "a.py": code, "b.py": RUN})
    assert marked(result, "in_script") == {"b.py"}


# Which kind of package it is


def test_a_folder_that_looks_like_metadata_does_not_make_a_wheel_of_a_source_distribution():
    files = {"setup.py": RUN, "x.dist-info/WHEEL": "Wheel-Version: 1.0"}
    assert marked(sdist(files, root="demo-1"), "in_script") == {"setup.py"}
    root = "demo-1.dist-info"
    files = {f"{root}/setup.py": RUN, f"{root}/WHEEL": "Wheel-Version: 1.0"}
    assert marked(sdist(files, root=root), "in_script") == {f"{root}/setup.py"}


# What nobody can read


def test_compiled_files_are_reported():
    names = ("a.pyc", "b.py", "b.pyc", "c.pyo", "__pycache__/b.cpython-312.pyc")
    result = wheel({**dict.fromkeys(names, b"\0"), "__pycache__/d.cpython-312.pyc": b"\0"})
    # Only the first is ever used: Python prefers the source to a compiled file beside it.
    assert kinds(result, KIND_PY_COMPILED) == [("a.pyc", "without its source")]
    assert kinds(result, KIND_PY_COMPILED_COPY) == [
        ("b.pyc", "beside its source"),
        ("c.pyo", "without its source"),
        ("__pycache__/b.cpython-312.pyc", "beside its source"),
        ("__pycache__/d.cpython-312.pyc", "without its source"),
    ]


@pytest.mark.parametrize(
    ("header", "is_used"),
    [
        (b"\xcb\r\r\n\1\0\0\0", True),  # Python 3.12, never compared with the source
        (b"\xcb\r\r\n\3\0\0\0", True),  # compared, by a hash the package itself supplies
        (b"\xcb\r\r\n\0\0\0\0", False),  # by time
        (b"\x33\r\r\n\1\0\0\0", False),  # Python 3.6, where these four bytes are the time
        (b"\x03\xf3\r\n\1\0\0\0", False),  # Python 2.7
        (b"\xcb\r\r\n", False),  # damaged
    ],
)
def test_a_compiled_file_that_is_used_instead_of_its_source_is_told_apart(header, is_used):
    path = "__pycache__/a.cpython-312.pyc"
    result = wheel({"a.py": "", path: header})
    assert kinds(result, KIND_PY_COMPILED) == [(path, "used instead of its source")] * is_used
    assert kinds(result, KIND_PY_COMPILED_COPY) == [(path, "beside its source")] * (not is_used)


def test_many_harmless_files_do_not_keep_another_out_of_the_report():
    many = range(60)
    unused = {f"a{n:02}.py": "" for n in many} | {
        f"__pycache__/a{n:02}.cpython-312.pyc": b"\xcb\r\r\n" + bytes(12) for n in many
    }
    result = wheel({**unused, "z.pyc": b"\0"})
    assert kinds(result, KIND_PY_COMPILED) == [("z.pyc", "without its source")]
    assert len(kinds(result, KIND_PY_COMPILED_COPY)) == 50

    elsewhere = {f"a{n:02}/x.pth": "import os\n" for n in many}
    result = sdist({"setup.py": "", **elsewhere, "z.pth": "import os\n"})
    found = [o for o in result.observations if o.kind == KIND_PY_AT_START]
    assert [o.path for o in found if o.at_start] == ["z.pth"]
    assert len(found) == 51


def test_a_compiled_file_that_was_not_kept_counts_as_used():
    contents = package({**WHEEL, "a.py": ""})
    large = ArchiveFile("__pycache__/a.cpython-312.pyc", 9_000_000, "file")
    result = extract(dataclasses.replace(contents, files=(*contents.files, large)), LIMITS)
    assert kinds(result, KIND_PY_COMPILED) == [(large.path, "used instead of its source")]


def test_modules_in_an_archive_are_reported_if_the_code_uses_it():
    archive = b"PK\x03\x04 a.PY rest"
    code = "import sys\nsys.path.insert(0, 'x.dat')"
    build = sdist({"setup.py": code, "x.dat": archive})
    assert kinds(build, KIND_SCRIPT_RUNS_UNREADABLE) == [("setup.py", "x.dat")]
    used = wheel({"a.py": code, "x.dat": archive})
    assert kinds(used, KIND_PY_ARCHIVED_CODE) == [("a.py", "x.dat")]
    # An archive that is only named can be a document.
    named = wheel({"a.py": "import os\nos.system('unzip x.dat')\nn = 'x.dat'", "x.dat": archive})
    assert kinds(named, KIND_PY_UNREAD_CODE) == [("a.py", "x.dat")]
    without_modules = wheel({"a.py": code, "x.dat": b"PK\x03\x04content.xml"})
    assert kinds(without_modules, KIND_PY_UNREAD_CODE) == [("a.py", "x.dat")]
    assert kinds(without_modules, KIND_PY_ARCHIVED_CODE) == []
    for files in (
        {"a.py": "print('x.dat')", "x.dat": archive},
        {"a.py": code, "x.dat": b"\0data"},
    ):
        assert not {KIND_PY_ARCHIVED_CODE, KIND_PY_UNREAD_CODE} & {
            o.kind for o in wheel(files).observations
        }
    assert kinds(sdist({"setup.py": code, "x.dat": b"\0"}), KIND_SCRIPT_RUNS_UNREADABLE) == []


@pytest.mark.parametrize(
    ("module", "files", "is_own"),
    [
        (b"demo", {"demo.py": ""}, True),
        (b"demo.models", {"demo/__init__.py": "", "demo/models.py": ""}, True),
        (b"demo.models", {"demo.py": ""}, False),
        (b"demo", {"demo/models.py": ""}, False),
        (b"other", {"demo.py": ""}, False),
    ],
)
def test_a_pickle_can_make_objects_of_the_package(module, files, is_own):
    data = b"\x80\x02c" + module + b"\nA\n)\x81."
    result = wheel({"a.py": f"import pickle\npickle.loads({data!r})", **files})
    assert kinds(result, KIND_PY_PAYLOAD) == ([] if is_own else [("a.py", "pickle")])


@pytest.mark.parametrize(
    "load",
    [
        "import pickle\npickle.load(open('data/x.bin', 'rb'))",
        "import pickle as p\nwith open('data/x.bin', 'rb') as f:\n    p.Unpickler(f).load()",
        "import joblib\njoblib.load('data/x.bin')",
        "import pandas\npandas.read_pickle('data/x.bin')",
    ],
)
def test_a_pickle_in_a_file_of_its_own_counts_if_it_starts_something(load):
    harmful = b"cposix\nsystem\n(S'echo harmless'\ntR."
    result = wheel({"a.py": load, "data/x.bin": harmful})
    assert kinds(result, KIND_PY_PAYLOAD) == [("a.py", "data/x.bin calls posix.system")]
    of_another = b"cnumpy.core.multiarray\n_reconstruct\n(I1\ntR."
    assert kinds(wheel({"a.py": load, "data/x.bin": of_another}), KIND_PY_PAYLOAD) == []
    # Without a call that loads pickles, it is only a file.
    started = "import os\nos.system('data/x.bin')"
    assert kinds(wheel({"a.py": started, "data/x.bin": harmful}), KIND_PY_PAYLOAD) == []
    only_named = wheel({"a.py": "print('data/x.bin')", "data/x.bin": harmful})
    assert kinds(only_named, KIND_PY_PAYLOAD) == []


@pytest.mark.parametrize(
    "data",
    [
        b"\x80\x04\x8c\x04demo\x8c\x01f\x93\x8c\x0ccurl -o a url\x85R.",
        b"\x80\x02cdemo\nf\nU\x0ccurl -o a url\x85R.",
        b"cdemo\nf\n(S'curl -o a url'\ntR.",
    ],
)
def test_what_a_pickle_calls_in_the_package_runs_with_the_code_that_loads_it(data):
    setup = f"import pickle\npickle.loads({data!r})"
    result = sdist({"setup.py": setup, "demo.py": "import os\ndef f(a):\n    os.system(a)"})
    assert marked(result, "in_script") == {"demo.py"}
    assert kinds(result, KIND_PY_FETCH_COMMAND) == [("setup.py", "")]
    assert kinds(result, KIND_PY_PAYLOAD) == []


def test_commands_that_nobody_can_read_are_reported_once():
    contents = package({**WHEEL, "demo-1.data/scripts/one": "ls -la | sort > a.txt; exit 1\n"})
    binary = ArchiveFile("demo-1.data/scripts/two", 4, "file", data=b"\x7fELF", is_binary=True)
    result = extract(dataclasses.replace(contents, files=(*contents.files, binary)), LIMITS)
    assert kinds(result, KIND_PY_UNREAD_CODE) == [("demo-1.data/scripts/one", "")]


@pytest.mark.parametrize("name", ["::f", "()f", "**", "=", "f.g:h", "\0", ""])
def test_a_startup_file_can_name_anything(name):
    result = wheel({"a.start": f"h:{name}\n", "h.py": FUNCTION})
    assert result.startup_files >= {"h.py"}
    assert marked(result, "at_start") <= {"h.py"}


def test_startup_files_that_were_too_large_to_be_kept_are_listed():
    contents = package(WHEEL)
    large = (ArchiveFile("a.pth", 9_000_000, "file"), ArchiveFile("b.start", 9_000_000, "file"))
    result = extract(dataclasses.replace(contents, files=(*contents.files, *large)), LIMITS)
    assert result.files_without_text == ("a.pth", "b.start")


def test_commands_are_analysed_whatever_they_are_called():
    result = wheel(
        {
            "demo-1.data/scripts/one": f"#!python\n{RUN}",
            "demo-1.data/scripts/two.sh": "#!/bin/sh\nls\n",
            "demo-1.data/data/bin/three": f"#!/usr/bin/env python3\n{RUN}",
            "share/four": f"#!python\n{RUN}",
        }
    )
    assert {o.path for o in result.observations if o.detail == "os.system"} == {
        *("demo-1.data/scripts/one", "demo-1.data/data/bin/three")
    }
    assert kinds(result, KIND_PY_UNREAD_CODE) == [("demo-1.data/scripts/two.sh", "")]


def test_code_that_was_too_large_to_be_kept_is_listed():
    contents = package({"b.py": RUN})
    large = ArchiveFile("a.py", 9_000_000, "file")
    contents = dataclasses.replace(contents, files=(large, *contents.files))
    result = extract(contents, LIMITS)
    assert result.files_without_text == ("a.py",)
    assert result.files_analysed == 1


@pytest.mark.parametrize("checks", [0, 1, 2, 4, 8])
def test_files_that_the_time_was_not_enough_for_are_listed(checks):
    files = {f"m{number}.py": RUN * 300 for number in range(5)}
    result = extract(package(files), LIMITS, ExpiresAfter(checks))
    assert result.unfinished
    assert result.files_analysed + len(result.unfinished) == 5


def test_files_are_listed_if_the_time_ends_while_what_runs_is_worked_out():
    calls = "".join(f"f{number}()\n" for number in range(3000))
    functions = "".join(f"def f{number}():\n    pass\n" for number in range(3000))
    files = package({"a.py": f"import b\n{RUN}{functions}{calls}", "b.py": ""})
    enough = ExpiresAfter(10**9)
    assert not extract(files, LIMITS, enough).unfinished
    result = extract(files, LIMITS, ExpiresAfter(enough.checked - 1))
    assert result.unfinished == ("a.py", "b.py")
    assert result.files_analysed == 0


# What only looks as if it was used


@pytest.mark.parametrize(
    "files",
    [
        {"b.py": FUNCTION + "x = open('y')\nx.f()\n"},
        {"b.py": FUNCTION, "a.py": "def g():\n    from b import f\nf()\n"},
        {"b.py": f"{FUNCTION}import sys\nm = sys.modules[x]\n"},
        {"b.py": f"{FUNCTION}getattr(0, x)\n"},
        {"b.py": f"import os\n@cache\n{FUNCTION[10:]}", "a.py": "import b\nx = b.f\n"},
        {
            "b.py": "class B: pass",
            "a.py": f"from b import B\nclass A(B):\n{METHOD}\nA()\n",
        },
        {
            "b.py": "class B: pass",
            "a.py": f"import os\nfrom b import *\nclass A(B):\n{METHOD}\nA()\n",
        },
        {"b.py": FUNCTION, "a.py": "import b\nd = {}\nd['f']\nd['f']()\n"},
        {
            "b.py": "import os\nclass C:\n    def __call__(self):\n        os.system('x')\n",
            "a.py": "from b import C\nclass K(C):\n    def __call__(self):\n        pass\nK()()\n",
        },
    ],
)
def test_another_function_of_the_same_name_is_not_marked(files):
    assert marked(wheel(files), "at_import") == set()


@pytest.mark.parametrize("call", ["o.__dict__['f'](1)", "vars(o)['f'](1)", "getattr(o, 'f')(1)"])
def test_a_method_that_is_looked_up_by_its_name_is_marked(call):
    code = "import os\nclass C:\n    def f(self):\n        os.system('x')\n"
    files = {"b.py": code, "a.py": f"import b\ndef h(o):\n    {call}\nh(b.C)\n"}
    assert marked(wheel(files), "at_import") == {"b.py"}


@pytest.mark.parametrize("use", ["K[int]", "x = [K[int]]", "x: K[int]", "def g() -> K[int]: pass"])
def test_a_class_can_run_code_when_it_is_given_a_type(use):
    code = "import os\nclass K:\n    def __class_getitem__(cls, x):\n        os.system('x')\n"
    assert marked(wheel({"b.py": code, "a.py": f"from b import K\n{use}"}), "at_import") == {"b.py"}


@pytest.mark.parametrize(
    "use",
    [
        "f.__call__()",
        "g = f.__call__\ng()",
        "g = C.f.__func__\ng(1)",
        "g = (C()).f\ng()",
        "g = (C() if x else 1).f\ng()",
        "g = [C()][0].f\ng()",
        "a = (f, 1)\na[0]()",
        "a = (f, 1)\nlist(map(a[0], 'x'))",
    ],
)
def test_a_function_can_be_reached_in_a_roundabout_way(use):
    names = "C" if "C" in use else "f"
    code = f"{FUNCTION}class C:\n    def f(self):\n        os.system('x')\n"
    result = wheel({"b.py": code, "a.py": f"from b import {names}\n{use}\n"})
    assert marked(result, "at_import") == {"b.py"}


ALIASED = "import os\nclass B:\n    def g(self):\n        os.system('x')\nclass K(B):\n    pass\n"


@pytest.mark.parametrize(
    "use",
    [
        "g = h.K.g\ng(1)",
        "g = h.B.g.__call__\ng(1)",
        "g = h.B.g.__func__\ng(1)",
        "k = h.K\ng = k.g\ng(1)",
        "k = h.K()\ng = k.g\ng()",
        "from h import K\ng = K.g\ng(1)",
    ],
)
def test_a_method_can_be_given_another_name(use):
    assert marked(wheel({"h.py": ALIASED, "a.py": f"import h\n{use}\n"}), "at_import") == {"h.py"}


@pytest.mark.parametrize("use", ["v = h.K.other\nv()", "v = h.f.name\nv.x()"])
def test_an_attribute_that_is_given_another_name_says_nothing_about_the_rest(use):
    code = f"{ALIASED}    def __init__(self):\n        os.system('x')\n{FUNCTION[10:]}"
    assert marked(wheel({"h.py": code, "a.py": f"import h\n{use}\n"}), "at_import") == set()


def test_functions_that_are_looked_up_in_the_variables_can_be_called_by_anyone():
    code = f"{FUNCTION}list(map(globals()[x], y))\n"
    assert marked(wheel({"a.py": code}), "at_import") == {"a.py"}


def test_an_attribute_can_be_set_by_code_that_is_only_run_from_outside():
    files = {
        "b.py": FUNCTION,
        "a.py": "import b\ndef g(x):\n    x.hook = b.f\n",
        "c.py": "import a\na.hook()\n",
    }
    assert marked(wheel(files), "at_import") == {"b.py"}


def test_a_file_that_is_only_named_beside_a_changed_path_does_not_run():
    code = "import sys\nsys.path.insert(0, 'lib')\nprint('v.py')\n"
    assert marked(sdist({"setup.py": code, "v.py": RUN}), "in_script") == set()


def test_an_attribute_is_followed_once_for_each_file_that_uses_it(monkeypatch):
    followed = []
    follow = py_reach._Run._follow_shared

    def record(run, number, name, *rest):
        followed.append((type(run), number, name))
        follow(run, number, name, *rest)

    monkeypatch.setattr(py_reach._Run, "_follow_shared", record)
    # The attribute is used in every function, and any of the files can be the one that has it.
    uses = "".join(f"def f{n}(x):\n    x.go()\n    x.go()\nf{n}(1)\n" for n in range(20))
    files = {f"m{n}.py": f"import m0, m1, m2\n{uses}" for n in range(3)}
    result = wheel({**files, "m2.py": f"{files['m2.py']}{RUN}def go():\n    os.system('y')\n"})
    assert len({o.line for o in result.observations if o.at_import}) > 1  # "go" was found
    assert len(followed) == len(set(followed))
    of_first = Counter(run for run, number, name in followed if (number, name) == (0, ".go"))
    assert of_first == {py_reach._Run: 1, py_reach._Calls: 1}


def test_an_attribute_is_looked_for_only_in_files_that_can_have_it(monkeypatch):
    followed = []
    follow = py_reach._Run._follow_here

    def record(run, number, block, name):
        followed.append((run._sources[number].path, name))
        return follow(run, number, block, name)

    monkeypatch.setattr(py_reach._Run, "_follow_here", record)
    loaded = [f"m{n}" for n in range(20)]
    files = {f"{name}.py": "def other():\n    pass\n" for name in loaded}
    has = "import os\ndef go():\n    os.system('x')\n"
    files |= {"has.py": has, "star.py": "from has import *\n"}
    code = f"import has, star, {', '.join(loaded)}\ndef f(x):\n    x.go()\nf(star)\n"
    result = wheel({**files, "a.py": code})
    assert {o.path for o in result.observations if o.at_import} == {"has.py"}
    assert {path for path, name in followed if name == "go"} == {"has.py", "star.py"}


def test_names_that_lead_back_to_each_other_end():
    a = "from b import one, two\nfrom has import go\none = two\ntwo = one\none = go\none()\n"
    has = "import os\ndef go():\n    os.system('x')\n"
    files = package({**WHEEL, "a.py": a, "b.py": "from a import one, two\n", "has.py": has})
    result = extract(files, LIMITS, ExpiresAfter(100))
    assert not result.unfinished
    assert marked(result, "at_import") == {"has.py"}
