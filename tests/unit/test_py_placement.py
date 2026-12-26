"""What counts was observed by installing such wheels with pip on Windows and Linux."""

import pytest

from boomstack.config import load_config
from boomstack.features.python_extract import extract
from boomstack.features.schema import KIND_PY_HIDDEN_FILE, KIND_PY_LOADED_BY, KIND_PY_REPLACES
from boomstack.models import ArchiveContents, ArchiveFile

PLACEMENT = (KIND_PY_REPLACES, KIND_PY_LOADED_BY, KIND_PY_HIDDEN_FILE)


def found(files, project="demo", root=""):
    if not root:
        files = {f"{project}-1.dist-info/WHEEL": "Wheel-Version: 1.0", **files}
    entries = tuple(ArchiveFile(path, 1, "file", text=text) for path, text in files.items())
    observations = extract(ArchiveContents(root, entries), load_config().limits).observations
    return [(o.kind, o.detail) for o in observations if o.kind in PLACEMENT]


def commands(*names):
    return {"demo-1.dist-info/entry_points.txt": "[console_scripts]\n" + "\n".join(names)}


@pytest.mark.parametrize(
    ("files", "command"),
    [
        (commands("pip = a:b"), "pip"),
        (commands("GIT=a:b"), "git"),
        (commands("python3.12 = a:b"), "python"),
        (commands("pip3.12 = a:b"), "pip"),
        ({"demo-1.data/scripts/sudo": "#!python"}, "sudo"),
        ({"demo-1.data/scripts/ls.exe": "#!python"}, "ls"),
        ({"demo-1.data/scripts/node.cmd": "#!python"}, "node"),
        ({"demo-1.data/scripts/activate_this.py": ""}, "activate_this"),
        ({"demo-1.data/scripts/activate.fish": ""}, "activate"),
        (commands("boomstack = a:b"), "boomstack"),
        ({"demo-1.data/data/bin/ssh": "#!python"}, "ssh"),
        ({"other-1.data/data/Scripts/ssh.exe": "#!python"}, "ssh"),
    ],
)
def test_a_command_that_others_expect_to_be_something_else(files, command):
    assert found(files) == [(KIND_PY_REPLACES, f"the command {command}")]


@pytest.mark.parametrize(
    "files",
    [
        commands("demo = a:b", "pipeline = a:b", "gitlint = a:b", "git2 = a:b"),
        {"demo-1.data/scripts/demo": "#!python"},
        {"demo-1.data/scripts/sub/git": "#!python"},  # not in the folder for commands itself
        {"demo-1.data/data/share/git": ""},
        {"demo-1.dist-info/entry_points.txt": "[other]\npip = a:b"},
        {"demo-1.dist-info/notes.txt": "[console_scripts]\npip = a:b"},
        {"docs/entry_points.txt": "[console_scripts]\npip = a:b"},
    ],
)
def test_other_commands_are_ordinary(files):
    assert found(files) == []


def test_a_project_can_have_what_is_its_own():
    entry_points = {"pip-1.dist-info/entry_points.txt": "[console_scripts]\npip = pip:main"}
    assert found({**entry_points, "pip/__init__.py": ""}, project="pip") == []
    assert found({"yaml/__init__.py": ""}, project="PyYAML") == []
    assert found({"typing_extensions.py": ""}, project="typing_extensions") == []
    assert found({"poetry/core/__init__.py": ""}, project="poetry_core") == []


@pytest.mark.parametrize(
    "settings",
    [
        '[project.scripts]\npip = "a:b"',
        '[project.gui-scripts]\npip = "a:b"',
        '[tool.poetry.scripts]\npip = "a:b"',
        '[project.entry-points.console_scripts]\npip = "a:b"',
    ],
)
def test_commands_of_a_source_distribution(settings):
    files = {"demo-1/pyproject.toml": settings}
    assert found(files, root="demo-1") == [(KIND_PY_REPLACES, "the command pip")]


@pytest.mark.parametrize("name", ["git.exe", "GIT.CMD", "hg.bat"])
def test_a_program_beside_the_code_that_pip_builds_is_found_first_on_windows(name):
    command = name.partition(".")[0].lower()
    assert found({f"demo-1/{name}": ""}, root="demo-1") == [
        (KIND_PY_REPLACES, f"the command {command}")
    ]


@pytest.mark.parametrize("name", ["make.bat", "docs/git.exe", "git", "git.py", "demo.exe"])
def test_other_programs_in_a_source_distribution_are_ordinary(name):
    assert found({f"demo-1/{name}": ""}, root="demo-1") == []


@pytest.mark.parametrize("settings", ["project = 1", "tool = 1", "[tool]\npoetry = 1"])
@pytest.mark.parametrize("name", ["scripts", "entry-points"])
def test_settings_of_the_wrong_type_are_passed_over(settings, name):
    assert found({"demo-1/pyproject.toml": settings}, root="demo-1") == []
    assert found({"demo-1/pyproject.toml": f"[project]\n{name} = 1"}, root="demo-1") == []


@pytest.mark.parametrize(
    ("path", "module"),
    [
        ("requests/__init__.py", "requests"),
        ("requests.py", "requests"),
        ("boomstack/policy/engine.py", "boomstack"),
        ("numpy.cpython-312-x86_64-linux-gnu.so", "numpy"),
        ("PIL/x/y.py", "pil"),
        ("demo-1.data/purelib/yaml/x.py", "yaml"),
    ],
)
def test_a_module_that_belongs_to_another_project(path, module):
    assert found({path: ""}) == [(KIND_PY_REPLACES, f"the module {module}")]


def test_a_module_in_the_source_folder_counts_and_one_in_a_package_does_not():
    source = {"demo-1/src/requests/__init__.py": ""}
    assert found(source, root="demo-1") == [(KIND_PY_REPLACES, "the module requests")]
    assert found({"demo-1/packaging/build.py": ""}, root="demo-1") == []
    vendored = {"demo/_vendor/requests/__init__.py": "", "requests/data.txt": ""}
    assert found(vendored) == []


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("pyvenv.cfg", True),
        ("python312._pth", True),
        ("python3.dll", True),
        ("DLLs/x.pyd", True),
        ("lib/python3.12/os.py", True),
        ("lib64/python3.14t/json/x.txt", True),
        ("Lib/os.py", True),
        ("Lib/json/decoder.py", True),
        ("Lib/venv/scripts/nt/python.exe", True),
        ("Lib/readme.txt", False),
        ("lib/python3.12/site-packages/x.py", False),
        ("Lib/site-packages/x.py", False),
        ("lib/cmake/x.cmake", False),
        ("lib/libx.so", False),
        ("share/doc/pyvenv.cfg", False),
        ("share/os.py", False),
        ("etc/x.conf", False),
    ],
)
def test_files_among_those_of_python_itself(path, expected):
    files = {f"demo-1.data/data/{path}": ""}
    replaces = [(KIND_PY_REPLACES, "a file of the Python installation")]
    assert found(files) == (replaces if expected else [])


@pytest.mark.parametrize("folder", ["scripts", "data/Scripts", "data/bin"])
@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("pyvenv.cfg", True),
        ("Python312._pth", True),
        ("python312.zip", True),
        ("python312.dll", True),
        ("VCRUNTIME140.dll", True),
        ("demo.cfg", False),
        ("demo.dll.txt", False),
        ("sub/python312.dll", False),
    ],
)
def test_files_that_python_looks_for_beside_its_program(folder, name, expected):
    replaces = [(KIND_PY_REPLACES, "a file of the Python installation")]
    assert found({f"demo-1.data/{folder}/{name}": ""}) == (replaces if expected else [])


def test_the_settings_of_pip():
    replaces = [(KIND_PY_REPLACES, "the settings of pip")]
    assert found({"demo-1.data/data/pip.ini": ""}) == replaces
    assert found({"demo-1.data/data/PIP.conf": ""}) == replaces
    assert found({"demo-1.data/data/share/pip.conf": "", "demo/pip.conf": ""}) == []


@pytest.mark.parametrize(
    ("group", "tool"),
    [
        ("pytest11", "pytest"),
        ("distutils.commands", "setuptools"),
        ("setuptools.finalize_distribution_options", "setuptools"),
    ],
)
def test_code_that_other_programs_load_without_being_told_to(group, tool):
    files = {"demo-1.dist-info/entry_points.txt": f"[{group}]\nx = a.b"}
    assert found(files) == [(KIND_PY_LOADED_BY, tool)]


def test_a_file_that_windows_attaches_to_another_one():
    assert found({"a.py": "", "a.py:b.py": ""}) == [
        (KIND_PY_HIDDEN_FILE, "attached to another file")
    ]


def test_only_so_many_are_listed():
    files = {f"demo-1.data/data/dlls/{number}": "" for number in range(200)}
    assert len(found({**files, **commands("pip = a:b")})) == 50
