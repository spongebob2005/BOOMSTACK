"""Files that Python code names and runs. The code in here is only ever read."""

import pytest

from boomstack.features.py_ast import analyse_python
from boomstack.features.schema import Capability

HERE = "import os\nhere = os.path.dirname(os.path.abspath(__file__))\n"


def analyse(source):
    result = analyse_python("setup.py", source.encode())
    assert result.method == "ast"
    return result


def runs(source):
    return [(run.function, run.path) for run in analyse(source).file_runs]


@pytest.mark.parametrize(
    "source",
    [
        "exec(open('d/v.py').read())",
        "exec((open('d/v.py')).read(), {})",
        "exec(compile(open('d/v.py').read(), 'd/v.py', 'exec'))",
        "exec(compile(open('d/v.py', 'rb').read(), filename='x', mode='exec'), ns)",
        "import io\nexec(io.open('d/v.py', encoding='utf8').read())",
        "path = 'd/v.py'\nexec(open(path).read())",
        "f = open('d/v.py')\nexec(f.read())",
        "code = open('d/v.py').read()\nexec(code)",
        "with open('d/v.py') as f:\n    exec(f.read())",
        "with open('a') as f:\n    f.read()\nwith open('d/v.py') as f:\n    exec(f.read(), v)",
        "with open('d/v.py') as f:\n    code = compile(f.read(), 'v', 'exec')\nexec(code)",
        HERE + "exec(open(os.path.join(here, 'd', 'v.py')).read())",
        HERE + "exec(open(here + '/d/v.py').read())",
        HERE + "exec(open(f'{here}/d/v.py').read())",
        "from pathlib import Path\nexec(Path('d/v.py').read_text())",
        HERE + "with open(os.path.join(here, 'd', 'v.py')) as f:\n    exec(f.read(), about)",
        HERE + "path = os.path.join(here, 'd/v.py')\nexec(open(path).read(), globals())",
        "from os.path import dirname, join\nexec(open(join(dirname(__file__), 'd/v.py')).read())",
        "from pathlib import Path\nexec((Path(__file__).parent / 'd' / 'v.py').read_text())",
        "from pathlib import Path\nexec(Path(__file__).resolve().parent.joinpath('d', 'v.py')"
        ".read_bytes())",
        "from pathlib import Path\nexec((Path.cwd() / 'd/v.py').open().read())",
        "from pathlib import Path\npath = Path('d/v.py')\nexec(path.open().read())",
        "from pathlib import Path\n"
        "exec(((Path(__file__).parent / 'x').parent / 'd/v.py').read_text())",
        "from pathlib import Path\nexec(Path('d/v.py').resolve(True).read_text())",
        "exec((open('d/v.py').read()))",
        "def read(): pass\nexec(open('d/v.py').read())",
        "with open('a') as f:\n    with open('d/v.py') as f:\n        exec(f.read())",
        "from os.path import realpath\nexec(open(realpath('d/v.py', strict=True)).read())",
        HERE + "exec(open(os.path.join(os.path.dirname(here + '/x'), 'd/v.py')).read())",
        HERE
        + "exec(open(os.path.join(os.path.dirname(os.path.join(here, 'x')), 'd/v.py')).read())",
    ],
)
def test_a_file_that_is_run_is_known_by_its_path(source):
    found = runs(source)
    assert {path for _, path in found} == {"d/v.py"}
    assert {function for function, _ in found} <= {"builtins.exec", "builtins.compile"}
    assert Capability.DYNAMIC_CODE not in {o.capability for o in analyse(source).observations}


@pytest.mark.parametrize(
    "source",
    [
        "exec(x)",
        "exec(open(x).read())",
        "exec(open(0).read())",
        "exec(open(find('v.py')).read())",
        "exec(open(find('d', 'v.py')).read())",
        "exec(open(x.joinpath('d', 'v.py')).read())",
        "exec(open('v.py' for x in y).read())",
        "exec(find('v.py').read())",
        "exec('v.py'.read())",
        "from pathlib import Path\nexec(Path('v.py').find().read())",
        "f = open if y else x\nexec(f('v.py').read())",
        "exec((open if y else x)('v.py').read())",
        "exec((open if y else print)('v.py').read())",
        "exec(find(open('v.py').read()))",
        "exec(open('/etc/v.py').read())",
        HERE + "exec(open(here + x).read())",
        HERE + "exec(open(os.path.join(x + '/a', 'v.py')).read())",
        HERE + "exec(open(os.path.join(os.path.dirname(os.path.join(here, x if y else z)), 'v.py'))"
        ".read())",
        "from pathlib import Path\nexec(((Path(__file__) / '/etc/x').parent / 'v.py').read_text())",
        "from pathlib import Path\nexec(((Path(__file__) / x / 'y').parent / 'v.py').read_text())",
        "import os\nexec(open(os.path.join(os.path.dirname(os.path.join(__file__, x + '/y')), "
        "'v.py')).read())",
        HERE + "exec(open(here + 'x/v.py').read())",
        HERE + "exec(open(f'{here}x/v.py').read())",
        HERE + "exec(open(f'{here}/{{v}}.py').read())",
        HERE + "exec(open(f'{here}/d\\x2fv.py').read())",
        HERE + "exec(open(os.path.join(here, '/etc/v.py')).read())",
        HERE + "exec(open(os.path.join(os.path.dirname(here + '/' + x), 'v.py')).read())",
        HERE
        + "exec(open(os.path.join(os.path.dirname(os.path.join(here, '/etc/x')), 'v.py')).read())",
        HERE
        + "exec(open(os.path.join(os.path.dirname(os.path.join(here, f'{x}')), 'v.py')).read())",
        "exec(open('C:/v.py').read())",
        "exec(open('~/v.py').read())",
        "exec(open(os.path.join(x, 'v.py')).read())",  # x can be any folder
        "exec(open(os.path.join(os.environ['HOME'], 'v.py')).read())",
        "exec(open('v.py').read() + x)",
        "exec(open('v.py').read(5))",
        "exec(open(*'v.py').read())",
        "exec(open('v.py').readline())",
        "from x import open\nexec(open('v.py').read())",
        "def open(x): return y\nexec(open('v.py').read())",
        "open = x\nexec(open('v.py').read())",
        "import io\nio.open = x\nexec(io.open('v.py').read())",
        "def compile(*a): return y\nexec(compile(open('v.py').read(), 'v', 'exec'))",
        "class Path(str):\n    read_text = x\nexec(Path('v.py').read_text())",
        "from pathlib import Path\nPath.read_text = x\nexec(Path('v.py').read_text())",
        "from x import dirname, join\nexec(open(join(dirname(__file__), 'v.py')).read())",
        "import x as os\nexec(open(os.path.join(os.getcwd(), 'v.py')).read())",
        "globals().update(x)\npath = 'v.py'\nexec(open(path).read())",
        "globals().update(x)\nexec(open('v.py').read())",
        "globals().update(x)\nf = io.open('v.py')\nexec(f.read())",
        "f = open('v.py')\nfrom x import f\nexec(f.read())",
        "def dirname(x): return y\nexec(open(join(dirname(__file__), 'v.py')).read())",
        "path = 'v.py'\npath = x\nexec(open(path).read())",
        "path = 'v.py'\npath += x\nexec(open(path).read())",
        "f = open('v.py')\nf = x\nexec(f.read())",
        "with open('v.py') as f:\n    f = x\n    exec(f.read())",
        "with open('v.py') as f, x as f:\n    exec(f.read())",
        "for f in x:\n    exec(f.read())",
        "exec(open('" + "a/" * 2100 + "v.py').read())",
    ],
)
def test_anything_else_is_reported_as_code_that_cannot_be_read(source):
    result = analyse(source)
    assert "builtins.exec" not in {run.function for run in result.file_runs}
    assert Capability.DYNAMIC_CODE in {o.capability for o in result.observations}


def test_a_file_that_was_not_followed_is_reported():
    result = analyse("a = 1\nexec(open('v.py').read())")
    assert result.open_blocks == frozenset()
    result.leave_unread(*result.file_runs)
    found = result.observations[-1]
    assert (found.detail, found.line) == ("builtins.exec", 2)
    assert (found.capability, found.excerpt) == (
        Capability.DYNAMIC_CODE,
        "exec(open('v.py').read())",
    )
    assert result.open_blocks == {0}


@pytest.mark.parametrize(
    ("source", "path"),
    [
        ("import runpy\nrunpy.run_path('d/v.txt')", "d/v.txt"),
        ("execfile('v.txt')", "v.txt"),
        ("import subprocess, sys\nsubprocess.run([sys.executable, 'v.txt'])", "v.txt"),
        ("import os\nos.system('python d/v.txt')", "python d/v.txt"),
        ("import os\nos.system('python %s/v.txt' % x)", "/v.txt"),
        ("import os\nos.system('%sv.txt' % x)", "v.txt"),
        ("import runpy\nrunpy.run_path('d/v%de.txt')", "d/v%de.txt"),
        ("import imp\nimp.load_source('v', 'd/v.txt')", "d/v.txt"),
        ("import sys\nsys.path.insert(0, 'lib.zip')", "lib.zip"),
        ("import os, sys\nsys.path.append(os.path.join(x, 'a', 'lib.zip'))", "a/lib.zip"),
        ("import sys\nsys.path.append(str(x / 'a' / 'lib.zip'))", "a/lib.zip"),
        ("import importlib.util as u\nu.spec_from_file_location('v', 'd/v.txt')", "d/v.txt"),
        (
            "from importlib.machinery import SourceFileLoader as S\nS('v', 'v.txt').load_module()",
            "v.txt",
        ),
    ],
)
def test_names_of_files_are_kept_if_the_code_can_run_them(source, path):
    assert path in analyse(source).named_files


def test_names_of_files_are_kept_without_a_tree():
    source = b"import sys\nsys.path.append('lib.zip')\nopen(\"\")"
    assert analyse_python("a.py", source, use_tree=False).named_files == {"lib.zip"}


@pytest.mark.parametrize(
    ("text", "names"),
    [("a\\nb", {"a", "b"}), ("", set()), ("<a>", {"a"}), ("a b", {"a b", "a", "b"})],
)
def test_only_text_that_can_name_a_file_is_kept(text, names):
    assert analyse(f"exec(x)\nimport os\nos.system('{text}')").named_files == names


def test_only_the_end_of_a_very_long_text_is_kept():
    names = analyse("import os\nos.system('" + "a" * 5000 + " d/v.txt')").named_files
    assert {name[-8:] for name in names} >= {" d/v.txt", "d/v.txt"}
    assert all(len(name) < 5000 for name in names)


def test_a_folder_that_is_put_together_from_very_many_parts_is_reported():
    folder = "here" + " + '/a'" * 300
    source = f"{HERE}exec(open(os.path.join(os.path.dirname({folder}), 'v.py')).read())"
    assert Capability.DYNAMIC_CODE in {o.capability for o in analyse(source).observations}


def test_an_expression_that_is_nested_very_deeply_is_reported():
    source = "exec(" + "(" * 300 + "open('v.py').read()" + ")" * 300 + ")"
    assert Capability.DYNAMIC_CODE in {o.capability for o in analyse(source).observations}


def test_names_of_files_are_not_kept_without_need():
    assert analyse("open('d/v.txt').read()").named_files == frozenset()


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("import sys\nsys.path.insert(0, 'x')", True),
        ("import sys\nsys.path += ['x']", True),
        ("from sys import path", True),
        ("import site\nsite.addsitedir('x')", True),
        ("__path__ = ['x']", True),
        ("import sys\nprint(sys.path)", False),
        ("import os\nos.path.join('a')", False),
    ],
)
def test_changes_to_where_modules_come_from_are_noticed(source, expected):
    assert analyse(source).changes_path is expected
