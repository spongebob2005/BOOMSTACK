"""What the commands that Python code starts are made of. The code in here is only ever read."""

import time

import pytest

from boomstack.deadline import Deadline
from boomstack.features.py_ast import analyse_python
from boomstack.features.schema import KIND_PY_FETCH_COMMAND, KIND_PY_HIDDEN_NAME

START = """import os, pathlib, shlex, subprocess, sys
here = os.path.dirname(os.path.abspath(__file__))
HERE = pathlib.Path(__file__).parent
"""


def analyse(code, **kwargs):
    result = analyse_python("setup.py", (START + code).encode(), **kwargs)
    assert result.method == "ast"
    return result


def rows(result):
    return {tool: {row + 1 for row in found} for tool, found in result.build_tools.items()}


def lines(result, kind):
    return {o.line - START.count("\n") for o in result.observations if o.kind == kind}


@pytest.mark.parametrize(
    "code",
    [
        "subprocess.run(['sh', 'd/x'])",
        "subprocess.run(('sh', '-e', '-u', 'd/x'))",
        "subprocess.run(args=['sh', 'd/x'], cwd='.')",
        "subprocess.run(['env', 'A=1', 'sh', 'd/x'])",
        "subprocess.run(['env', " + "'A=1', " * 100 + "'sh', 'd/x'])",
        "subprocess.run([find_shell(), 'sh', 'd/x'])",
        "subprocess.run(['sh', option('a'), 'd/x'])",
        "subprocess.run(['bash', '-o', 'pipefail', 'd/x'])",
        "subprocess.run(['sh', y, '-e', 'd/x'])",
        "subprocess.run(['sh', y, '-o', 'pipefail', 'd/x'])",
        "subprocess.run(['sh', names['a'], 'd/x'])",
        "subprocess.run(['/bin/BASH.exe', 'd/x'])",
        "subprocess.run(['perl', 'd/x'])",
        "subprocess.run(['sh', 'd/x'] if y else ['true'])",
        "subprocess.run(['sh'] + ['d/x'])",
        "subprocess.run(['sh', *['d/x']])",
        "subprocess.run(shlex.split('sh d/x'))",
        "subprocess.run('sh d/x'.split())",
        # A path that the code puts together.
        "subprocess.run(['sh', os.path.join(here, 'd', 'x')])",
        "subprocess.run(['sh', here + '/d/x'])",
        "subprocess.run(['sh', f'{here}/d/x'])",
        "subprocess.run(['sh', '{}/d/x'.format(here)])",
        "subprocess.run(['sh', '{a}/d/x'.format(a=here)])",
        "subprocess.run(['sh', '%s/d/x' % here])",
        "subprocess.run(['sh', '%s/d/%s' % (here, 'x')])",
        "subprocess.run(['sh', str(HERE / 'd' / 'x')])",
        "subprocess.run(['sh', HERE / 'd/x'])",
        # The same in one text.
        "os.system('sh d/x')",
        "os.system('sh ' + os.path.join(here, 'd', 'x'))",
        "os.system('sh ' + here + '/d/x')",
        "os.system('sh %s' % os.path.join(here, 'd', 'x'))",
        "os.system(f\"sh {os.path.join(here, 'd', 'x')}\")",
        "os.system(f'cd {here}\\nsh d/x')",
        "os.system(f'{here}' ' && sh d/x')",
        "os.system('sh {}'.format(os.path.join(here, 'd', 'x')))",
        "os.system('sh {a}'.format(a=os.path.join(here, 'd', 'x')))",
        "os.system(' '.join(['sh', os.path.join(here, 'd', 'x')]))",
        "os.system(f'{sys.argv} " + "a" * 20_000 + "; sh d/x')",
        "os.system('. d/x')",
        "os.system('sh < d/x')",
        # Something that has a name.
        "cmd = ['sh', 'd/x']\nsubprocess.run(cmd)",
        "cmd = ['sh', 'd/x']\ncmd.append('-v')\nsubprocess.run(cmd)",
        "cmd = ['sh']\ncmd.append('d/x')\nother = 1\nsubprocess.run(cmd)",
        "cmd = ['sh']\ncmd += ['d/x']\nsubprocess.run(cmd)",
        "cmd = [find()]\ncmd = ['sh', 'd/x']\nsubprocess.run(cmd)",
        "rest = [y, 'd/x']\nsubprocess.run(['sh', *rest])",
        "shell = ['sh', y]\nsubprocess.run(shell + ['d/x'])",
        "p = os.path.join(here, 'd', 'x')\nsubprocess.run(['sh', p])",
        "a = [y, 'sh', 'd/x']\nb = a\nc = b\nsubprocess.run(c)",
        "for cmd in ([y, 'a'], ['sh', 'd/x']):\n    subprocess.run(cmd)",
        "def make():\n    return [y, 'sh', 'd/x']\nsubprocess.run(make())",
        "class A:\n    def g(self):\n        return [y, 'sh', 'd/x']\n"
        "    def f(self):\n        subprocess.run(self.g())",
        "class A:\n    def f(self):\n        self.a = [y, 'sh', 'd/x']\n"
        "        os.execvp(y, self.a)",
        "class A:\n    def f(self):\n        self.a = [y, 'sh']\n        self.a.append('d/x')\n"
        "        subprocess.run(self.a)",
        "class A:\n    def f(self):\n        self.a = [y, 'sh']\n        self.a += ['d/x']\n"
        "        subprocess.run(self.a)",
        # Several of these together.
        "cmd = ['sh']\ncmd.append('d/x')\nsubprocess.run(cmd + y)",
        "cmd = ['sh']\ncmd += []\nsubprocess.run([*cmd, 'd/x'])",
        "cmd = ['env', 'A=1']\ncmd += ['sh']\nsubprocess.run([*cmd, *'d/x'.split()])",
        "cmd = []\ncmd.append('d/x')\nsubprocess.run(['sh', '-e'] + cmd)",
        "subprocess.run(['sh'] + shlex.split('-e d/x'))",
        "subprocess.run([*shlex.split('env sh -e'), y, 'd/x'])",
        "subprocess.run([*'env sh'.split(), *shlex.split('d/x')])",
        "a = '{a}{b}'.format(a='d', b='/x')\nos.system('env A=1 sh ' + a)",
        "subprocess.run(['sh', str(pathlib.PurePosixPath('d') / 'x')])",
        # Functions that take the words one by one.
        "os.execlp('sh', 'sh', 'd/x')",
        "os.execvp('sh', ['sh', 'd/x'])",
        "os.spawnlp(os.P_WAIT, 'sh', 'sh', 'd/x')",
        "from setuptools import Command\nclass A(Command):\n    def run(self):\n"
        "        self.spawn(['sh', 'd/x'])",
    ],
)
def test_a_script_that_a_shell_is_given_is_found(code):
    paths = {path.lstrip("./") for path in analyse(code).shell_scripts}
    assert "d/x" in paths


@pytest.mark.parametrize(
    "code",
    [
        "print(['sh', 'd/x'])\nos.system('ls')",
        "subprocess.run(['cat', 'd/x'])",
        "subprocess.run(['ls', 'sh/d/x'])",
        "cmd = ['sh', 'd/x']\nsubprocess.run(['ls'])",
        "os.system('ls d/x')",
        "os.system('cat -n ' + y + ' d/x')",
        "os.getenv('sh d/x')",
        "subprocess.run()",
        "subprocess.run(*x, **y)",
    ],
)
def test_other_files_are_not_taken_for_scripts(code):
    result = analyse(code)
    assert result.shell_scripts == result.started_files == frozenset()


def test_only_the_first_file_that_a_shell_is_given_is_its_script():
    assert analyse("subprocess.run(['sh', y, 'a', 'd/x'])").shell_scripts == {"./a"}


def test_the_path_of_a_script_can_have_a_space():
    assert "my d/x" in analyse("subprocess.run(['sh', 'my d/x'])").shell_scripts


@pytest.mark.parametrize(
    "code",
    [
        "os.system('./d/x')",
        "os.system('cd a; ./d/x -v')",
        "subprocess.run(['./d/x', '-v'])",
        "subprocess.run([f'{here}/d/x'])",
        "subprocess.run([os.path.join(here, 'd', 'x')])",
        "cmd = ['./d/x', y]\nsubprocess.run(cmd)",
        "subprocess.run(['cmd', '/c', './d/x -v'])",
    ],
)
def test_a_file_that_is_started_by_its_path_is_found(code):
    assert {path.lstrip("./") for path in analyse(code).started_files} == {"d/x"}


@pytest.mark.parametrize(
    "code",
    [
        "subprocess.run(['cat', './d/x'])",
        "rest = ['./d/x', y]\nsubprocess.run(['cat', *rest])",
        "os.system('cat ./d/x')",
        "a = os.path.join(here, 'a')\nb = os.path.join(here, 'd', 'x')\nsubprocess.run([y, a, b])",
    ],
)
def test_a_file_that_a_program_is_given_does_not_start(code):
    assert analyse(code).started_files == frozenset()


def test_a_tool_counts_on_every_line_that_starts_it():
    code = "def f():\n    subprocess.run(cmd)\ncmd = [y, 'make']\nsubprocess.run(cmd)\n"
    assert rows(analyse(code)) == {"make": {5, 7}}


def test_a_command_inside_another_one_counts_on_its_own_line():
    code = "os.system('make ' +\n  str(os.system('cmake .')))\n"
    assert rows(analyse(code)) == {"make": {4}, "cmake": {5}}


def test_a_command_that_gets_something_can_have_a_name():
    code = "cmd = [sys.executable, '-m', 'pip', 'install', 'demo2']\nsubprocess.run(cmd)"
    assert lines(analyse(code), KIND_PY_FETCH_COMMAND) == {2}


def test_names_that_stand_for_each_other_come_to_an_end():
    code = "a = [b, 'sh', 'd/x']\nb = [a, 'make']\nsubprocess.run(a)"
    result = analyse(code)
    assert rows(result) == {"make": {6}}
    assert "d/x" in result.shell_scripts


# Hostile input


def test_a_long_text_in_very_many_commands_is_reported():
    code = f"a = '{'b' * 50_000}'\n" + "subprocess.run([a, y])\n" * 500
    assert lines(analyse(code), KIND_PY_HIDDEN_NAME)


@pytest.mark.parametrize(
    "code",
    [
        "cmd = [y, 'a']\n" * 4000 + "subprocess.run(cmd)\n" * 4000,
        "cmd = [y, " + "'a', " * 40_000 + "]\n" + "subprocess.run([*cmd, y])\n" * 2000,
        "subprocess.run([" + "'a', " * 60_000 + "])",
        "subprocess.run(" + "y + " * 700 + "'')\n",
        "subprocess.run(" + "['a'] + " * 700 + "[y])\n",
        "os.system(f'" + "{y} a " * 20_000 + "')",
        "os.system(" + "g(" * 90 + "'a', y" + ")" * 90 + ")\n" * 1,
        ("os.system(" * 90 + "f'{y} a'" + ")" * 90 + "\n") * 300,
        "os.system('" + "{} a " * 40_000 + "'.format(" + "y, " * 40_000 + "))",
        "cmd = [y]\n" + "cmd.append('a')\n" * 20_000 + "subprocess.run(cmd)\n" * 100,
        "os.system('" + "sh -o " * 60_000 + "')",
        "os.system('" + "a/" * 100_000 + "make')",
        "os.system('" + "; ./" * 60_000 + "')",
    ],
    ids=[
        *("bindings", "list by name", "list", "sum", "sum of lists", "template", "nested"),
        *("nested commands", "format", "append", "options", "path", "starts"),
    ],
)
def test_hostile_commands_are_read_in_little_time(code):
    start = time.perf_counter()
    analyse(code, deadline=Deadline(60))
    assert time.perf_counter() - start < 20  # a few seconds; minutes if quadratic
