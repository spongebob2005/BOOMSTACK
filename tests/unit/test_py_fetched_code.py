"""Code that comes over the network and is run, on whichever lines that happens."""

import time

import pytest

from boomstack.deadline import Deadline
from boomstack.features.py_ast import analyse_python
from boomstack.features.schema import (
    KIND_PY_FETCH_COMMAND,
    KIND_PY_REMOTE_CODE,
    KIND_PY_STARTUP_NAME,
)

OPEN = "import urllib.request\nd = urllib.request.urlopen('u').read()\n"
GET = "import requests\nr = requests.get('u')\n"
SOCKET = "import socket\ns = socket.socket()\ns.connect(('a', 1))\n"


def lines(source, kind=KIND_PY_REMOTE_CODE):
    result = analyse_python("demo.py", source.encode())
    assert result.method == "ast"
    return {o.line for o in result.observations if o.kind == kind}


def last_line(source):
    return source.rstrip("\n").count("\n") + 1


@pytest.mark.parametrize(
    "source",
    [
        f"{OPEN}exec(d)",
        f"{OPEN}eval(d.decode())",
        f"{OPEN}D = {{}}\nD['a'] = d\nexec(D['a'])",
        f"{OPEN}class A: pass\nA.x = d\nexec(A.x)",
        f"{OPEN}import timeit\ntimeit.timeit(d, number=1)",
        f"{OPEN}exec(compile(d, 'x', 'exec'))",
        f"{OPEN}x = compile(d, 'x', 'exec')",
        f"{OPEN}x = compile(d, filename='x', mode='exec')",
        f"{OPEN}x = f'{{d}}'\nexec(x)",
        f"{OPEN}import zlib\nx = zlib.decompress(d)\nexec(x)",
        f"{OPEN}x = decrypt(d)\nexec(x)",
        f"{OPEN}x = decrypt(1, 2, 3, 4, d)\nexec(x)",
        f"{OPEN}exec(d{' + b' * 100})",
        f"{OPEN}exec({'b + ' * 100}d)",
        "from lib import net\nd = net.urlopen('u').read()\nexec(d)",
        f"{GET}exec(r.text)",
        f"{GET}exec(r.json()['a'][0])",
        f"{GET}x = str(r.content, 'utf8')\nexec(x)",
        f"{GET}x = 'a = 1;' + r.text\nexec(x)",
        f"{GET}import base64\nx = base64.b64decode(r.text)\nexec(x)",
        "import urllib.request\nwith urllib.request.urlopen('u') as r:\n    exec(r.read())",
        "import urllib.request\nfor x in urllib.request.urlopen('u'):\n    exec(x)",
        "import urllib.request\nif d := urllib.request.urlopen('u').read():\n    exec(d)",
        "import urllib.request\nd = getattr(urllib.request, 'urlopen')('u').read()\nexec(d)",
        "d = __import__('urllib.request').request.urlopen('u').read()\nexec(d)",
        "from urllib.request import urlopen as o\nd = o('u')\nexec(d.read())",
        "from six.moves import urllib\nd = urllib.request.urlopen('u').read()\nexec(d)",
        "from requests import get\nr = get('u')\nexec(r.text)",
        "from requests import *\nexec(get('u').text)",
        "import requests\ns = requests.Session()\nr = s.get('u')\nexec(r.text)",
        "import requests\ndef g(u):\n    return requests.get(u).text\nexec(g('u'))",
        "import requests\ndef g(u):\n    yield requests.get(u).text\nfor x in g('u'):\n    exec(x)",
        "import requests\ng = lambda u: requests.get(u).text\nexec(g('u'))",
        (
            "import requests\ndef g(u):\n    def h():\n        return 1\n"
            "    return requests.get(u).text\nexec(g('u'))"
        ),
        (
            "import requests\nclass A:\n    def g(self, u):\n        x = requests.get(u)\n"
            "        return x.text\n    def r(self):\n        exec(self.g('u'))"
        ),
        (
            "import http.client\nc = http.client.HTTPSConnection('h')\nc.request('GET', '/')\n"
            "r = c.getresponse()\nexec(r.read())"
        ),
        "import dns.resolver\nr = dns.resolver.resolve('x', 'TXT')\nexec(str(r[0]))",
        f"{SOCKET}d = s.recv(100)\nexec(d)",
        f"{SOCKET}b = b''\nb += s.recv(100)\nexec(b)",
        # Commands from the network.
        f"{SOCKET}import os\nwhile 1:\n    d = s.recv(100)\n    os.system(d.decode())",
        f"{SOCKET}import subprocess\nd = s.recv(9).decode()\nsubprocess.Popen(d, shell=True)",
        f"{GET}import subprocess, sys\nsubprocess.run([sys.executable, '-c', r.text])",
        f"{GET}import subprocess\nsubprocess.run(['powershell', '-enc', r.text])",
        f"{GET}import subprocess\nsubprocess.run([r.text, '-v'])",
        f"{GET}import subprocess\nsubprocess.run(['sh'], input=r.content)",
        f"{GET}import subprocess\nsubprocess.run(args=r.text.strip(), shell=True)",
        f"{GET}from subprocess import run\nrun(r.text, shell=True)",
        f"{GET}from subprocess import call as c\nc(r.text, shell=True)",
        f"{GET}from subprocess import *\nrun(r.text, shell=True)",
        f"{GET}import subprocess\nf = subprocess.run\nf(r.text, shell=True)",
        # A helper for texts gives what it is given, and its name can stand for something else.
        f"{GET}from requests.compat import unquote\nexec(unquote(r.text))",
        f"{GET}exec(r.quote)",
        "import requests\nrequests.quote = requests.get\nexec(requests.quote('u').text)",
        "from requests import get as quote\nexec(quote('u').text)",
    ],
)
def test_code_from_the_network_is_found_where_it_runs(source):
    assert lines(source) == {last_line(source)}


@pytest.mark.parametrize(
    "source",
    [
        f"{OPEN}x = open('a').read()\nexec(x)",
        f"{OPEN}open('a', 'w').write(d)\nexec('a = 1')",
        f"{GET}def f(text):\n    exec(text)",  # what a function is given is not followed
        f"{OPEN}def f():\n    return\nreturn d\nexec(f())",
        f"{OPEN}x = {{}}\nx[0] += d\ny[0].a += d\nexec('a = 1')",
        # Nothing has come over the network yet.
        "import requests\nx = requests.get\nexec(x.__doc__)",
        f"{SOCKET}x = str(s.getsockname())\nexec(x)",
        "from re import compile\nimport requests\ncompile(requests.get('u').text)",
        # A program is given a number, a version or a path that has to do with the network.
        (
            "import socket, subprocess\ns = socket.socket()\ns.bind(('', 0))\n"
            "p = s.getsockname()[1]\nsubprocess.Popen(['x', '--port', str(p)])"
        ),
        f"{GET}import subprocess\nsubprocess.run(['git', 'tag', r.json()['v']])",
        f"{GET}import subprocess\nx = unpack(r.content)\nsubprocess.run([x, '--version'])",
        f"{GET}import webbrowser\nwebbrowser.open(r.json()['v'])",
        # A library for the network also has helpers that reach nobody.
        (
            "import subprocess\nfrom botocore.compat import compat_shell_split\n"
            "subprocess.run(compat_shell_split(command))"
        ),
        (
            "import subprocess\nfrom requests.compat import quote\n"
            "subprocess.run('git log ' + quote(name), shell=True)"
        ),
        f"{GET}import subprocess\nsubprocess.run()\nexec()",
        # Names are not told apart by function, so what a class is made from says too little.
        (
            "import requests, subprocess\nclass S(requests.Session): pass\n"
            "def f():\n    out = S().get('u')\n    return out.text\n"
            "def g(out):\n    subprocess.run([out, 'get'])"
        ),
    ],
)
def test_other_uses_of_the_network_are_not_taken_for_it(source):
    assert lines(source) == set()


def test_the_run_is_reported_beside_the_function_that_runs_it():
    result = analyse_python("demo.py", f"{OPEN}exec(d)".encode())
    kinds = {(o.kind, o.detail) for o in result.observations if o.line == 3}
    assert {(KIND_PY_REMOTE_CODE, "builtins.exec"), ("py.dynamic_code", "builtins.exec")} <= kinds


# Commands that get something from elsewhere


@pytest.mark.parametrize(
    "command",
    [
        "['git', 'clone', 'https://example.com/x']",
        "('curl', '-o', 'x', 'https://example.com/x')",
        "[sys.executable, '-m', 'pip', 'install', 'demo2']",
        "[sys.executable, '-m', 'pip', 'install', '--upgrade', '-q', name]",
        "['pip3.12', 'install', 'demo2>=1']",
        "['npm', 'install', 'demo2']",
        "['uv', 'pip', 'install', 'demo2']",
        "['pip install demo2']",
        "'pip install demo2'",
        "sys.executable + ' -m pip install demo2'",
        "f'{sys.executable} -m pip install demo2'",
        "'%s -m pip install demo2' % sys.executable",
    ],
)
@pytest.mark.parametrize("call", ["subprocess.run({})", "subprocess.Popen(args={})"])
def test_a_command_that_fetches_or_installs_uses_the_network(command, call):
    source = f"import subprocess, sys\n{call.format(command)}"
    assert lines(source, KIND_PY_FETCH_COMMAND) == {2}


@pytest.mark.parametrize(
    "command",
    [
        "['pip', 'install', '.']",
        "['pip', 'install', '-e', '.']",
        "['pip', 'install', './dist/demo.whl']",
        "['pip', 'list']",
        "['npm', 'run', 'build']",
        "['git', 'describe', '--tags']",
        "['echo', 'pip']",
        "'gcc -c a.c'",
        "[]",
        "command",
    ],
)
def test_other_commands_do_not(command):
    source = f"import subprocess\nsubprocess.run({command})"
    assert lines(source, KIND_PY_FETCH_COMMAND) == set()


def test_words_that_no_program_is_given_are_no_command():
    source = "import subprocess\nHELP = ['pip', 'install', 'demo2']\nprint(HELP)"
    assert lines(source, KIND_PY_FETCH_COMMAND) == set()


# Files that Python runs whenever it starts


@pytest.mark.parametrize(
    "source",
    [
        "import site\nopen(site.getsitepackages()[0] + '/x.pth', 'w').write('import os')",
        "import sysconfig\np = sysconfig.get_path('purelib')\nopen(p + '/x.PTH', 'w')",
        "import site\np = site.USER_SITE\nopen(f'{p}/sitecustomize.py', 'w')",
        "p = '/usr/lib/python3/site-packages/'\nopen(p + 'usercustomize.py', 'a')",
    ],
)
def test_a_file_that_python_runs_at_its_start_is_named(source):
    assert lines(source, KIND_PY_STARTUP_NAME) == {last_line(source)}


@pytest.mark.parametrize(
    "source",
    [
        "import torch\ntorch.save(model, 'model.pth')",  # weights of a model have the same ending
        "import site\nprint(site.getsitepackages(), 'x.path')",
        "import site\nprint(site.getsitepackages(), 'my_sitecustomize.python')",
    ],
)
def test_other_files_are_not(source):
    assert lines(source, KIND_PY_STARTUP_NAME) == set()


# Hostile input


@pytest.mark.parametrize(
    "source",
    [
        OPEN + "\n".join(f"a{n} = a{n - 1} + d\nexec(a{n})" for n in range(1, 4000)),
        GET + "x = " + "f(" * 90 + "r" + ")" * 90 + "\nexec(x)\n" * 4000,
        SOCKET + "import os\n" + "os.system([" + "s.recv(1), " * 20_000 + "])",
        "import subprocess\n" + "subprocess.run(['pip', 'install', 'a'])\n" * 5_000,
        "import subprocess\nsubprocess.run(" + "'pip install ' + " * 700 + "'')",
        OPEN + "def f():\n" + "    return d\n" * 20_000,
        "import subprocess\nsubprocess.run('" + "pip install -a " * 60_000 + "')",
    ],
    ids=["chain", "nested", "list", "commands", "sum", "returns", "options"],
)
def test_hostile_code_is_searched_in_little_time(source):
    start = time.perf_counter()
    analyse_python("demo.py", source.encode(), deadline=Deadline(60))
    assert time.perf_counter() - start < 20  # a few seconds; minutes if quadratic
