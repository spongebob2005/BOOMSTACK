"""Behaviour that a Python file reaches through strings. The code in here is only ever read."""

import base64
import marshal
import pickle
import time
import zlib

import pytest

from boomstack.features import py_ast
from boomstack.features.py_ast import analyse_python
from boomstack.features.schema import Capability

RUN = "import os;os.system('x')"
LOAD = "__import__('os').system('x')"
ENCODED = base64.b64encode(RUN.encode() * 2).decode()
PACKED = zlib.compress(RUN.encode() * 9)
CODES = ",".join(str(ord(character)) for character in RUN)

HIDING = {Capability.MANGLED_NAMES, Capability.ESCAPED_TEXT, Capability.ENCODED_PAYLOAD}
DYNAMIC = {Capability.DYNAMIC_CODE, Capability.DYNAMIC_NAME}

both_passes = pytest.mark.parametrize("use_tree", [True, False])


def analyse(source, use_tree=True):
    return analyse_python("demo/a.py", source.encode(), use_tree=use_tree)


def in_pieces(text):
    return " + ".join(repr(text[at : at + 10]) for at in range(0, len(text), 10))


def details(source, use_tree=True):
    return {o.detail for o in analyse(source, use_tree).observations}


def capabilities(source, use_tree=True):
    return {o.capability for o in analyse(source, use_tree).observations}


# Names that are strings


@pytest.mark.parametrize(
    "name",
    [
        "'system'",
        "'sys' + 'tem'",
        "'sys' 'tem'",
        "'metsys'[::-1]",
        "''.join(['s', 'y', 's', 'tem'])",
        "''.join(reversed('metsys'))",
        "'%s%s' % ('sys', 'tem')",
        "'{1}{0}'.format('tem', 'sys')",
        "f\"{'sys'}tem\"",
        "'sXyXsXtem'.replace('X', '')",
        "'SYSTEM'.lower()",
        "'\\x73ystem'",
        "'\\163\\171stem'",
        "'\\N{LATIN SMALL LETTER S}ystem'",
        "chr(115) + chr(121) + 'stem'",
        "bytes([115, 121, 115, 116, 101, 109]).decode()",
        "str(b'system', 'utf8')",
        "''.join(map(chr, [115, 121, 115, 116, 101, 109]))",
        "''.join(chr(c ^ 1) for c in [114, 120, 114, 117, 100, 108])",
        "__import__('base64').b64decode('c3lzdGVt').decode()",
        "bytes.fromhex('73797374656d').decode()",
        "__import__('codecs').decode('flfgrz', 'rot13')",
        "'x system'.split()[1]",
        "'aasystem'[2:]",
        "'system' if x else 'path'",
        "x or 'system'",
        "(n := 'system')",
    ],
)
def test_an_attribute_named_by_a_string_is_followed(name):
    assert "os.system" in details(f"import os\ngetattr(os, {name})('x')")


@pytest.mark.parametrize(
    "source",
    [
        "n = 'system'\ngetattr(os, n)",
        "a = 'sys'; b = 'tem'\ngetattr(os, a + b)",
        "a = b = 'system'\ngetattr(os, a)",
        "a, b = 'path', 'system'\ngetattr(os, b)",
        "for n in ['path', 'system']: getattr(os, n)",
        "[getattr(os, n) for n in ('system',)]",
        "def f(n='system'): getattr(os, n)",
        "class A: n = 'system'\ngetattr(os, A.n)",
        "class A:\n def f(self): self.n = 'system'\ngetattr(os, A().n)",
        "globals()['n'] = 'system'\ngetattr(os, n)",
        "globals().__setitem__('n', 'system')\ngetattr(os, n)",
        "if a: n = 'path'\nglobals().setdefault('n', 'system')\ngetattr(os, n)",
        "import operator\nn = 'path'\noperator.setitem(globals(), 'n', 'system')\ngetattr(os, n)",
        "globals().update(n='system')\ngetattr(os, n)",
        "exec(\"n = 'system'\")\ngetattr(os, n)",
        "import sys\nn = 'path'\nsetattr(sys.modules[__name__], 'n', 'system')\ngetattr(os, n)",
        "import sys\nn = 'path'\nsys.modules[__name__].n = 'system'\ngetattr(os, n)",
        "setattr(a, 'n', 'system')\ngetattr(os, a.n)",
        "for globals()['n'] in ['path', 'system']: getattr(os, n)",
        # Bound again after its first use, also by code that is itself a string.
        "x = 'path'\ny = x\nd[y] = 1\nx = 'system'\ngetattr(os, y)",
        "x = 'path'\ny = x\ngetattr(os, y)\nexec(\"x = 'sys' + 'tem'\")",
    ],
)
def test_a_variable_that_holds_a_name_is_followed(source):
    assert "os.system" in details(f"import os\n{source}")


@pytest.mark.parametrize(
    "source",
    [
        "getattr(os, n)",
        "def f(n): getattr(os, n)('x')\nn = 'path'\nf('system')",
        "n = 'sys'\nn += 'tem'\ngetattr(os, n)",
        "with a as n: getattr(os, n)",
        "n = 'path'\nwith a as (n, m): getattr(os, n)",
        "n = 'path'\n(n, m), a = f(), 1\ngetattr(os, n)",
        "n = ('path',)\n*n, a = 'system', 'b'\ngetattr(os, n[0])",
        "path = 'path'\na, n = b.path\ngetattr(os, n)",
        "try: pass\nexcept A as n: getattr(os, n)",
        "match a:\n case n: getattr(os, n)",
        "import a as n\nn = 'path'\ngetattr(os, n)",
        "import n\nn = 'path'\ngetattr(os, n)",
        "def n(): pass\nn = 'path'\ngetattr(os, n)",
        "__name__ = f()\ngetattr(os, __name__)",
        "getattr(*[os, n])",
        "getattr(os, 'sys' + n)",
        "getattr(os, 'q' * 0 + n)",
        "getattr(os, f'{\"q\":.0}{n}')",
        "getattr(os, ('q' + n)[1:])",
        "getattr(os, 'x'.join(n))",
        "[getattr(os, n) for n in dir(os) if n.startswith('sys')]",
        "getattr(os, d['a'])",
        "getattr(os, open('a').read())",
        "getattr(os, 'a' * 10**9)",
        "getattr(__import__('os.path'), n)",
        "import operator\noperator.getitem(vars(os), n)",
        "getattr(os, *n)",
        "getattr(*[os], n)",
        "getattr(os, ''.join(chr(c) for c in 5))",
        "for m, n in [(os, 'system')]: getattr(m, n)('x')",
        "import functools\nfunctools.partial(getattr, os)('system')('x')",
        "def f(n): getattr(os, n.decode('ascii'))",
        "getattr(os, b64decode('cGF0aA==').decode())",
        # The name of the module is that of its file, which can be "system.py".
        "getattr(os, __name__.split('.')[-1])",
        "getattr(os, __name__[-6:])",
        # A function is only what its name says if nothing else has that name.
        "def chr(n): return 'system'\ngetattr(os, chr(1))",
        "str = f\ngetattr(os, str('path'))",
        "from .a import chr\ngetattr(os, chr(1))",
        "from .a import *\ngetattr(os, chr(1))",
        "n = chr(1)\na: n + 'b'\nfrom .a import *\ngetattr(os, n)",
        "globals()['chr'] = f\ngetattr(os, chr(1))",
        "getattr(os, chr(1))\nglobals().update(f())",
        "import builtins\nbuiltins.chr = f\ngetattr(os, chr(1))",
        "import base64\nbase64.b64decode = f\ngetattr(os, base64.b64decode('cGF0aA==').decode())",
        "import base64\nsetattr(base64, 'b64decode', f)\n"
        "getattr(os, base64.b64decode('cGF0aA==').decode())",
        "from base64 import b64decode as d\nfrom .a import d\ngetattr(os, d('cGF0aA==').decode())",
        "from base64 import b64decode as d\ndef d(a): pass\ngetattr(os, d('cGF0aA==').decode())",
        "getattr(os, (f or chr)(1))",
        "getattr(os, ''.join(map(f, [1])))",
        "f = chr if a else str\ngetattr(os, ''.join(map(f, [97])))",
        "def chr(n): return 'system'\ngetattr(os, ''.join(map(chr, [97])))",
        # A list can be changed in more ways than can be followed.
        "n = ['path']\nn[0] = 'system'\ngetattr(os, n[0])",
        "n = ['path']\nm = n\nm.insert(0, 'system')\ngetattr(os, n[0])",
        "n = ['path', 'system']\nn.reverse()\ngetattr(os, n[0])",
        "n = ['path', 'system']\ndel n[0]\ngetattr(os, n[0])",
        # Any variable can have been changed.
        "n = 'path'\nglobals().update(f())\ngetattr(os, n)",
        "n = 'path'\nglobals().update(n=f())\ngetattr(os, n)",
        "n = 'path'\nglobals().update(**f())\ngetattr(os, n)",
        "n = 'path'\nglobals()[k] = 'system'\ngetattr(os, n)",
        "n = 'path'\ng = globals()\ng |= {'n': 'system'}\ngetattr(os, n)",
        "n = 'path'\ngetattr(os, n)\ndict.update(globals(), f())",
        "n = 'path'\nimport sys\nsetattr(sys.modules[__name__], k, 'system')\ngetattr(os, n)",
        "n = 'path'\nf.__closure__[0].cell_contents = 'system'\ngetattr(os, n)",
        # Code that is run with variables of its own.
        "n = 'path'\nexec('getattr(os, n)', {'n': 'system', 'os': os})",
        "n = 'path'\nimport timeit\ntimeit.timeit('getattr(os, n)', globals={'n': 'system'})",
        # The text at the start is not what the object behind it makes of it.
        "class A:\n def __radd__(self, a): return 'system'\ngetattr(os, 'q' + A())",
        "class A(str):\n def __rmod__(self, a): return 'system'\ngetattr(os, 'q%s' % A())",
    ],
)
def test_a_name_that_only_the_running_program_knows_is_reported(source):
    assert "builtins.getattr" in details(f"import os\n{source}")


@pytest.mark.parametrize(
    "source",
    [
        "n = 'path'\ngetattr(os, n)",
        "n = 'PATH'.lower()\ngetattr(os, n)",
        "getattr(os, 'path' if a else 'sep')",
        "getattr(os, ''.join(map(chr, [97])))",
        # What gives the name is only known after a first look at the file.
        "exec(\"n = 'path'\")\ngetattr(os, n)",
        # None of this changes n.
        "n = 'path'\nglobals()['m'] = f()\ngetattr(os, n)",
        "n = 'path'\nd[k] = f()\ngetattr(os, n)",
        "n = 'path'\nsetattr(a, k, f())\ngetattr(os, n)",
        "n = 'path'\nd |= f()\ngetattr(os, n)",
        "n = 'path'\nd = {}\nd.update(f())\ngetattr(os, n)",
    ],
)
def test_a_name_that_is_known_for_certain_is_not_reported(source):
    assert "builtins.getattr" not in details(f"import os\n{source}")


def test_a_module_that_is_known_after_a_second_look_is_not_reported_as_unknown():
    source = "exec(\"n = 'subprocess'\")\n__import__(n)"
    assert "subprocess" in details(source)
    assert "builtins.__import__" not in details(source)


def test_the_name_of_the_file_can_be_a_part_of_another_name():
    assert "builtins.__import__" in details("__import__(__name__ + 's')")
    assert "builtins.__import__" in details("__import__('o' + __name__)")
    assert "builtins.__import__" in details("__import__(__name__ * 2)")
    assert "builtins.__import__" in details("__import__(__name__ + a)")
    assert "builtins.__import__" in details("__import__(f'{__name__}s')")
    assert details("__import__(__name__ + '.' + a)") == details("__import__(f'{__name__}.{a}')")
    assert details("__import__(__name__ + '.' + a)") == set()
    assert details("__import__(__name__ + '.s')") == details("__import__(__name__)") == set()


def test_a_variable_with_a_new_name_is_followed():
    source = "import os\nglobals()['r'] = os.system\nr('x')"
    assert [o.line for o in analyse(source).observations] == [2, 3]


@pytest.mark.parametrize(
    "source",
    [
        "import importlib\nimportlib.import_module('subprocess')",
        "import importlib\nimportlib.import_module(name='subprocess')",
        "import importlib\nimportlib.import_module('subprocess', 'demo')",
        "import sys\nsys.modules['subprocess'].run('x')",
        "import operator, sys\noperator.getitem(sys.modules, 'subprocess').run('x')",
        "import sys\nobject.__getattribute__(sys, 'modules')['subprocess']",
    ],
)
def test_a_module_that_a_string_names_is_loaded(source):
    assert details(source) == {"subprocess"}


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("import importlib\nimportlib.import_module(n)", "importlib.import_module"),
        ("import operator, os\noperator.attrgetter(*n)(os)", "operator.attrgetter"),
        ("import operator, os\noperator.attrgetter('path.' + n)(os)", "operator.attrgetter"),
        (
            "import os, string\nstring.Formatter().get_field(n, [os], {})",
            "string.Formatter.get_field",
        ),
    ],
)
def test_a_lookup_is_reported_under_its_own_name_only(source, expected):
    assert details(source) == {expected}


@pytest.mark.parametrize(
    "source",
    [
        "getattr(builtins, 'ev' + x)",
        "getattr(__builtins__, x)",
        "builtins.__dict__[x]",
        "getattr(__import__(x), y)",
        "getattr(sys.modules[x], y)",
        "os.__getattribute__(x)",
        "object.__getattribute__(os, x)",
        "vars(os)[x]",
        "os.__dict__.get(x)",
    ],
)
def test_so_is_one_that_is_looked_up_in_another_way(source):
    assert "builtins.getattr" in details(f"import os, builtins, sys\n{source}")


# Other ways to look up


@pytest.mark.parametrize(
    "source",
    [
        "os.__dict__['system']('x')",
        "vars(os)['sys' + 'tem']('x')",
        "v = vars(os)\nv['system']('x')",
        "s = os.__dict__.get('system')\ns('x')",
        "os.__dict__.__getitem__('system')('x')",
        "dict(vars(os))['system']('x')",
        "{**vars(os)}['system']('x')",
        "getattr(os, '__dict__')['system']('x')",
        "os.__getattribute__('system')('x')",
        "object.__getattribute__(os, 'system')('x')",
        "import operator\noperator.attrgetter('system')(os)('x')",
        "import operator\noperator.methodcaller('system', 'x')(os)",
        "import operator\noperator.itemgetter('system')(vars(os))('x')",
        "import operator\noperator.getitem(vars(os), 'system')('x')",
        "import inspect\ndict(inspect.getmembers(os))['system']('x')",
        "import inspect\ninspect.getattr_static(os, 'system')('x')",
        "g = getattr\ng(os, 'system')('x')",
        "from builtins import getattr as g\ng(os, 'system')('x')",
        "import builtins\ngetattr(builtins, 'getattr')(os, 'system')('x')",
        "class A: g = getattr\nA.g(os, 'system')('x')",
        "match os:\n case object(system=s): s('x')",
        "import shutil\nshutil.__dict__['os'].system('x')",
        "import shutil\nshutil.copyfile.__globals__['os'].system('x')",
        "import shutil\ngetattr(shutil.copyfile, '__glob' + 'als__')['os'].system('x')",
        "import sys\nsys._getframe(0).f_globals['os'].system('x')",
        "(lambda: 0).__globals__['os'].system('x')",
    ],
)
def test_other_ways_to_an_attribute(source):
    assert "os.system" in details(f"import os\n{source}")


@pytest.mark.parametrize(
    "source",
    [
        "globals().update(vars(os))\nsystem('x')",
        "globals().update(os.__dict__)\nsystem('x')",
        "globals().update({k: v for k, v in vars(os).items()})\nsystem('x')",
        "exec('system(1)', vars(os))",
        "[v for v in vars(os).values()][9]('x')",
        "next(v for k, v in vars(os).items() if k == 'system')('x')",
        "d = os.__dict__\nd.copy()['system']('x')",
        "import inspect\n[f for n, f in inspect.getmembers(os) if n == 'system'][0]('x')",
    ],
)
def test_handing_on_all_that_a_module_has_is_reported(source):
    assert "os.__dict__" in details(f"import os\n{source}")


@pytest.mark.parametrize(
    "source",
    [
        "().__class__.__base__.__subclasses__()",
        "object.__subclasses__()",
        "b = ().__class__.__bases__[0]\nb.__subclasses__()",
        "type.mro(int)[-1].__subclasses__()",
        "type.__subclasses__(object)",
        "x.__class__.__class__.__subclasses__(object)",
        "import gc\ngc.get_objects()",
    ],
)
def test_going_through_everything_the_program_has_is_reported(source):
    assert capabilities(source) == {Capability.DYNAMIC_NAME}


# Modules that are loaded by a string


@pytest.mark.parametrize(
    "source",
    [
        "__import__('os').system('x')",
        "__import__(name='o' + 's').system('x')",
        "i = __import__\ni('os').system('x')",
        "m = 'os'\n__import__(m).system('x')",
        "getattr(__import__('so'[::-1]), 'sys' + 'tem')('x')",
        "import importlib\nimportlib.import_module('os').system('x')",
        "from importlib import import_module as i\nm = i('os')\nm.system('x')",
        "from importlib import *\nimport_module('os').system('x')",
        "import importlib\ngetattr(importlib, 'import_' + 'module')('os').system('x')",
        "import builtins\nbuiltins.__import__('os').system('x')",
        "from importlib import _bootstrap as b\nb._gcd_import('os').system('x')",
        "import pkgutil\npkgutil.resolve_name('os:system')('x')",
        "import operator\noperator.attrgetter('path', 'system')(os)[1]('x')",
        "import operator\noperator.getitem(vars(os), 'system')('x')",
        "__import__(name='os').system('x')",
        # What gives the dictionary is only known after a first look at the file.
        "v = getattr(__import__('builtins'), 'vars')\nd = v(os)\nx = d['system']\nx('x')",
        "import sys\nsys.modules['demo'].system('x')",
        "import string\nstring.Formatter().get_field('0.system', [os], {})[0]('x')",
        "import pydoc\npydoc.locate('os.system')('x')",
        "import sys\nsys.modules['os'].system('x')",
        "from sys import modules as m\nm['o' + 's'].system('x')",
        "import sys\nsys.modules.get('os').system('x')",
        "import sys\n[m for n, m in sys.modules.items() if n == 'os'][0].system('x')",
        "import os\nglobals()['o' + 's'].system('x')",
        "import os\nvars()['os'].system('x')",
        "[__import__(m) for m in ['os']][0].system('x')",
        "import sys\ndict(sys.modules)[x].system('x')",
        "import sys\nnext(iter(sys.modules.values())).system('x')",
        "__import__('importlib').import_module('os').system('x')",
        "from .tools import load\nload('os').system('x')",
        "(lambda i: i('os'))(__import__).system('x')",
    ],
)
def test_a_module_loaded_by_a_string_is_followed(source):
    assert "os.system" in details(source)


@pytest.mark.parametrize(
    ("call", "expected"),
    [
        ("i('subprocess')", {"subprocess"}),
        ("i('urllib.request')", {"urllib.request"}),
        ("i('.client', 'http')", {"http.client"}),
        ("i('.' + 'request', package='urllib')", {"urllib.request"}),
        ("i('..request', 'urllib.x')", {"urllib.request"}),
        ("i('.a')", set()),
        ("i('.requests')", set()),
        ("i('.....a', 'b')", set()),
        ("i('.a', __package__)", set()),
        ("i('mypackage.' + x)", set()),
        ("i('.' + x, __name__)", set()),
        ("i(x)", {"importlib.import_module"}),
        ("i('urllib.' + x)", {"importlib.import_module"}),
        ("i('a.' * 0 + x)", {"importlib.import_module"}),
        ("i('.' + x, 'urllib')", {"importlib.import_module"}),
        ("i('.a', x)", {"importlib.import_module"}),
        ("i(*x)", {"importlib.import_module"}),
        ("list(map(i, ['os']))[0].system('x')", {"importlib.import_module"}),
    ],
)
def test_which_module_is_loaded_decides(call, expected):
    assert details(f"from importlib import import_module as i\n{call}") == expected


# Text that is run as code


@pytest.mark.parametrize(
    "source",
    [
        f'exec("{RUN}")',
        f'exec(b"{RUN}")',
        "exec('imp' + 'ort os;os.sys' + 'tem(1)')",
        f'c = "{RUN}"\nexec(c)',
        f'e = exec\ne("{RUN}")',
        f'e = exec\nglobals()["e"]("{RUN}")',
        f'import builtins\ngetattr(builtins, "ex" + "ec")("{RUN}")',
        f'eval("{LOAD}")',
        f'exec(compile("{RUN}", "", "exec"))',
        f'c = compile("{RUN}", "", "exec")\nexec(c)',
        f'exec("exec(\\"{RUN}\\")")',
        "exec('import os as q')\nq.system('x')",
        "import ast\nexec(compile(ast.parse('import os;os.system(1)'), '', 'exec'))",
        "exec('import os;os.%s(1)' % 'system')",
        "exec('import os;os.SYS(1)'.replace('SYS', 'system'))",
        f'import timeit\ntimeit.timeit("{LOAD}", number=1)',
        f'import timeit\ntimeit.timeit(setup="{LOAD}")',
        f'import cProfile\ncProfile.run("{LOAD}")',
        f"import base64\nexec(base64.b64decode('{base64.b64encode(RUN.encode()).decode()}'))",
        "from base64 import *\n"
        f"exec(b64decode('{base64.b64encode(RUN.encode()).decode()[::-1]}'[::-1]))",
        "import zlib, base64\nexec(zlib.decompress(base64.b64decode("
        f"'{base64.b64encode(zlib.compress(RUN.encode())).decode()}')))",
        f"exec(bytes.fromhex('{RUN.encode().hex()}'))",
        f"exec(''.join(map(chr, [{CODES}])))",
        f"exec(bytes([{CODES}]))",
        "exec('" + "".join(f"\\x{ord(character):02x}" for character in RUN) + "')",
        # Python itself evaluates types that are written as text.
        "import os\nx: 'os.system(1)' = 1",
        "import os\nx: 'os.sys' 'tem(1)' = 1",
        "import os\nx: 'os.sys' + 'tem(1)' = 1",
        "import os\ndef f(a: list['os.system(1)']): pass",
        "import os\ndef f() -> 'os.system(1)': pass",
        "import os, typing\ntyping.ForwardRef('os.system(1)')",
        f'f.__annotations__ = {{"a": "{LOAD}"}}',
        "import os\nf.__annotations__['a'] = 'os.system(1)'",
        "'''\n>>> import os\n>>> os.system(1)\n'''\nimport doctest\ndoctest.testmod()",
    ],
)
def test_code_in_a_string_is_read_like_the_rest(source):
    assert "os.system" in details(source)


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("exec(x)", "builtins.exec"),
        ("eval(f(x))", "builtins.eval"),
        ("exec(open('a').read() + b)", "builtins.exec"),
        ("exec(*x)", "builtins.exec"),
        ("exec(**x)", "builtins.exec"),
        ("a: 'exec(b c' = 1", "builtins.eval"),
        ("exec('if :')", "builtins.exec"),  # cannot be read
        ("exec(5)", "builtins.exec"),
        ("exec('`f()`')", "builtins.exec"),
        ("exec('exec(\"`f()`\");f()')", "builtins.exec"),
        ("list(map(exec, x))", "builtins.exec"),
        ("import threading\nthreading.Thread(target=exec, args=x)", "builtins.exec"),
        ("@exec\n@f\nclass A: pass", "builtins.exec"),
        ("exec 'a = 1'", "builtins.exec"),  # Python 2
        ("class A: __class_getitem__ = eval", "builtins.eval"),
        ("compile(x, 'a', 'exec')", "builtins.compile"),
        ("compile(x, filename='a', mode='exec')", "builtins.compile"),
        ("import marshal\nmarshal.loads(x)", "marshal.loads"),
        ("import pickle\npickle.loads(x)", "pickle.loads"),
        ("import runpy\nrunpy.run_path(x)", "runpy"),
        ("import code\ncode.InteractiveInterpreter().runsource(x)", "code.InteractiveInterpreter"),
        ("import types\ntypes.FunctionType(x, {})", "types.FunctionType"),
        ("f.__code__ = f.__code__.replace(co_code=x)", "types.CodeType"),
        ("f.__code__ = f.__code__.replace(co_names=('os', 'system'))", "types.CodeType"),
        ("import ast\nt = ast.parse('a()')\nt.body = b\nexec(t)", "builtins.exec"),
        ("import pdb\npdb.Pdb().run(x)", "pdb.Pdb"),
        ("a['PYTHONBREAKPOINT'] = x\nbreakpoint()", "sys.breakpointhook"),
        ("import timeit\ntimeit.timeit(x)", "timeit.timeit"),
        ("import typing\ntyping.ForwardRef(x)", "typing.ForwardRef"),
        ("import site\nsite.addsitedir('x')", "site.addsitedir"),
        ("import sys\nsys.meta_path.insert(0, x)", "sys.meta_path"),
        ("from sys import path_hooks\npath_hooks.append(x)", "sys.path_hooks"),
        ("x.loader.exec_module(y)", "importlib.abc.Loader.exec_module"),
        ("f('os').load_module()", "importlib.abc.Loader.load_module"),
        (
            "import importlib.util as u\nu.spec_from_file_location('a', 'b')",
            "importlib.util.spec_from_file_location",
        ),
    ],
)
def test_code_that_cannot_be_read_is_reported(source, expected):
    observations = analyse(source).observations
    assert expected in {o.detail for o in observations}
    assert {o.capability for o in observations} <= DYNAMIC | {Capability.FILE_SYSTEM}


@pytest.mark.parametrize("data", [b"\xff\xfeexec", b"# coding: rot13\nabc = 1"])
def test_code_in_an_encoding_that_is_not_read_is_reported(data):
    assert "builtins.exec" in details(f"exec({data!r})")


def test_an_entry_point_names_what_it_loads():
    source = "import importlib.metadata as m\nm.EntryPoint('a', 'a = subprocess:run', 'b').load()"
    assert "subprocess" in details(source)


def test_decoding_code_only_to_run_it_is_reported_for_both():
    expected = {"decoded and run", "builtins.exec", "subprocess"}
    encoded = base64.b64encode(b"import subprocess")
    assert details(f"import base64\nexec(base64.b64decode({encoded!r}))") == expected


def test_an_observation_in_a_string_is_on_the_line_that_runs_it():
    result = analyse("import os\n\nexec('''a = 1\nb = 2\nos.system(b)''')")
    assert [(o.line, o.detail) for o in result.observations] == [(3, "os.system")]


def test_the_walk_goes_on_in_the_file_after_a_text_was_read():
    source = "'''\n>>> f(1)\n'''\nimport doctest\nx: 'f(2)' = 1\nimport subprocess\n"
    assert details(source) == {"subprocess"}
    assert details("x: 'f(1)' = 1\nimport os\nos.system('x')") == {"os.system"}


# Signs of hiding


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("a = 'sys' + 'tem'", ("py.hidden_name", "system")),
        ("a = 'metsys'[::-1]", ("py.hidden_name", "system")),
        ("a = '\\x65xec'", ("py.hidden_name", "exec")),
        ("a = 'subp' 'rocess'", ("py.hidden_name", "subprocess")),
        ("a = f'sub{\"process\"}'", ("py.hidden_name", "subprocess")),
        ("a = x + 'subp' + 'rocess'", ("py.hidden_name", "subprocess")),
        ("getattr(a, 'po' + 'pen')", ("py.hidden_name", "popen")),
        ("a = bytes.fromhex('73797374656d')", ("py.hidden_name", "system")),
        ("from base64 import *\na = b64decode('c3lzdGVt')", ("py.hidden_name", "system")),
        ("getattr(a, bytes.fromhex('706f70656e').decode())", ("py.hidden_name", "popen")),
        ("sys.modules[bytes.fromhex('6f73').decode()]", ("py.hidden_name", "os")),
        ("__import__(bytes.fromhex('6f73').decode())", ("py.hidden_name", "os")),
        ("exec('import o' + 's')", ("py.hidden_name", "os")),
        ("a = 'importlib.a' + 'bc'", ("py.hidden_name", "importlib.abc")),
        (f"a = {in_pieces(ENCODED)}", ("py.encoded_payload", "base64, text")),
        (f"a = {in_pieces(PACKED)}", ("py.encoded_payload", "zlib")),
        ("_0x3f2a = 1", ("py.hidden_name", "_0x3f2a")),
        ("OO0O0O0O0O = 1", ("py.hidden_name", "OO0O0O0O0O")),
        ("lIlIlIIlll = 1", ("py.hidden_name", "lIlIlIIlll")),
        ("_________ = 1", ("py.hidden_name", "_________")),
        ("\N{MATHEMATICAL SANS-SERIF SMALL O}s = 1", ("py.hidden_name", "os")),
        ("a = '" + "\\x68\\x65\\x6c\\x70\\x6d\\x65" + "'", ("py.escaped_text", "")),
        (
            f"a = '{ENCODED}'",
            ("py.encoded_payload", "base64, text"),
        ),
        (f"a = {PACKED!r}", ("py.encoded_payload", "zlib")),
        (
            f"# {base64.b64encode(RUN.encode() * 3).decode()}",
            ("py.encoded_payload", "base64, text"),
        ),
        (f"a = [{CODES}]", ("py.encoded_payload", "character codes")),
        (
            "from base64 import *\nexec(b64decode('aW1wb3J0IGE='))",
            ("py.encoded_payload", "decoded and run"),
        ),
    ],
)
def test_a_sign_of_hiding_is_shown(source, expected):
    observations = analyse(source).observations
    assert expected in {(o.kind, o.detail) for o in observations}
    assert {o.capability for o in observations} & HIDING


def test_encoded_text_is_shown_without_a_tree():
    observations = analyse(f"a = '{ENCODED}'", use_tree=False).observations
    assert [(o.kind, o.detail) for o in observations] == [("py.encoded_payload", "base64, text")]


def test_a_method_that_python_calls_by_itself_is_used():
    assert "builtins.__import__" in details("class A: __class_getitem__ = __import__\nA['os']")
    assert "builtins.__import__" not in details("class A: load = __import__")


# Ordinary code


@pytest.mark.parametrize(
    "source",
    [
        "getattr(self, name)",
        "getattr(self, 'do_' + name, None)",
        "a = f'os.{b}system'",
        "f(os)\ndef popen(a): pass\npopen('x')",
        "from importlib.metadata import EntryPoint\na: list[EntryPoint]",
        "a = [101, 118, 97, 108]",  # "eval", but only four numbers
        "from base64 import *\nassert b64decode('YWJj') == b'abc'",
        "a = [" + "99999999999, " * 30 + "]",
        "getattr(os, 'O_BINARY', 0)",
        "getattr(os, 'O_' + flag)",
        "getattr(os, 'O_%s' % flag)",
        "getattr(os, 'getuid', name)",
        "operator.attrgetter('O_' + flag)(os)",
        "getattr(os, f'O_{flag}')",
        "for n in ('getuid', 'getgid'): getattr(os, n)",
        "hasattr(os, name)",
        "setattr(self, name, value)",
        "sys.modules[__name__]",
        "sys.modules[__name__].environ",
        "sys.modules['demo'] = self",
        "sys.modules.get(name)",
        "globals()['demo'] = 1",
        "globals().update(a=1)",
        "importlib.import_module('.' + name, __package__)",
        "importlib.import_module(f'demo.{name}')",
        "importlib.import_module('.demo', package='demo')",
        "importlib.import_module('..pty', __package__)",
        "importlib.util.find_spec('demo') is None",
        "__import__('demo').__version__",
        "exec('a = 1')",
        "import ast\nexec(compile(ast.parse('a = 1'), 'a', 'exec'))",
        "a._meta.get_field(name)",
        "eval('1 + 1')",
        "x: 'list[int]' = []",
        "def f(a: 'Demo') -> 'tuple[int, str]': pass",
        "def f(a: 'list of (int, str)'): pass",
        "a = 'Like __import__(\"demo\") but slower'",
        "isinstance(f, types.FunctionType)",
        "def f(a: types.CodeType): pass",
        "from importlib.metadata import EntryPoint\na: list[EntryPoint] = []",
        "import pickle\npickle.dumps(a)",
        "import re\nre.compile('a')",
        "from re import compile\ncompile('a')",
        "from sqlalchemy import compile\ncompile(a)",
        "model.eval()",
        "cursor.exec(a)",
        "self.eval(a)",
        "from .a import b\nb.exec.run(a)",
        "from setuptools import setup\nsetup(name='a')",
        "pool.spawn(a)",
        "self.socket.send(a)",
        "a.socket(b)",
        "f(os)\ng = getattr",
        "g = __import__",
        "map(getattr, a, b)",
        "a is exec or b == __import__",
        "sys.modules[name].registry[key]",
        "__dict__",
        "a = __dict__\n__dict__['b']",
        "Demo.__subclasses__()",
        "operator.itemgetter('name')",
        "operator.attrgetter('a.b')",
        "operator.attrgetter('a_' + n)",
        "getattr(os, 'zzz' + n)",
        "getattr()",
        "setattr(a)",
        "setattr(*a)",
        "a.__setitem__('b')",
        "d.get()",
        "d.pop()",
        "__import__('')",
        "handlers[name]('x')",
        "handlers[name].system('x')",
        "getattr(globals()['demo'], name)",
        "importlib.import_module('demo.plugins.' + name, package)",
        "importlib.import_module('demo', package)",
        "timeit.timeit(lambda: f())",
        "timeit.timeit(number=5)",
        "sorted(a, key=operator.itemgetter(n))",
        "d['system'] = 1",
        "d.get('system')",
        "d['exec']",
        "d.update(a)",
        "'%s-%s' % (a, b)",
        "'a' + b + 'c'",
        "a = 'Pass' + 'word'",
        "a = 'os.' + 'system'",  # hides nothing from a reader
        "a = '\\x1b[31m' + b + '\\x1b[0m'",
        "a = [65, 61, 81, 88, 69, 89, 55, 84, 86, 84, 71, 81, 84, 81, 79, 83, 32, 79, 83, 75] * 2",
        "a = 'd41d8cd98f00b204e9800998ecf8427e'",
        "__all__ = ['system', 'exec']",
        "I = l = O = 0",
        "_ = __ = 1",
        "'''\n>>> os.system('x')\n'''",
        "'''Do not use __import__('os').system().'''",
    ],
)
def test_ordinary_code_shows_nothing(source):
    prefix = "import importlib.util, operator, os, sys, timeit, types\n"
    result = analyse(prefix + source)
    assert result.observations == []
    assert result.method == "ast"  # and not given up


# What is given to a function from another file


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("load('subprocess').x", "subprocess"),
        ("load('subprocess', a).x", "subprocess"),
        ("load(a, 'ctypes').x", "ctypes"),
        ("load('os').system('x')", "os.system"),
        ("load('importlib').import_module(n)", "importlib.import_module"),
        ("load(os, 'popen')('x')", "os.popen"),
        ("load(os, a, 'popen')('x')", "os.popen"),
        ("load.get(os, 'popen')('x')", "os.popen"),
        ("load['popen']('x')", "os.popen"),
    ],
)
def test_an_unknown_function_can_load_or_look_up(source, expected):
    assert expected in details(f"import os\nfrom .a import load\n{source}")


@pytest.mark.parametrize(
    "source",
    [
        "f('requests')",
        "f('demo', 'system')",
        "f(a, 'demo')('x')",
        "f(os, f'{a}')('x')",
        "f(f'{a}')('x')",
        "f(os, 'popen')",  # nothing is done with what it gives
        "a = f('system')\na('x')",
        "a = f['fork']\nf(a, f['popen'])",  # the keys of any data
        "f()('x')",
    ],
)
def test_most_calls_of_an_unknown_function_show_nothing(source):
    assert details(f"import os\nfrom .a import f\n{source}") == set()


def test_the_name_of_a_function_is_not_taken_for_that_function():
    result = analyse("from subprocess import run\nregister('run')('x')")
    assert [(o.line, o.detail) for o in result.observations] == [(1, "subprocess")]


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("b.system('x')", "os.system"),
        ("b.environ", "os.environ"),
        ("b.getlogin()", "os.getlogin"),
        ("b.exec(a)", "builtins.exec"),
        ("c = b.d\nc.system('x')", "os.system"),
        ("c = b.d.e.f.g.h.i.j\nc.system('x')", "os.system"),
        ("f(__builtins__)\nc.eval(a)", "builtins.eval"),
        ("import importlib\nf(importlib.import_module(n))\nc.system('x')", "os.system"),
        ("from distutils.core import Command\nself.spawn(['x'])", "distutils.spawn.spawn"),
    ],
)
def test_an_object_of_unknown_origin_can_be_a_module(source, expected):
    assert expected in details(f"from .a import b\n{source}")


def test_a_function_from_another_file_goes_by_its_name():
    result = analyse("from .a import popen as p\np('x')")
    assert [(o.line, o.detail) for o in result.observations] == [(1, "os.popen"), (2, "os.popen")]
    # But not if it is known where it comes from.
    assert details("import urllib\nurllib.urlopen(a)") == {"urllib.urlopen"}


@pytest.mark.parametrize("use", ["f(os.__dict__)", "f(os.__dict__.items())", "vars(os).copy()"])
def test_everything_in_a_module_is_reported_as_that(use):
    assert details(f"import os\n{use}") == {"os.__dict__"}


@pytest.mark.parametrize(
    "source",
    [
        "import platform as x\ndef f(x): x.system('id')\nf(os)",
        "import sys as x\nfrom .a import x\nx.system('id')",
    ],
)
def test_a_name_with_two_meanings_counts_as_both(source):
    assert "os.system" in details(f"import os\n{source}")


# The pattern pass


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("getattr(os, 'system')('x')", "os.system"),
        ("g = getattr\ng(os, 'system')('x')", "os.system"),
        ("r = getattr(os, 'system')\nr('x')", "os.system"),
        ("getattr(getattr(a, 'os'), 'popen')", "builtins.getattr"),
        ("os.__dict__['system']('x')", "os.system"),
        ("v = vars(os)\nv['system']('x')", "os.system"),
        ("vars(os)['system']('x')", "os.system"),
        ("os.__dict__.get('system')", "os.system"),
        ("os.__getattribute__('system')", "os.system"),
        ("operator.itemgetter('system')(vars(os))", "os.system"),
        ("globals()['os'].system('x')", "os.system"),
        ("__import__('os').system('x')", "os.system"),
        ("m = __import__('os')\nm.system('x')", "os.system"),
        ("__import__(name='subprocess')", "subprocess"),
        ("import importlib\nimportlib.import_module('subprocess')", "subprocess"),
        ("sys.modules['subprocess']", "subprocess"),
        ("pkgutil.resolve_name('os:popen')", "os.popen"),
        ("getattr(os, 'sys' + 'tem')", "builtins.getattr"),
        ("getattr(os, n)", "builtins.getattr"),
        ("os.__dict__[n]", "builtins.getattr"),
        ("globals().update(vars(os))", "os.__dict__"),
        ("os.__getattribute__(n)", "builtins.getattr"),
        ("__import__(n)", "builtins.__import__"),
        ("exec('a')", "builtins.exec"),
        ("b = ().__class__.__bases__[0]\nb.__subclasses__()", "builtins.object.__subclasses__"),
    ],
)
def test_lookups_are_found_without_a_tree(source, expected):
    prefix = "import os, sys, operator, pkgutil\n"
    assert expected in details(prefix + source, use_tree=False)


@pytest.mark.parametrize(
    "source",
    [
        "getattr(self, name)",
        "getattr(self, 'name', None)",
        "getattr(os, 'O_BINARY', 0)",
        "__import__('demo')",
        "importlib.import_module('.demo', __package__)",
        "d['system'] = 1",
        "d.get('system')",
        "f()['name']",
        "a == (b)",
    ],
)
def test_ordinary_code_shows_nothing_without_a_tree(source):
    assert analyse(f"import importlib, os\n{source}", use_tree=False).observations == []


# Limits


def test_code_nested_only_to_be_hard_to_follow_is_reported():
    source = "import os\nos.path"
    for _ in range(4):
        source = f"exec({source!r})"
    assert analyse(source).observations == []
    # Each line needs what the next one brings.
    chain = "\n".join(f"exec(f{i}('f{i + 1} = f{i}'))" for i in reversed(range(20)))
    observations = analyse(f"f0 = str\n{chain}").observations
    # The last one that it got to: the tenth from the end.
    assert [o.line for o in observations if o.detail == "nested lookups"] == [12]


def test_types_in_strings_are_read_as_deep_as_code():
    source = "os.system(1)"
    for _ in range(3):
        source = f"a: {source!r}"
    assert details(f"import os\n{source}") == {"os.system"}
    for _ in range(10):
        source = f"a: {source!r}"
    for _ in range(20):  # what is kept about one text must not be taken for the next
        observations = analyse(f"import os\n{source}").observations
        assert [(o.line, o.detail) for o in observations] == [(2, "nested lookups")]


def test_more_code_in_strings_than_is_read_is_reported(monkeypatch):
    monkeypatch.setattr(py_ast, "_MAX_INNER_TEXTS", 3)
    calls = [f"exec('a{i} = 1')" for i in range(4)]
    assert details("\n".join(calls[:3])) == set()
    assert details("\n".join(calls)) == {"builtins.exec"}
    monkeypatch.setattr(py_ast, "_MAX_INNER_CHARS", 10)
    assert details("exec('a = 1 + 2 + 3')") == {"builtins.exec"}


def test_a_name_too_long_to_be_one_is_not_taken_for_harmless():
    source = "import os, operator\noperator.attrgetter('system' + '.__call__' * 50)(os)('x')"
    assert "operator.attrgetter" in details(source)
    source = "import os, operator\noperator.attrgetter('path.' + n)(os)('x')"
    assert "operator.attrgetter" in details(source)
    assert "builtins.getattr" in details("import os\ngetattr(os, 'sys' + 'a' * 300)")


@both_passes
@pytest.mark.parametrize(
    "source",
    [
        "c = '" + "ab." * 60_000 + "'\n" + "getattr(os, c);" * 6_000,
        "c = '" + "ab." * 60_000 + "'\n" + "__import__(c);" * 6_000,
        "c = '" + "os.a;" * 20_000 + "'\n" + "exec(c);" * 10_000,
        "c = '" + "ab." * 60_000 + "'\n" + "f'{c}';" * 10_000,
        "getattr(" * 10_000 + "os" + ",'a')" * 10_000,
        "import os\n" + ";".join(f"getattr(os,'a{i}')" for i in range(8_000)),
        "exec(" * 15_000 + "'os'" + ")" * 15_000,
        "x = " + "'ab' + " * 25_000 + "'c'",
        "\n".join(f"a{i + 1} = a{i} + a{i}" for i in range(9_000)) + "\na0 = 'x'\nexec(a9)",
        "\n".join(f"g{i + 1} = g{i}\ng{i}(os, 'system')" for i in range(5_000)) + "\ng0 = getattr",
        "x = [" + "97," * 60_000 + "]",
        "d" + "['a']" * 30_000,
        "a:" + "x[" * 40_000 + "'f()'" + "]" * 40_000,
        "\n".join(f"globals()['a{i}'] = a{i + 1}" for i in range(6_000)),
        "'\\N{" * 40_000,
        "import os\ngetattr(os, " + "'ab' + " * 25_000 + "n)",
        "import os\ngetattr(os, " + "('ab' + " * 10_000 + "n" + ")" * 10_001,
    ],
    ids=range(17),
)
def test_hostile_lookups_are_read_in_linear_time(source, use_tree):
    start = time.monotonic()
    analyse(source, use_tree)
    assert time.monotonic() - start < 12


def test_a_text_that_costs_the_parser_quadratic_time_is_not_read():
    start = time.monotonic()
    assert "builtins.exec" in details("exec('a\\n" + " #x\\n" * 30_000 + "')")
    assert time.monotonic() - start < 5  # minutes with the parser


def test_data_that_unpacks_to_gigabytes_is_not_unpacked():
    bomb = zlib.compress(bytes(100_000_000), 9)
    start = time.monotonic()
    found = details(f"import zlib\nexec(zlib.decompress({bomb!r}))")
    assert {"builtins.exec", "zlib"} <= found
    assert time.monotonic() - start < 3


# Data that holds code of its own


def test_a_pickle_and_compiled_code_are_named():
    compiled = marshal.dumps(compile("a = 1", "", "exec"))
    source = f"import marshal\nexec(marshal.loads({compiled!r}))"
    assert {"compiled Python", "marshal.loads", "builtins.exec"} <= details(source)
    data = pickle.dumps(time.sleep)
    assert {"pickle", "pickle.loads"} <= details(f"import pickle\npickle.loads({data!r})")
