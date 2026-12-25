"""What a pickle can do is read from its steps. None of the pickles in here is ever loaded."""

import builtins
import collections
import copyreg
import os
import pickle
import pickletools
import platform
import time

import pytest
from hypothesis import given
from hypothesis import strategies as st

from boomstack.features.pickles import OWN_PICKLE, PICKLE, harmful_call, read_pickle
from boomstack.features.py_ast import analyse_python
from boomstack.features.schema import KIND_PY_PAYLOAD

OWN = {"demo", "demo.models"}
# Without the mark of the later formats; "posix" is where "os" has its functions from.
RUNS_COMMAND = b"cposix\nsystem\n(S'echo harmless'\ntR."
LONG = b"\x80\x04" + b"\x8c\x01a0" * 100 + b"\x8c\x05posix\x8c\x06system\x93\x8c\x04echo\x85R."
OWN_OBJECT = b"\x80\x04\x8c\x04demo\x8c\x01A\x93)\x81."


class Calls:
    def __init__(self, function, *arguments):
        self.result = function, arguments

    def __reduce__(self):
        return self.result


def judge(data):
    return read_pickle(data, OWN.__contains__).kind


def payloads(source, use_tree=True):
    result = analyse_python(
        "demo.py", source.encode(), use_tree=use_tree, has_module=OWN.__contains__
    )
    return [o.detail for o in result.observations if o.kind == KIND_PY_PAYLOAD]


@pytest.mark.parametrize("protocol", range(pickle.HIGHEST_PROTOCOL + 1))
@pytest.mark.parametrize("function", [os.system, builtins.exec, builtins.eval, builtins.getattr])
def test_a_pickle_that_calls_something_is_found_in_every_format(function, protocol):
    assert judge(pickle.dumps(Calls(function, "print('harmless')", "a"), protocol)) == PICKLE


@pytest.mark.parametrize(
    "data",
    [
        RUNS_COMMAND,
        b"(S'echo harmless'\niposix\nsystem\n.",  # an older way to call
        b"(cposix\nsystem\nS'echo harmless'\no.",
        b"(dp0\n" + RUNS_COMMAND,  # something else comes first
        RUNS_COMMAND[:-1] + b"\xff no pickle from here on",  # the call has been made by then
        b"\x80\x04N0" + RUNS_COMMAND,
        # "pickletools" stops here, and Python goes on if it is told another encoding.
        b"S'\xe9'\n0" + RUNS_COMMAND,
        b"\x80\x02S'\xe9'\n0" + RUNS_COMMAND,
        b"\x80\x04S'\xe9'\n0\x8c\x05posix\x8c\x06system\x93\x8c\x04echo\x85R.",
        b"\x80\x04N0" + RUNS_COMMAND[:-1],
        b"cother_package\nrun\n(S'harmless'\ntR.",
        # A module of the package can have imported "os".
        b"\x80\x04\x8c\x04demo\x8c\x09os.system\x93\x8c\x04echo\x85R.",
        b"\x80\x04\x8c\x04demo\x8c\x00\x93)R.",
        b"\x80\x04\x8c\x05.demo\x8c\x01A\x93)R.",
        # A name that is not the last text before it, or not to be told.
        b"\x80\x04\x8c\x05posix\x94\x8c\x06system\x94\x8c\x04demo\x8c\x01A00\x93\x8c\x04echo\x85R.",
        b"\x80\x04\x8c\x05posix\x94\x8c\x06system\x94h\x00h\x01\x93\x8c\x04echo\x85R.",
        b"\x80\x04\x8c\x05posixq\x07\x8c\x06systemh\x07\x8c\x01A\x93\x8c\x04echo\x85R.",
        b"\x80\x04\x82\x01)R.",  # a number that other code gives a name to
        b"\x80\x04\x8c\x04demo\x94\x8c\x01A\x94K\x00K\x01\x93)R.",
        OWN_OBJECT[:-1],  # what comes after it is not known
    ],
)
def test_what_a_pickle_calls_cannot_be_hidden(data):
    assert judge(data) == PICKLE


@pytest.mark.parametrize("module", [b"os", b"posix", b"__builtin__", b".demo", b"demo."])
def test_a_module_of_the_package_does_not_take_the_place_of_one_that_python_has(module):
    data = b"\x80\x02c" + module + b"\nsystem\n)R."
    assert read_pickle(data, lambda name: True).kind == PICKLE


@pytest.mark.parametrize(
    "data",
    [
        OWN_OBJECT,
        b"\x80\x04\x8c\x04demoq\x00\x8c\x01Ar\x01\x00\x00\x00\x930h\x00h\x01\x93)\x81.",
        b"\x80\x02cdemo.models\nA\n)\x81.",
        b"\x80\x04\x8c\x04demo\x94\x8c\x01A\x94\x93)\x810h\x00h\x01\x93)\x81.",
        pickle.dumps({"a": [1, 2.5, None, b"c"], "b": {1}}, 4),
        pickle.dumps({"a": frozenset([1])}, 2),
    ],
)
def test_a_pickle_of_own_classes_is_told_apart(data):
    assert judge(data) == OWN_PICKLE


def test_a_class_of_python_2_and_its_own_form_of_an_object_are_known():
    own = b"ccopy_reg\n_reconstructor\n(cdemo\nA\nc__builtin__\nlist\n(ltR."
    assert copyreg._reconstructor
    assert judge(own) == ""
    assert judge(own.replace(b"cdemo\nA", b"cposix\nA")) == PICKLE


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"\x80\x04",
        b"\x80\x04 picture",
        b"code\ncopy\n",
        b"cos\nsystem\n are the first two words",
        b"import os\nimport sys\n",
        b"(import\nos\n)",
        b"cos\nsystem\nRest of the text",
        b"S'\xe9'\n0cos\nsystem\nis only named",
        b"N\ncos\nsystem\ntRy",
        b"\nATS\ncos\nsystem\ntRy",  # Python stops at the first character
        b"cos\nsystem\n(N.",
        b"click\nhere\n(or there)\ntRy",
        b"A sentence, with cos\nsystem\n in it",
    ],
)
def test_text_and_pictures_are_no_pickles(data):
    assert judge(data) == ""


def test_a_very_long_pickle_is_not_trusted_and_takes_little_time():
    start = time.monotonic()
    assert judge(b"\x80\x04" + b"N0" * 1_000_000 + RUNS_COMMAND) == PICKLE
    assert judge(b"\x80\x04" + b"N0" * 1_000_000 + b"N.") == PICKLE
    assert judge(b"c" * 2_000_000 + b"\n") == ""
    assert time.monotonic() - start < 5


@given(st.binary(max_size=200) | st.text("(.0123NRSVbcdegilopqrstu'\n\x80\x93\x94", max_size=60))
def test_any_bytes_can_be_judged(data):
    data = data if isinstance(data, bytes) else data.encode("latin-1")
    assert judge(data) in ("", PICKLE, OWN_PICKLE)
    assert judge(b"\x80\x04" + data) in ("", PICKLE, OWN_PICKLE)


@pytest.mark.parametrize("protocol", range(pickle.HIGHEST_PROTOCOL + 1))
@pytest.mark.parametrize(
    ("function", "name"),
    [
        (os.system, f"{os.system.__module__}.system"),
        (builtins.exec, "builtins.exec"),
        (os.remove, f"{os.remove.__module__}.remove"),
    ],
)
def test_a_call_that_no_data_needs_is_named(function, name, protocol):
    assert harmful_call(pickle.dumps(Calls(function, "echo harmless"), protocol)) == name


@pytest.mark.parametrize(
    "data",
    [
        b"S'\xe9'\n0" + RUNS_COMMAND,  # "pickletools" stops here
        b"\x80\x04N0" * 3 + RUNS_COMMAND,
        b"\x80\x04" + b"N0" * 200_000 + LONG[2:],  # after more steps than are read
        b"\x80\x04S'\xe9'\n0" + LONG[2:],
    ],
)
def test_a_call_after_what_can_be_read_is_named(data):
    assert harmful_call(data) == "posix.system"


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"text",
        b"import os\nos.system\n",
        OWN_OBJECT,
        b"cposix\nsystem\n.",  # it is named and not called
        pickle.dumps([1, "os system", {"posix": "system"}]),
        pickle.dumps(Calls(builtins.print, "harmless")),
        pickle.dumps(Calls(platform.node)),
        pickle.dumps(collections.OrderedDict(a=1)),
    ],
)
def test_other_pickles_call_nothing_of_that_kind(data):
    assert harmful_call(data) == ""


@given(st.binary(max_size=200) | st.text("(.0123NRSVbcdegilopqrstu'\n\x80\x93\x94", max_size=60))
def test_any_bytes_can_be_searched_for_calls(data):
    data = data if isinstance(data, bytes) else data.encode("latin-1")
    assert isinstance(harmful_call(data), str)
    assert isinstance(harmful_call(b"\x80\x04" + data), str)


# In a file


@pytest.mark.parametrize(
    "source",
    [
        f"import pickle\npickle.loads({RUNS_COMMAND!r})",
        f"import pickle\npickle.loads({RUNS_COMMAND.decode()!r}.encode())",
        "import pickle\npickle.loads(b'''" + RUNS_COMMAND.decode() + "''')",
        f"import pickle\npickle.loads({RUNS_COMMAND[:9]!r} + {RUNS_COMMAND[9:]!r})",
        f"import pickle\npickle.loads({LONG!r})",
        f"import pickle\npickle.loads({OWN_OBJECT[:9]!r} + {OWN_OBJECT[9:]!r})",
        f"import pickle\na = {RUNS_COMMAND[:9]!r}\npickle.loads(a + {RUNS_COMMAND[9:]!r})",
    ],
)
def test_a_pickle_in_a_file_is_reported(source):
    assert PICKLE in payloads(source)


def test_a_pickle_of_own_classes_is_not_reported():
    assert payloads(f"import pickle\npickle.loads({OWN_OBJECT!r})") == []
    others = (
        "import cloudpickle, socket, subprocess\ncloudpickle.loads(a)\nsubprocess.run(['true'])"
    )
    assert payloads(f"import pickle\npickle.loads({OWN_OBJECT!r})\n{others}") == []


def test_a_pickle_that_is_cut_off_is_reported():
    start = OWN_OBJECT[:9] + b"harmless text"
    assert payloads(f"import pickle\npickle.loads({start!r} + rest)") == [PICKLE]


@pytest.mark.parametrize(
    "use",
    [
        "exec(o.a)",
        "import os\ngetattr(os, o.a)()",
        "import runpy\nrunpy.run_path('a.txt')",
        "exec(open('a.txt').read())",
        "def broken(:",
    ],
)
def test_it_is_reported_if_the_file_could_run_what_is_in_it(use):
    source = f"import pickle\no = pickle.loads({OWN_OBJECT!r})\n{use}\n"
    assert payloads(source) == [OWN_PICKLE]


def test_many_of_them_do_not_keep_another_payload_out_of_the_report():
    own = f"pickle.loads({OWN_OBJECT!r})\n" * 300
    assert payloads(f"import pickle\n{own}pickle.loads({RUNS_COMMAND!r})") == [PICKLE]


def test_the_steps_are_those_that_python_knows():
    """A new format can bring new ways to name something."""
    assert max(step.proto for step in pickletools.opcodes) == 5
