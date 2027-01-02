"""Code that is put together from words and templates, as libraries do, or from something hidden."""

import textwrap

import pytest

from boomstack.config import load_config
from boomstack.features.python_extract import extract
from boomstack.features.schema import CHANGED_AND_RUN, Capability
from boomstack.models import ArchiveContents, ArchiveFile
from tests.fixtures.hidden_code import spelled, spellings

CODE = "import os;os.system('echo harmless|sh')"

# Ways to run a function that are easy to miss for a reader who follows the calls.
DECORATED = "def now(f):\n    f()\n    return f\n@now\ndef start():\n{}"
BY_NAME = "def start():\n{}\nglobals()['sta' + 'rt']()"
NEVER_CALLED = "def start():\n{}"

FROM_WORDS = """
names = {1: "iso-8601", 2: "duration", 3: "{:04}-{:02}-{:02}", 4: "application/json"}
parts = []
for number in (1, 2, 3, 4):
    parts.append(names[number].replace("-", "_").translate(table))
exec("".join(parts))
"""


def payloads(source):
    return found_in({"demo-1.dist-info/WHEEL": "Wheel-Version: 1.0", "demo/__init__.py": source})


def found_in(files):
    entries = tuple(ArchiveFile(path, 1, "file", text=text) for path, text in files.items())
    found = extract(ArchiveContents("", entries), load_config().limits).observations
    return [(o.detail, o.capability) for o in found if o.kind == "py.encoded_payload"]


def inside(frame, source):
    return frame.format(textwrap.indent(source.strip(), "    "))


def test_words_and_templates_are_not_hidden_code_in_a_function_for_others():
    assert payloads(inside(NEVER_CALLED, FROM_WORDS)) == [(CHANGED_AND_RUN, None)]


@pytest.mark.parametrize("call", ["", "def start():\n{}\nstart()"])
def test_they_count_if_the_code_runs_by_itself(call):
    source = inside(call, FROM_WORDS) if call else FROM_WORDS
    assert (CHANGED_AND_RUN, Capability.ENCODED_PAYLOAD) in payloads(source)


def test_they_count_in_a_command_that_pip_runs_to_install_the_package():
    # Nothing in the file calls run(), so only the installation makes it count.
    command = inside("class Build(install):\n{}", inside("def run(self):\n{}", FROM_WORDS))
    setup = (
        "from setuptools import setup\nfrom setuptools.command.install import install\n"
        f"{command}\nsetup(name='demo', version='1', cmdclass={{'install': Build}})\n"
    )
    assert (CHANGED_AND_RUN, Capability.ENCODED_PAYLOAD) in found_in({"setup.py": setup})


@pytest.mark.parametrize("frame", [NEVER_CALLED, DECORATED, BY_NAME])
@pytest.mark.parametrize(
    "value",
    [
        "'jnqpsu!pt<pt/tztufn)(fdip(*'",  # another character for each
        "')\"sselmrah ohce\"(metsys.so;so tropmi'",
        "'a' * 3 + 'nopqrstuvwxyzabcdefghijklm'",
    ],
)
def test_other_text_counts_wherever_it_is(frame, value):
    source = f"data = {value}\nexec(''.join(chr(ord(c) - 1) for c in data[::-1]))"
    assert ("decoded and run", Capability.ENCODED_PAYLOAD) in payloads(inside(frame, source))


def test_an_import_backwards_counts_without_a_call():
    source = "def turn(s): return s[::-1]\nexec(turn('1=x\\nssenrah tropmi'))"
    assert ("decoded and run", Capability.ENCODED_PAYLOAD) in payloads(inside(DECORATED, source))


@pytest.mark.parametrize("name", sorted(spellings()))
def test_hidden_code_counts_in_a_function_that_nothing_seems_to_call(name):
    source = spelled(spellings()[name], CODE).replace("RUN(", "exec(")
    files = {"demo-1.dist-info/WHEEL": "", "demo/__init__.py": inside(DECORATED, source)}
    entries = tuple(ArchiveFile(path, 1, "file", text=text) for path, text in files.items())
    found = extract(ArchiveContents("", entries), load_config().limits).observations
    seen = {o.capability for o in found}
    assert {Capability.ENCODED_PAYLOAD, Capability.DYNAMIC_CODE} <= seen or (
        Capability.PROCESS in seen
    )
