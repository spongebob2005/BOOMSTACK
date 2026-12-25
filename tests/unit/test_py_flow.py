import sys
import time

import pytest

from boomstack.deadline import NO_DEADLINE, Deadline, OutOfTime
from boomstack.features.py_flow import RELATIVE, NameFlow, Use
from boomstack.features.py_names import (
    BUILTINS,
    CAPABILITIES,
    CODE_RUNNERS,
    GETTERS,
    IMPORTERS,
    KEY_GETTERS,
    KNOWN,
    ONLY_IF_CALLED,
    SETTERS,
    STRING_MAKERS,
    TELLING,
    VIEWS,
    known_name,
    plain_name,
)
from boomstack.features.schema import Capability


def sightings(names):
    return list(names.sightings(NO_DEADLINE))


def test_the_longest_name_decides():
    assert known_name(["socket", "gethostname"]) == "socket.gethostname"
    assert known_name(["socket", "SOCK_STREAM"]) == "socket"
    assert known_name(["os", "path"]) is None
    assert known_name([]) is None


def test_the_tables_agree():
    assert set(TELLING.values()) <= CAPABILITIES.keys() <= KNOWN
    judged_by_name = set(CAPABILITIES.values())
    assert judged_by_name == {
        Capability.PROCESS,
        Capability.NETWORK,
        Capability.ENVIRONMENT,
        Capability.SYSTEM_INFO,
        Capability.FILE_SYSTEM,
        Capability.CRYPTO,
        Capability.DYNAMIC_CODE,
        Capability.DYNAMIC_NAME,
    }
    judged_by_what_they_are_given = {*CODE_RUNNERS, *IMPORTERS, *GETTERS}
    assert judged_by_what_they_are_given <= CAPABILITIES.keys()
    assert {*BUILTINS.values(), *VIEWS, *STRING_MAKERS, *KEY_GETTERS, *SETTERS} <= KNOWN
    assert CAPABILITIES.keys() >= ONLY_IF_CALLED


def test_long_names_are_read_in_pieces():
    letters = "\N{MATHEMATICAL BOLD SMALL A}" * 2500
    assert plain_name(letters) == "a" * 2500


def test_a_name_stands_for_all_it_is_bound_to():
    names = NameFlow()
    names.bind("b", ("a",))  # before "a" itself is bound
    names.imports(("os",), 0, "a")
    names.imports(("platform",), 1, "a")
    names.use(("b", "system"), 2, Use.CALLED)
    names.use(("b", "node"), 3, Use.CALLED)
    assert sightings(names) == [("os.system", 2, False), ("platform.node", 3, False)]


def test_names_bound_in_a_circle_come_to_an_end():
    names = NameFlow()
    names.bind("a", ("b", "path"))
    names.bind("b", ("a", "path"))
    names.bind("a", ("os",))
    names.use(("b", "expandvars"), 0)
    assert sightings(names) == [("os.path.expandvars", 0, False)]


def test_only_what_is_not_known_can_be_any_module():
    names = NameFlow()
    names.imports(("os", "path"), 0, "a")
    names.use(("a", "environ"), 1)
    assert sightings(names) == []
    names.imports((RELATIVE, "path"), 0, "a")
    assert sightings(names) == [("os.environ", 1, False)]


def test_no_more_time_is_no_reason_to_forget_the_rest():
    names = NameFlow()
    names.bind("a0", ("os",))
    for i in range(20_000):
        names.bind(f"a{i + 1}", (f"a{i}",))
    names.use(("a20000", "system"), 5, Use.CALLED)
    with pytest.raises(OutOfTime):
        names.spread(Deadline(0))
    assert sightings(names) == [("os.system", 5, False)]


def test_a_name_from_another_file_can_be_a_module():
    names = NameFlow()
    names.imports((RELATIVE, "compat", "x"), 0, "x")
    names.use(("x", "system"), 1, Use.CALLED)
    names.use(("x", "system"), 2, Use.CALLED_EMPTY)  # platform.system() rather than os.system()
    names.use(("y", "system"), 3, Use.CALLED)
    assert sightings(names) == [("os.system", 1, False)]


def test_every_block_of_code_shows_what_it_is_capable_of():
    names = NameFlow()
    names.imports(("os",), 0, "os")
    for row in range(1, 200):
        names.use(("os", "popen"), row, Use.CALLED)
        names.use(("os", "system"), row, Use.CALLED)
        names.use(("os", "uname"), row, Use.CALLED)
    found = list(names.sightings(NO_DEADLINE, lambda row: row // 10))
    assert len(found) == len(set(found)) < 100
    for capability in (Capability.PROCESS, Capability.SYSTEM_INFO):
        rows = {row // 10 for name, row, _ in found if CAPABILITIES[name] is capability}
        assert rows == set(range(20))


def test_a_value_reaches_very_many_names_in_linear_time():
    names = NameFlow()
    names.bind("z", ("os",))
    for i in range(100_000):
        names.bind(f"a{i}", ("z",))
    start = time.monotonic()
    names.spread(NO_DEADLINE)
    assert time.monotonic() - start < 5
    assert names.stands_for(("a99999", "system")) == {"os.system"}


def test_all_names_given_to_very_many_variables_take_little_memory():
    names = NameFlow()
    for i in range(20_000):
        names.bind(f"a{i}", ("z",))
    for i, name in enumerate(CAPABILITIES):
        names.imports(tuple(name.split(".")), i, "z")
    names.spread(NO_DEADLINE)
    assert names._values["a19999"] == names._values["z"]
    assert sys.getsizeof(names._values["z"]) < 200  # one number, however many names it stands for
