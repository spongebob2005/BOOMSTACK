import sys

import pytest
from packaging.tags import Tag, sys_tags

from boomstack.ecosystems.pypi.target import PythonTarget

BEST, GOOD, OTHER = (
    Tag("cp312", "cp312", "win_amd64"),
    Tag("py3", "none", "any"),
    Tag("x", "y", "z"),
)
TARGET = PythonTarget.of("test", (3, 12, 2), [BEST, GOOD])


def test_the_best_matching_tag_counts():
    assert TARGET.rank([OTHER, GOOD, BEST]) == 0
    assert TARGET.rank([GOOD]) == 1
    assert TARGET.rank([OTHER]) is None
    assert TARGET.rank([]) is None


@pytest.mark.parametrize(
    ("requirement", "fits"),
    [
        (None, True),
        (">=3.8", True),
        (">=3.8,!=3.9.*", True),
        ("~=3.11", True),
        (">=3.13", False),
        ("<3.12", False),
        ("==3.12", False),  # this is 3.12.2
        # pip installs a file whose requirement it cannot read.
        ("three", True),
        ("3.8", True),
        (">=" + "9" * 5000, True),
    ],
)
def test_requires_python(requirement, fits):
    assert TARGET.satisfies(requirement) is fits


def test_the_running_python():
    target = PythonTarget.running()
    assert target.version.release == sys.version_info[:3]
    assert target.rank([next(iter(sys_tags()))]) == 0
    assert target.rank([Tag("py3", "none", "any")]) is not None
    assert ".".join(map(str, sys.version_info[:3])) in target.label
