import pytest

from boomstack.features.python_files import Compiled, Module, PythonFiles
from boomstack.models import ArchiveFile


def files(*paths, links=(), hard=(), moved=str):
    entries = [ArchiveFile(path, 1, "file", text=path) for path in paths]
    entries += [ArchiveFile(path, 0, "symlink", link_target=to) for path, to in dict(links).items()]
    entries += [ArchiveFile(path, 0, "hardlink", link_target=to) for path, to in dict(hard).items()]
    return PythonFiles(entries, moved)


# Paths


def test_every_copy_of_a_file_is_kept():
    found = files("a/B.py", "a/b.py", "a/B.py", "c.py")
    assert found.paths() == ["a/B.py", "c.py"]
    assert [copy.path for copy in found.copies("A/b.PY")] == ["a/B.py", "a/b.py", "a/B.py"]
    assert found.spelled("a/b.py") == "a/B.py"
    assert found.spelled("d.py") is None
    assert found.copies("d.py") == []


def test_paths_are_those_after_the_installation():
    found = files("x/a.py", "a.py", moved=lambda path: path.removeprefix("x/"))
    assert [copy.path for copy in found.copies("a.py")] == ["x/a.py", "a.py"]


def test_folders_and_devices_are_no_files():
    entries = [ArchiveFile("a.py", 0, "directory"), ArchiveFile("b.py", 0, "other")]
    assert PythonFiles(entries, str).paths() == []


@pytest.mark.parametrize(
    ("links", "path", "real"),
    [
        ({"a.py": "b.txt"}, "a.py", "b.txt"),
        ({"d/a.py": "../b.txt"}, "d/a.py", "b.txt"),
        ({"d/a.py": "..\\b.txt"}, "d/a.py", "b.txt"),
        ({"A.py": "c.py", "c.py": "./b.txt"}, "a.py", "b.txt"),
        ({"d": "."}, "d/d/b.txt", "b.txt"),
        ({"d": "."}, "d/../b.txt", None),
        ({"a.py": "../b.txt"}, "a.py", None),
        ({"a.py": "/b.txt"}, "a.py", None),
        ({"a.py": "C:\\b.txt"}, "a.py", None),
        ({"a.py": "a.py"}, "a.py", None),
        ({"a.py": "c.py", "c.py": "a.py"}, "a.py", None),
        ({}, "b.txt", "b.txt"),
    ],
)
def test_links_are_followed(links, path, real):
    found = files("b.txt", links=links)
    assert found.real_path(path) == real
    assert found.spelled(path) == real
    assert len(found.copies(path)) == (real is not None)


def test_a_file_behind_a_link_with_the_name_of_a_module_is_source():
    found = files("b.txt", "c.txt", "d.PY", links={"a.py": "b.txt"}, hard={"e.py": "c.txt"})
    assert [found.is_source(path) for path in ("b.txt", "c.txt", "d.PY", "e")] == [
        *(True, True, True, False)
    ]
    assert not files("b.txt", links={"a.txt": "b.txt"}).is_source("b.txt")


def test_a_hard_link_names_another_entry_of_the_archive():
    moved = lambda path: path.removeprefix("x/")  # noqa: E731
    assert (
        files("x/c.txt", hard={"x/d/e.py": "x/./c.txt"}, moved=moved).spelled("d/e.py") == "c.txt"
    )


def test_the_folders_that_a_package_has():
    found = files("A/b/c.py", links={"d": "A", "out": "../x"})
    assert found.existing(["a", "d/b", "", "x", "../x", "out"]) == ["a", "A/b", ""]


@pytest.mark.parametrize(
    ("path", "folder", "expected"),
    [
        ("a.py", "", ["a.py"]),
        ("a.py", "d", ["a.py", "d/a.py"]),  # from where it is run, or from where it is
        ("../a.py", "d", ["a.py"]),
        ("d\\x.txt", "", ["d/x.txt"]),
        ("x.txt", "", ["d/x.txt", "e/x.txt"]),  # the code worked out the folder
        ("../q/../d/x.txt", "", ["d/x.txt"]),
        ("LICENSE", "", ["LICENSE"]),
        ("README", "", []),  # only a word
        ("q/README", "", ["d/q/README"]),
        ("/a.py", "", []),
        ("~/a.py", "", []),
        ("c:/a.py", "", []),
        ("", "", []),
        ("z.py", "", []),
    ],
)
def test_the_files_that_a_path_in_the_code_can_mean(path, folder, expected):
    paths = ("a.py", "d/a.py", "d/x.txt", "e/x.txt", "LICENSE", "d/README", "d/q/README")
    assert files(*paths).named(path, folder) == expected
    assert files(*paths, links={"link": "a.py"}).named(path, folder) == expected


def test_a_name_that_very_many_files_have_means_none_of_them():
    found = files(*(f"{number}/a.txt" for number in range(30)))
    assert found.named("a.txt", "") == []
    assert found.named("7/a.txt", "") == ["7/a.txt"]


# Modules

PACKAGE = ("p/__init__.py", "p/m.py", "p/q/__init__.py", "p/q/n.py", "s.py", "ns/t.py")


@pytest.mark.parametrize(
    ("folder", "name", "expected"),
    [
        ("", "s", Module(("s.py",), ("s.py",))),
        ("", "S", Module(("s.py",), ("s.py",))),  # as on Windows and macOS
        ("", "s.x.y", Module(("s.py",), ("s.py",), ("x", "y"))),
        ("", "p", Module(("p/__init__.py",), ("p/__init__.py",))),
        ("", "p.m", Module(("p/__init__.py", "p/m.py"), ("p/m.py",))),
        ("", "p.x", Module(("p/__init__.py",), ("p/__init__.py",), ("x",))),
        (
            *("", "p.q.n.f"),
            Module(("p/__init__.py", "p/q/__init__.py", "p/q/n.py"), ("p/q/n.py",), ("f",)),
        ),
        ("p", "q", Module(("p/q/__init__.py",), ("p/q/__init__.py",))),
        ("", "ns.t", Module(("ns/t.py",), ("ns/t.py",))),
        ("", "x", None),
        ("x", "s", None),
    ],
)
def test_what_a_dotted_name_loads(folder, name, expected):
    assert files(*PACKAGE).module(folder, name.split(".")) == expected


def test_every_file_that_can_be_the_module_counts():
    found = files("a.py", "a.pyw", "a.cpython-312-x86_64-linux-gnu.so", "a.pyd", "a/__init__.py")
    assert len(found.module("", ["a"]).files) == 5


def test_modules_behind_links_are_found():
    found = files("d/x.py", "b.txt", links={"p": "d", "p2.py": "b.txt", "out": "../.."})
    assert found.module("", ["p", "x"]).files == ("d/x.py",)
    assert found.module("", ["p2"]).files == ("b.txt",)
    assert found.module("out", ["x"]) is None
    # A file whose text is somewhere else still counts.
    found = files("m.py", links={"a.py": "/x.py", "m": "/x"})
    assert found.module("", ["a"]).files == ("a.py",)
    assert found.module("", ["m", "x"]) == Module(("m.py",), ("m.py",), ("x",))


@pytest.mark.parametrize("path", ["a.txt", "a", "a.b.py", "a.py.txt"])
def test_files_that_are_no_modules(path):
    assert files(path).module("", ["a"]) is None


def test_where_a_module_is_looked_for():
    found = files(
        *("a.py", "lib/a.py", "lib/b.py", "p/__init__.py", "p/c.py", "lib/json.py"),
        "lib/q/__init__.py",
    )

    def paths(name, *folders, **how):
        modules = found.find_module((name,), folders, **how)
        return [path for module in modules for path in module.files]

    assert paths("a", "") == ["a.py"]
    assert paths("a", "", "lib") == ["a.py", "lib/a.py"]
    assert paths("b", "") == ["lib/b.py"]  # a folder that something may add
    assert paths("q", "") == ["lib/q/__init__.py"]
    assert paths("a", "", anywhere=True) == ["a.py", "lib/a.py"]
    assert paths("c", "") == []
    assert paths("c", "", in_packages=True) == ["p/c.py"]
    assert paths("c", "", anywhere=True) == ["p/c.py"]
    assert paths("json", "", anywhere=True) == []  # Python has its own
    assert paths("json", "lib") == ["lib/json.py"]


def test_compiled_files_are_listed_with_their_source():
    found = files(
        *("a.py", "a.pyc", "b.pyc", "__pycache__/a.cpython-312.pyc"),
        *("__pycache__/c.cpython-312.pyc", "d.pyo", "e/f.pyc"),
    )
    assert found.compiled == [
        Compiled("a.pyc", "a.py", False),
        Compiled("b.pyc", "", False),
        Compiled("__pycache__/a.cpython-312.pyc", "a.py", True),
        Compiled("__pycache__/c.cpython-312.pyc", "", True),
        Compiled("d.pyo", "", False),
        Compiled("e/f.pyc", "", False),
    ]
    assert found.module("e", ["f"]).files == ("e/f.pyc",)
    assert found.module("", ["b"]).files == ("b.pyc",)
    assert found.module("", ["c"]) is None  # Python does not look there without the source
