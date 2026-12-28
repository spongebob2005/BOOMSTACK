"""Files that two packages would both put in the same place."""

import base64
import hashlib

import pytest

from boomstack.config import load_config
from boomstack.ecosystems.pypi.wheel import read_wheel
from boomstack.installers.conflicts import Conflict, files_of, find_conflicts, read_record
from boomstack.installers.pip_check import PackageFolders
from boomstack.installers.plan import PlannedPackage
from boomstack.models import ArchiveContents, ArchiveFile
from tests.fixtures.pip_environment import install_by_hand, make_wheel
from tests.fixtures.python_packages import file_url


def package(name: str) -> PlannedPackage:
    file = f"{name}-1.0-py3-none-any.whl"
    return PlannedPackage(name, "1.0", file, file_url(file), "sha256-AAAA", False)


def files(content: dict[str, bytes], name: str = "demo") -> dict[str, str]:
    return files_of(read_wheel(make_wheel(name, "1.0", files=content), load_config().limits))


def without_folders(places: dict[str, str]) -> dict[str, str]:
    return {place: digest for place, digest in places.items() if digest != "folder"}


def sha256(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def conflicts(*wheels: tuple[str, dict[str, bytes]], installed=None) -> list[tuple]:
    owners = installed or {}
    found = find_conflicts(
        [(package(name), files(content, name)) for name, content in wheels],
        lambda places: {place: owners[place] for place in owners.keys() & places},
    )
    return [(c.package.name, c.other, c.what, c.count) for c in found]


@pytest.mark.parametrize(
    ("path", "place"),
    [
        ("Demo/A.py", "module demo.a"),
        ("demo-1.0.data/purelib/demo/a.py", "module demo.a"),
        ("demo-1.0.data/platlib/demo/a.py", "module demo.a"),
        ("demo-1.0.data/data/Lib/site-packages/demo/a.py", "module demo.a"),
        ("demo-1.0.data/data/lib/python3.12/site-packages/demo/a.py", "module demo.a"),
        ("demo-1.0.data/data/lib64/python3.14t/site-packages/demo/a.py", "module demo.a"),
        ("demo/__init__.py", "module demo"),
        ("demo/__init__.pyc", "module demo"),
        ("demo/a.pyd", "module demo.a"),
        ("demo/a.cpython-312-x86_64-linux-gnu.so", "module demo.a"),
        ("demo/a.pyi", "file demo/a.pyi"),
        ("demo.libs/a.so", "file demo.libs/a.so"),
        ("demo/__pycache__/a.cpython-312.pyc", "file demo/__pycache__/a.cpython-312.pyc"),
        ("demo-1.0.data/scripts/Tool", "command tool"),
        ("demo-1.0.data/scripts/tool.exe", "command tool"),
        ("demo-1.0.data/data/bin/tool", "command tool"),
        ("demo-1.0.data/data/Scripts/tool.exe", "command tool"),
        ("demo-1.0.data/data/share/bin/tool", "data file share/bin/tool"),
        ("demo-1.0.data/data/etc/tool.conf", "data file etc/tool.conf"),
    ],
)
def test_where_a_file_of_a_wheel_goes(path, place):
    assert without_folders(files({path: b"X = 1\n"})) == {place: sha256(b"X = 1\n")}


def test_commands_that_pip_makes_count_and_metadata_does_not():
    points = b"[console_scripts]\nTool = a:b\n[gui_scripts]\nwindow=a:c\n[other]\nx = a:d\n"
    folder = "demo-1.0.dist-info"
    found = files({f"{folder}/entry_points.txt": points, f"{folder}/NOTE.txt": points, "a.py": b""})
    assert found == {
        "command tool": sha256(b"a:b"),
        "command window": sha256(b"a:c"),
        "module a": sha256(b""),
    }


def test_what_nobody_has_read_is_unknown_and_a_folder_is_nothing():
    names = ("demo/big.py", "demo-1.0.dist-info/entry_points.txt")
    unread = [ArchiveFile(name, 9, "file") for name in names]
    found = files_of(ArchiveContents("", (ArchiveFile("demo", 0, "dir"), *unread)))
    assert without_folders(found) == {"module demo.big": ""}


def test_only_modules_are_in_shared_folders():
    assert set(files({"demo.libs/a.so": b""})) == {"file demo.libs/a.so"}
    assert files({"a/b.py": b""}) == {"module a.b": sha256(b""), "module a": "folder"}


def test_a_long_path_stays_different_and_short():
    names = [f"{'d' * 3000}/{number}.py" for number in range(3)]
    found = without_folders(files({name: b"" for name in names}))
    assert len(found) == 3
    assert max(map(len, found)) < 300


def test_the_hash_is_that_of_the_bytes_also_if_a_text_is_not_valid():
    content = "# caf\u00e9\n".encode("latin-1")
    assert without_folders(files({"demo/a.py": content})) == {"module demo.a": sha256(content)}


@pytest.mark.parametrize(
    ("row", "place"),
    [
        ("Demo/a.py", "module demo.a"),
        ("Demo\\a.py", "module demo.a"),
        ('"demo/a,b.py"', "module demo.a,b"),
        ("../../Scripts/Tool.exe", "command tool"),
        ("../../../bin/tool", "command tool"),
        ("../../../etc/tool.conf", "data file etc/tool.conf"),
    ],
)
def test_where_a_file_that_is_installed_is(row, place):
    digest = base64.urlsafe_b64encode(hashlib.sha256(b"x").digest()).rstrip(b"=").decode()
    found = read_record(f"{row},sha256={digest},1\n")
    assert without_folders(found) == {place: sha256(b"x")}


def test_a_list_of_files_that_makes_no_sense_is_read_as_far_as_it_does():
    lines = (
        "",
        ",",
        "a.py",
        "b.py,",
        "c.py,md5=AAAA,1",
        "d.py,sha256=%%%,1",
        "demo-1.dist-info/X,,",
    )
    assert read_record("\n".join(lines)) == {"module b": "", "module c": "", "module d": ""}
    assert read_record("a.py," + "x" * 200_000) == {}


def test_two_packages_with_the_same_place():
    one, two = {"one.py": b"1", "shared.py": b"1"}, {"two.py": b"1", "Shared.py": b"2"}
    assert conflicts(("one", one), ("two", two)) == [("two", "one", "module shared", 1)]
    assert conflicts(("one", one), ("one", two)) == []
    more = {"shared.py": b"2", "one.py": b"2"}
    assert conflicts(("one", one), ("two", more)) == [("two", "one", "module shared", 2)]


@pytest.mark.parametrize("path", ["shared/__init__.py", "shared.pyd", "SHARED.abi3.so"])
def test_a_module_that_python_takes_before_the_other_one(path):
    found = conflicts(("one", {"shared.py": b"1"}), ("two", {path: b"2"}))
    assert found == [("two", "one", "module shared", 1)]
    assert conflicts(("one", {"shared/a.py": b"1"}), ("two", {"shared/b.py": b"2"})) == []


@pytest.mark.parametrize("path", ["shared/__init__.py", "shared.py", "shared/sub/__init__.py"])
def test_a_module_that_takes_the_place_of_a_shared_folder(path):
    one, two = {"shared/sub/a.py": b"1"}, {path: b"2", "shared/sub/b.py": b"2"}
    what = "module shared.sub" if "sub" in path else "module shared"
    assert conflicts(("one", one), ("two", two)) == [("two", "one", what, 1)]
    assert conflicts(("two", two), ("one", one)) == [("one", "two", what, 1)]
    installed = {
        place: ("one", digest) for place, digest in read_record("shared/sub/a.py,,").items()
    }
    assert conflicts(("two", two), installed=installed) == [("two", "one", what, 1)]
    assert conflicts(("one", one), ("two", {path: b"", "shared/sub/b.py": b"2"})) == []


def test_many_folders_in_each_other_do_not_count():
    assert len(files({f"{'d/' * 5000}{number}.py": b"" for number in range(20)})) < 30


def test_the_same_content_does_no_harm():
    assert conflicts(("one", {"tests/__init__.py": b""}), ("two", {"tests/__init__.py": b""})) == []


def test_content_that_nobody_has_seen_is_not_taken_for_the_same():
    unknown = {"module a": ""}
    found = find_conflicts([(package("one"), unknown), (package("two"), unknown)], lambda _: {})
    assert found == (Conflict(package("two"), "one", "module a", 1),)


def test_a_package_that_is_installed():
    owners = {"module helper": ("helper", sha256(b"good")), "module x": ("x", "")}
    evil = {"evil.py": b"", "helper.py": b"evil"}
    assert conflicts(("evil", evil), installed=owners) == [("evil", "helper", "module helper", 1)]
    assert conflicts(("evil", {"helper.py": b"good"}), installed=owners) == []


def test_each_pair_is_named_once():
    shared = {f"shared/{number}.py": b"1" for number in range(50)}
    other = {name: b"2" for name in shared}
    found = conflicts(("one", shared), ("two", other), ("three", other))
    assert found == [("two", "one", "module shared.0", 50), ("three", "one", "module shared.0", 50)]


def test_the_owners_in_an_environment(tmp_path):
    helper = install_by_hand(tmp_path, "helper", "1.0")
    (helper / "RECORD").write_text("helper.py,sha256=AAAA,1\nother.py,,\n", encoding="utf-8")
    old = install_by_hand(tmp_path, "app", "0.9")
    (old / "RECORD").write_text("app.py,,\n", encoding="utf-8")
    (install_by_hand(tmp_path, "bare", "1.0") / "RECORD").unlink()
    folders = PackageFolders((tmp_path, tmp_path / "missing"))
    wanted = {"module helper", "module app", "module new"}
    assert folders.owners(wanted, besides={"app"}) == {"module helper": ("helper", "000000")}
    assert folders.owners(wanted, besides=set())["module app"] == ("app", "")
