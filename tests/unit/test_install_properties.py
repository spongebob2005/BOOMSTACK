"""What has to hold for every plan, whatever is in it: found by trying, not by examples."""

import json

from hypothesis import given, settings
from hypothesis import strategies as st

from boomstack.acquisition.integrity import compute_sri, parse_sri
from boomstack.ecosystems.pypi.index import PYPI_FILES
from boomstack.ecosystems.pypi.spec import canonical_name, is_exact_version, is_valid_name
from boomstack.installers.conflicts import files_of, find_conflicts, read_record
from boomstack.installers.gate import InstallError
from boomstack.installers.pip_check import changed, confirm
from boomstack.installers.pip_install import requirement
from boomstack.installers.pip_plan import read_report
from boomstack.installers.plan import InstallPlan, PlannedPackage
from boomstack.models import ArchiveContents, ArchiveFile
from boomstack.policy.engine import ACTIONS
from boomstack.report import dump_report, render_text
from boomstack.untrusted import parse_json
from tests.unit.test_pip_check import pip_report, planned
from tests.unit.test_tree_report import ASKED, conflict, names, scanned, tree

NAMES = ("app", "one", "two", "three", "four")
some_names = st.lists(st.sampled_from(NAMES), unique=True)
versions = st.sampled_from(("1.0", "2.0"))
contents = st.sampled_from((b"scanned", b"other"))
environments = st.dictionaries(
    st.sampled_from(NAMES), st.lists(versions, min_size=1, max_size=2).map(tuple)
)
packages = st.dictionaries(st.sampled_from(NAMES), st.tuples(versions, contents)).map(
    lambda found: [planned(name, *value) for name, value in found.items()]
)
text = st.text(max_size=20)


# The decision


@given(st.data())
@settings(max_examples=150, deadline=None)
def test_one_package_that_is_not_allowed_stops_all(data):
    chosen = data.draw(some_names)
    actions = {name: data.draw(st.sampled_from((*ACTIONS, "permit", "", None))) for name in chosen}
    scores = st.floats(0, 1, allow_nan=False)
    scans = [scanned(name, action, data.draw(scores)) for name, action in actions.items()]
    pairs = [conflict(name, "zed") for name in chosen if data.draw(st.booleans())]
    before = data.draw(environments)
    replaced = {scan.package: before.get(scan.package.name, ()) for scan in scans}
    report = tree(*scans, conflicts=pairs, replaced=replaced)

    found = {action if action in ACTIONS else "block" for action in actions.values()}
    if pairs:
        found.add("warn")
    expected = next((action for action in ("block", "warn") if action in found), "allow")
    decision = report["decision"]
    assert decision["action"] == expected
    assert (decision["effective_action"] == "allow") == (expected == "allow")
    assert (report["exit_code"] == 0) == (expected == "allow")
    assert (decision["decided_by"] is None) == (expected == "allow")
    if expected != "allow":
        assert decision["decided_by"]["name"] in chosen
    # No package is left out, whatever was decided.
    assert sorted([*names(report), *({"app"} & set(chosen))]) == sorted(chosen)
    assert parse_json(dump_report(report).encode()) == json.loads(dump_report(report))
    assert expected.upper() in render_text(report)


# The plan

wrong = st.one_of(st.none(), st.booleans(), st.integers(), text, st.lists(text, max_size=2))


@given(st.data())
@settings(max_examples=300, deadline=None)
def test_a_plan_that_is_accepted_is_a_safe_one(data):
    """Whatever is changed in pip's answer, it is refused or still names files on PyPI."""
    entries = json.loads(pip_report(planned("app"), planned("one")))
    entries["environment"] = {"python_version": "3.12"}
    entries["install"][1]["requested"] = False
    url = f"{PYPI_FILES}/packages/"
    for entry in entries["install"]:
        name = entry["metadata"]["name"]
        entry["download_info"]["url"] = f"{url}{name}-1.0-py3-none-any.whl"
        entry["metadata"]["requires_dist"] = ["one; extra == 'x'", "two[y]>=1"]
    for _ in range(data.draw(st.integers(0, 3))):
        place = entries
        while True:
            key = data.draw(st.sampled_from(sorted(place) if isinstance(place, dict) else [0, 1]))
            inner = place[key]
            if not isinstance(inner, dict | list) or not inner or data.draw(st.booleans()):
                break
            if isinstance(inner, list) and len(inner) < 2:
                break
            place = inner
        near = st.sampled_from(
            (
                f"{url}app-1.0-py3-none-any.whl#x",
                f"{url}app-1.0.tar.gz",
                "https://files.pythonhosted.org.example/app-1.0-py3-none-any.whl",
                *("one", "App", "-e", "1.0 --pre", "1.0\n2.0", "2.0"),
            )
        )
        place[key] = data.draw(st.one_of(wrong, near))
    try:
        plan = read_report(json.dumps(entries).encode(), ASKED.spec)
    except ValueError:
        return
    assert len({package.name for package in plan.packages}) == len(plan.packages)
    assert [p.name for p in plan.packages if p.requested] in ([], [ASKED.spec.name])
    assert not {package.name for package in plan.packages} & set(plan.kept)
    for package in plan.packages:
        assert is_valid_name(package.name)
        assert package.name == canonical_name(package.name)
        assert is_exact_version(package.version)
        assert package.url.startswith(f"{PYPI_FILES}/")
        assert package.url.endswith(".whl")
        assert len(parse_sri(package.integrity)["sha256"]) == 1
        line = requirement(package)
        assert line.isprintable()
        assert line.count(" ") == 1
        assert " --hash=sha256:" in line


@given(st.binary(max_size=60))
def test_bytes_that_are_no_report_are_refused(raw):
    try:
        read_report(raw, ASKED.spec)
    except (ValueError, RecursionError):
        return
    raise AssertionError("it was accepted")


@given(name=text, version=text, integrity=text)
def test_a_requirement_is_one_line_for_one_file(name, version, integrity):
    integrity = integrity or compute_sri(b"x", "sha256")
    package = PlannedPackage(name, version, "a.whl", "", integrity, True)
    try:
        line = requirement(package)
    except InstallError:
        return
    assert line == f"{name}=={version} --hash=sha256:{parse_sri(integrity)['sha256'][0].hex()}"
    assert line.isprintable()


# The install


@given(plan=packages, said=packages, before=environments, after=environments)
@settings(max_examples=400)
def test_an_install_passes_only_if_exactly_the_plan_is_in_place(plan, said, before, after):
    check = confirm(InstallPlan(tuple(plan), (), "pip 26.3"), pip_report(*said), before, after)
    files = {package.name: (package.file_name, package.integrity) for package in plan}
    exact = (
        files == {package.name: (package.file_name, package.integrity) for package in said}
        and all(after.get(package.name) == (package.version,) for package in plan)
        and {n: v for n, v in before.items() if n not in files}
        == {n: v for n, v in after.items() if n not in files}
    )
    assert check.status == ("passed" if exact else "failed")


@given(packages, environments)
def test_the_plan_itself_passes(plan, before):
    if plan:
        after = {**before, **{package.name: (package.version,) for package in plan}}
        made = InstallPlan(tuple(plan), (), "pip 26.3")
        assert confirm(made, pip_report(*plan), before, after).status == "passed"
        assert set(changed(before, after)) <= {package.name for package in plan}


# Files in the same place

PLACES = ("module a", "module b", "file b", "command a")
some_files = st.dictionaries(st.sampled_from(PLACES), st.sampled_from(("", "1", "2")))


@given(wheels=st.lists(some_files, max_size=5), installed=some_files)
@settings(max_examples=300)
def test_no_file_is_written_over_another_one_unnoticed(wheels, installed):
    owners = {place: ("zed", digest) for place, digest in installed.items()}
    made = [(planned(name), files) for name, files in zip(NAMES, wheels, strict=False)]
    found = find_conflicts(made, lambda wanted: {p: owners[p] for p in owners.keys() & wanted})
    for place in PLACES:
        there = [files[place] for files in (installed, *wheels) if place in files]
        differ = len(there) > 1 and (len(set(there)) > 1 or "" in there)
        named = [c for c in found if c.package in [p for p, files in made if place in files]]
        assert not differ or named
    shared = [p for p in PLACES if sum(p in files for files in (installed, *wheels)) > 1]
    assert shared or found == ()


@given(st.lists(text, max_size=4))
def test_any_path_has_a_place_and_any_list_of_files_can_be_read(paths):
    contents = ArchiveContents("", tuple(ArchiveFile(path, 1, "file", text=path) for path in paths))
    kinds = ("module ", "file ", "command ", "data file ")
    assert all(place.startswith(kinds) for place in files_of(contents))
    for place, digest in read_record("\n".join(paths)).items():
        assert place.startswith(kinds)
        assert isinstance(digest, str)
