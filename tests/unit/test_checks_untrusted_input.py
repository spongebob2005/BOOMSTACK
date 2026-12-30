"""Property tests of the checks for dependencies, build records, lists of files and secrets.

Whatever a package or a registry says, each of them answers in one of its documented ways. Some
tests also compare the answer with a second, plainer way to get it.
"""

import hashlib
import json
from base64 import urlsafe_b64encode
from datetime import UTC, datetime, timedelta
from functools import cmp_to_key

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from boomstack.acquisition.unpack import read_archive
from boomstack.config import load_config
from boomstack.deadline import NO_DEADLINE
from boomstack.ecosystems.earlier import version_before
from boomstack.ecosystems.npm.lockfile import read_lockfile, registry_name
from boomstack.ecosystems.npm.spec import is_preview, version_order
from boomstack.ecosystems.pypi.record import RecordTooLong, UnreadableRecord, compare
from boomstack.features import js_ast
from boomstack.features.gyp import GypCommand, NotRead, gyp_commands
from boomstack.features.js_ast import analyse_js
from boomstack.features.known_places import PLACE_CAPABILITIES, known_places
from boomstack.features.npm_extract import extract
from boomstack.features.package_files import Copy, PackageFiles
from boomstack.features.patterns import without_autoconf_lists
from boomstack.features.py_ast import analyse_python
from boomstack.features.schema import Capability, Observation
from boomstack.features.scripts import analyse_scripts
from boomstack.features.sending import sends
from boomstack.models import PackageIdentity, Release, Timestamp
from boomstack.plugins.base import AnalysisContext, run_plugins
from boomstack.plugins.builtin.dependency_risk import DependencyRiskPlugin
from boomstack.plugins.builtin.secret_exfiltration import SecretExfiltrationPlugin
from tests.conftest import REGISTRY
from tests.fixtures.build_fixtures import Member, make_tgz
from tests.fixtures.zip_builder import ZipMember, make_zip
from tests.strategies import FUZZ, json_values

LIMITS = load_config().limits
NOW = datetime(2026, 12, 9, tzinfo=UTC)
ANY = st.text(max_size=12)


def made_of(*pieces, max_size=25):
    """Text from the pieces that a reader knows, in any order, and others in between."""
    return st.lists(st.sampled_from(pieces) | ANY, max_size=max_size).map("".join)


# Dependencies

_ENTRIES = st.dictionaries(
    st.sampled_from(
        ["", "node_modules/a", "node_modules/@s/b", "a", "node_modules/a/node_modules/"]
    )
    | ANY,
    st.fixed_dictionaries(
        {},
        optional={
            "version": st.sampled_from(["1.0.0", "npm:x@1", "https://host.test/a.tgz"])
            | json_values,
            "resolved": st.sampled_from([f"{REGISTRY}/a/-/a-1.tgz", "git+ssh://x", "file:a"])
            | json_values,
            "name": ANY | json_values,
            "dependencies": json_values,
            "link": json_values,
        },
    )
    | json_values,
    max_size=4,
)
_LOCKFILES = st.fixed_dictionaries({}, optional={"packages": _ENTRIES, "dependencies": _ENTRIES})


@FUZZ
@given(text=(_LOCKFILES | json_values).map(json.dumps) | st.text(max_size=60))
def test_a_lockfile_is_read_or_refused(text):
    try:
        found = read_lockfile(text)
    except ValueError:
        return
    assert all(isinstance(value, str) for p in found for value in (p.name, p.says, p.address))


@FUZZ
@given(address=made_of(REGISTRY, "/", "-", "@s", "%2f", "a", "npm:", ".tgz", "#", "https://"))
def test_any_address_belongs_to_a_package_or_to_none(address):
    assert registry_name(address, REGISTRY) is None or address


@settings(FUZZ, max_examples=150)
@given(
    lockfile=(_LOCKFILES | json_values).map(json.dumps) | st.text(max_size=40),
    tables=st.dictionaries(
        st.sampled_from(["dependencies", "optionalDependencies", "bundleDependencies"]),
        st.dictionaries(ANY, ANY | json_values, max_size=3) | json_values,
    ),
)
def test_dependencies_of_any_kind_end_in_findings(lockfile, tables):
    document = {"name": "p", "version": "1.0.0", **tables}
    members = [
        Member("package/package.json", json.dumps(document).encode()),
        Member("package/npm-shrinkwrap.json", lockfile.encode("utf-8", "surrogatepass")),
    ]
    contents = read_archive(make_tgz(members), LIMITS)
    identity = PackageIdentity("npm", "p", "1.0.0", REGISTRY)
    context = AnalysisContext(identity, contents, extract(contents, LIMITS), None, NOW)
    run = run_plugins([DependencyRiskPlugin()], context)
    assert all(o.status != "error" for o in run.outcomes), run.outcomes


# Versions

_NUMBERS = st.integers(0, 12).map(str) | st.integers(10**20, 10**20 + 3).map(str)
_PARTS = st.sampled_from(["alpha", "beta", "rc", "x-1", "-"]) | _NUMBERS
_VERSIONS = st.builds(
    lambda numbers, preview, build: ".".join(numbers) + preview + build,
    st.tuples(_NUMBERS, _NUMBERS, _NUMBERS),
    st.just("") | st.lists(_PARTS, min_size=1, max_size=3).map(lambda parts: "-" + ".".join(parts)),
    st.sampled_from(["", "+x.1"]),
)


def compared(left, right):
    """The rules of semver.org, section 11, one after the other."""
    left, right = left.partition("+")[0], right.partition("+")[0]
    (a, _, a_preview), (b, _, b_preview) = left.partition("-"), right.partition("-")
    for x, y in zip(map(int, a.split(".")), map(int, b.split(".")), strict=True):
        if x != y:
            return -1 if x < y else 1
    if not a_preview or not b_preview:
        return bool(b_preview) - bool(a_preview)
    a_parts, b_parts = a_preview.split("."), b_preview.split(".")
    for x, y in zip(a_parts, b_parts, strict=False):
        if x != y:
            if x.isdigit() and y.isdigit():
                return -1 if int(x) < int(y) else 1
            if x.isdigit() != y.isdigit():
                return -1 if x.isdigit() else 1
            return -1 if x < y else 1
    return (len(a_parts) > len(b_parts)) - (len(a_parts) < len(b_parts))


@FUZZ
@given(versions=st.lists(_VERSIONS, max_size=6))
def test_versions_are_sorted_as_semver_says(versions):
    assert sorted(versions, key=version_order) == sorted(versions, key=cmp_to_key(compared))


@FUZZ
@given(texts=st.lists(_VERSIONS | ANY, max_size=5))
def test_texts_that_are_no_versions_can_be_sorted_too(texts):
    assert len(sorted(texts, key=version_order)) == len(texts)


_RELEASES = st.builds(
    lambda version, hours: Release(
        version, None if hours is None else Timestamp(NOW + timedelta(hours=hours), "x")
    ),
    _VERSIONS | ANY,
    st.none() | st.integers(-200, 200),
)


@FUZZ
@given(scanned=_RELEASES, releases=st.lists(_RELEASES, max_size=6))
def test_the_version_before_is_lower_and_was_there_before(scanned, releases):
    found = version_before(scanned, releases, version_order, is_preview)
    lower = [r for r in releases if version_order(r.version) < version_order(scanned.version)]
    if found is None:
        assert all(
            scanned.published and r.published and r.published.at >= scanned.published.at
            for r in lower
        )
        return
    assert found in lower
    if scanned.published and found.published:
        assert found.published.at < scanned.published.at


# The list of files in a wheel

_FOLDER = "demo-1.0.dist-info"
_NAMES = ["demo/a.py", "demo/b.py", f"{_FOLDER}/METADATA", "x y.txt", "ä.py"]


def listed(content):
    digest = urlsafe_b64encode(hashlib.sha256(content).digest()).decode().rstrip("=")
    return f"sha256={digest},{len(content)}"


@FUZZ
@given(
    files=st.dictionaries(st.sampled_from(_NAMES), st.binary(max_size=20), min_size=1),
    change=st.sampled_from(["nothing", "content", "unlisted", "missing"]),
    which=st.integers(0, 10),
)
def test_every_difference_to_the_list_is_found(files, change, which):
    names = sorted(files)
    changed = names[which % len(names)]
    rows = [f"{name},{listed(files[name])}" for name in names]
    rows += [f"{_FOLDER}/RECORD,,"]
    there = dict(files)
    if change == "content":
        there[changed] += b"x"
    elif change == "unlisted":
        rows = [row for row in rows if not row.startswith(changed)]
    elif change == "missing":
        del there[changed]
    members = [ZipMember(name, data) for name, data in there.items()]
    members += [ZipMember(f"{_FOLDER}/RECORD", "\n".join(rows).encode())]
    found, _ = compare(make_zip(members), _FOLDER, str, 100, NO_DEADLINE)
    assert {
        "content": found.altered,
        "unlisted": found.unlisted,
        "missing": found.missing,
        "nothing": (changed,),
    }[change] == (changed,)
    assert len(found.altered) + len(found.unlisted) + len(found.missing) == (change != "nothing")


@FUZZ
@given(
    record=st.binary(max_size=80)
    | made_of("demo/a.py", ",", "sha256=", '"', "\n", "\\", "md5=", "x").map(str.encode)
)
def test_any_list_of_files_is_read_or_refused(record):
    members = [ZipMember("demo/a.py", b"1"), ZipMember(f"{_FOLDER}/RECORD", record)]
    try:
        found, _ = compare(make_zip(members), _FOLDER, str, 5, NO_DEADLINE)
    except (UnreadableRecord, RecordTooLong):
        return
    assert "demo/a.py" in (*found.altered, *found.unlisted) or b"sha256=" in record


# Secrets

_PLACES = ("~/", ".aws", "/", "credentials", "\\", ".npmrc", ".ssh", "id_", "gh", " auth", ".pub")


@FUZZ
@given(text=made_of(*_PLACES, ".docker", "config.json", ".bashrc", '"', "$HOME", "İ", "//"))
def test_places_in_any_text(text):
    found = list(known_places(text))
    assert len(found) == len(set(found))
    assert {kind for kind, _ in found} <= PLACE_CAPABILITIES.keys()


_OBSERVATIONS = st.builds(
    lambda kind, path, detail, capability, marks: Observation(
        kind, path, 1, "x", detail=detail, capability=capability, **marks
    ),
    st.sampled_from(["script.network", "script.secrets", "js.module", "py.import", "text.x"]),
    st.sampled_from(["a.js", "b.py"]),
    st.sampled_from(["", "AWS", "GitHub", "NPM_TOKEN", "HF_TOKEN", "AWS_SESSION_TOKEN"]),
    st.none() | st.sampled_from(list(Capability)),
    st.sampled_from([{}, {"in_script": True}, {"at_start": True}, {"called_at_import": True}]),
)
_SENDING = {
    *(Capability.NETWORK, Capability.PUBLISH, Capability.CAPTURE_ADDRESS),
    *(Capability.REMOTE_CODE, Capability.RECEIVED_CODE),
}


@FUZZ
@given(observations=st.lists(_OBSERVATIONS, max_size=8))
def test_secrets_are_only_reported_together_with_a_way_to_send_them(observations):
    context = type("Context", (), {})()
    context.extraction = type("Extraction", (), {"observations": observations})()
    found = list(SecretExfiltrationPlugin().analyse(context))
    if not any(o.capability in _SENDING for o in observations):
        assert not found
    shown = {(o.path, o.excerpt) for o in observations}
    assert all(
        (e.location.partition(":")[0], e.excerpt) in shown for f in found for e in f.evidence
    )


# Commands and the files that they run

_SHELL = ("node ", "a.js", "b.py", "sh ", "x.sh", "make ", "-C ", "sub", "python ", "-m ", "-c ")
_SHELL += (
    "ssh ",
    "git ",
    "push ",
    "$(",
    ")",
    '"',
    "'",
    "|",
    ">",
    ";",
    "&&",
    "\n",
    "\\",
    "$X ",
    "=",
)
_SHELL += ("set ", "env ", "export -p", "import a", "from . import b", "include ", "\t", "EXEEXT)")


@FUZZ
@given(command=made_of(*_SHELL))
def test_any_command_can_be_asked_what_it_sends(command):
    assert sends(command) <= {Capability.NETWORK, Capability.PUBLISH}


@FUZZ
@given(
    hook=st.sampled_from(["make", "make -C sub", "python b.py", "sh x.sh"]) | made_of(*_SHELL),
    texts=st.lists(made_of(*_SHELL), min_size=5, max_size=5),
)
def test_files_of_every_language_are_followed_without_an_error(hook, texts):
    names = ("Makefile", "sub/Makefile", "a.mk", "b.py", "x.sh")
    files = {f"package/{name}": text for name, text in zip(names, texts, strict=True)}
    found = analyse_scripts(
        {"scripts": {"install": hook}}, "{}", "package/package.json", "package", files, True
    )
    assert {o.path for o in found} <= {"package/package.json", "package/binding.gyp", *files}


_GYP = ("{", "}", "[", "]", "'", '"', ":", ",", "<!(", "<!@(", ")", "<(", "a", "node a.js", "#")
_GYP += ("'action'", "'includes'", "'a.gypi'", "OS==", "\\", "\n", "`", "$(shell ", "x.y", "<|(")


@FUZZ
@given(gyp=made_of(*_GYP, max_size=40), other=made_of(*_GYP))
def test_any_gyp_file_gives_commands_or_reasons(gyp, other):
    texts = {"package/binding.gyp": gyp, "package/a.gypi": other}
    files = PackageFiles("package", {path: [Copy(path, text)] for path, text in texts.items()})
    for found in gyp_commands(files, "package", NO_DEADLINE):
        assert isinstance(found, GypCommand | NotRead)
        assert found.path in texts


_JS = ("const ", "a", "b", " = ", ";", "cp.exec(", "cp.spawn(", ")", "'node x.js'", "[", "]", ", ")
_JS += ("function ", "(", "{", "}", "return ", " + ", "`${", "...", "process", ".env", ".x", "=> ")
_JS += (
    "{cwd: ",
    "path.join(",
    "__dirname",
    "for (const a of ",
    "a.push(",
    "?",
    ":",
    "Reflect.get(",
)


@FUZZ
@given(code=made_of(*_JS, max_size=50), use_tree=st.booleans())
def test_commands_of_any_javascript(code, use_tree):
    code = f"const cp = require('child_process');\n{code}"
    analysis = analyse_js("package/a.js", code, use_tree=use_tree, with_commands=True)
    assert all(command.text and command.line >= 1 for command in analysis.commands)


_CALLS = (
    "{0}()",
    "{0}(a)",
    "{0}(...a)",
    "{0}`a`",
    "{0}(,)",
    "new {0}",
    "new {0}(a, b)",
    "{0}?.(a)",
)
_CALLS += ("x.{0}()", "x.{0}('a', {{cwd: a}})", "x().{0}(a, b)", "x['{0}'](a)", "[].{0}((a) => a)")
_CALLS += ("super.{0}(a)", "import('a').{0}([a])", "this.#{0}(a)", "{0}({0}({0}))", "{0} = {0}(a)")


@pytest.mark.parametrize("form", _CALLS)
def test_every_known_name_in_every_form_of_a_call(form):
    names = {"cwd", "dirname", "concat", "stringify", "from", "atob", "replace", "push", "unshift"}
    names |= {"extname", "resolve", "join", "require", "execPath", "env", "exec", "x"}
    names |= js_ast._RUNS_COMMAND | js_ast._PARTS_OF_STARTERS | js_ast._GO_THROUGH
    names |= js_ast._SAME_LIST | js_ast._SAME_TEXT | js_ast._JOINS_PATHS
    for name in sorted(names):
        call = form.format(name)
        code = f"require('child_process'); {call}; cp.exec({call}); cp.spawn({call}, {call})"
        found = analyse_js("package/a.js", code, with_commands=True)
        assert found.method == "ast"


_PY = ("import os\n", "x", " = ", "(", ")", "'%s' % ", "os.environ", ".format(", "'{}'", "**", ", ")
_PY += ("socket.gethostbyname(", "f'{x}'", "\n", "    ", "def f(x):", "subprocess.run([", "]", "+")


@FUZZ
@given(code=made_of(*_PY, max_size=40))
def test_any_python_code(code):
    found = analyse_python("a.py", f"import os, socket, subprocess\n{code}".encode())
    assert all(o.path == "a.py" for o in found.observations)


_CONFIGURE = ("(set) 2>&1 |", "\n", "case $as_nl`(ac_space=' '; set) 2>&1` in #(", "esac |", "done")


@FUZZ
@given(text=made_of(*_CONFIGURE, "# x", "\r", "\f"))
def test_taking_lines_out_keeps_the_others_in_their_places(text):
    kept, lines = without_autoconf_lists(text)
    if not lines:
        assert kept == text
