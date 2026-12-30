import time
from dataclasses import replace
from datetime import UTC, date, datetime, timedelta

import pytest
from tools.build_popular_pypi import last_month, select

from boomstack.acquisition.unpack import read_archive
from boomstack.ecosystems.npm.history import package_history
from boomstack.ecosystems.npm.manifest import read_manifests
from boomstack.ecosystems.pypi.spec import canonical_name, is_valid_name
from boomstack.features.npm_extract import extract
from boomstack.features.schema import KIND_SCRIPT_NETWORK, Capability, Observation
from boomstack.models import Manifests, PackageIdentity, PluginFinding, Severity
from boomstack.plugins.base import AnalysisContext, SkipPlugin, make_finding, run_plugins
from boomstack.plugins.builtin.code_behaviour import CodeBehaviourPlugin
from boomstack.plugins.builtin.install_hooks import InstallHooksPlugin
from boomstack.plugins.builtin.metadata_anomaly import MetadataAnomalyPlugin
from boomstack.plugins.builtin.typosquat import TyposquatPlugin, osa_distance, popular_names
from boomstack.plugins.registry import builtin_plugins
from tests.conftest import REGISTRY
from tests.fixtures.build_fixtures import Member, build, make_tgz, manifest

NOW = datetime(2026, 12, 9, 12, 0, tzinfo=UTC)


def context(config, data=None, *, name="bs-fixture-benign", version="1.0.0", packument=None):
    contents = read_archive(data or build("bs-fixture-benign"), config.limits)
    identity = PackageIdentity("npm", name, version, REGISTRY)
    history = package_history(packument, version) if packument is not None else None
    # The registry says the same as the file, unless a test says otherwise.
    packaged = read_manifests(contents, None).packaged
    manifests = Manifests(packaged[-1] if packaged else None, packaged)
    extraction = extract(contents, config.limits)
    return AnalysisContext(identity, contents, extraction, history, NOW, manifests)


def signals(findings):
    return {f.signal_id: f for f in findings}


# Runner


class _Plugin:
    ecosystems = frozenset({"npm"})
    version = "0.0.1"
    summary = "test"

    def __init__(self, plugin_id, mandatory, behaviour):
        self.id, self.mandatory, self._behaviour = plugin_id, mandatory, behaviour

    def analyse(self, ctx):
        return self._behaviour(self)


def _raise(error):
    def behaviour(plugin):
        raise error

    return behaviour


def test_a_failing_plugin_is_isolated_and_mandatory_failures_make_the_run_incomplete(config):
    ok = _Plugin("ok", True, lambda p: [make_finding(p, "x.y", Severity.LOW, 1.0, [], "e")])
    optional = _Plugin("optional", False, _raise(RuntimeError("boom")))
    run = run_plugins([optional, ok], context(config))
    assert run.complete
    assert [o.status for o in run.outcomes] == ["error", "ok"]
    assert "RuntimeError: boom" in run.outcomes[0].detail
    assert [f.signal_id for f in run.findings] == ["x.y"]

    mandatory = _Plugin("mandatory", True, _raise(KeyError("k")))
    assert not run_plugins([mandatory, ok], context(config)).complete


def test_skip_and_foreign_findings(config):
    skipping = _Plugin("skip", True, _raise(SkipPlugin("nothing to check")))
    foreign = PluginFinding("someone-else", "1", "finding", "x.y", Severity.LOW, 1.0)
    impostor = _Plugin("impostor", True, lambda p: [foreign])
    run = run_plugins([skipping, impostor], context(config))
    assert [(o.status, o.detail) for o in run.outcomes][0] == ("skipped", "nothing to check")
    assert run.outcomes[1].status == "error"
    assert not run.complete
    assert run.findings == ()


@pytest.mark.parametrize("mandatory", [True, False])
def test_a_mandatory_plugin_cannot_excuse_itself(config, mandatory):
    skipping = _Plugin("skip", mandatory, _raise(SkipPlugin("nothing to check")))
    run = run_plugins([skipping], context(config))
    assert run.outcomes[0].unfinished is mandatory
    assert run.complete is not mandatory


def for_pip(ctx):
    return replace(ctx, identity=PackageIdentity("pip", "demo", "1.0.0", ""))


def test_a_mandatory_plugin_that_does_not_cover_the_ecosystem_leaves_the_run_incomplete(config):
    # It would find nothing there, and "nothing found" must not be the answer.
    def must_not_run(plugin):
        raise AssertionError("ran for an ecosystem it does not cover")

    run = run_plugins([_Plugin("npm-only", True, must_not_run)], for_pip(context(config)))
    (outcome,) = run.outcomes
    assert (outcome.status, outcome.unfinished) == ("skipped", True)
    assert outcome.detail == "it does not check pypi packages"
    assert not run.complete


def test_an_optional_plugin_that_does_not_cover_the_ecosystem_is_only_skipped(config):
    optional = _Plugin("npm-only", False, _raise(AssertionError()))
    both = _Plugin("both", True, lambda p: [])
    both.ecosystems = frozenset({"npm", "pypi"})
    run = run_plugins([optional, both], for_pip(context(config)))
    assert [(o.status, o.unfinished) for o in run.outcomes] == [("skipped", False), ("ok", False)]
    assert run.complete


def test_a_package_for_bun_is_covered_by_the_npm_plugins(config):
    ctx = context(config)
    bun = replace(ctx, identity=PackageIdentity("bun", "bs-fixture-benign", "1.0.0", REGISTRY))
    run = run_plugins(builtin_plugins(), bun)
    assert run.complete
    assert [o.status for o in run.outcomes] == [
        o.status for o in run_plugins(builtin_plugins(), ctx).outcomes
    ]


def test_a_plugin_that_does_not_say_what_it_covers_is_an_error(config):
    class Undeclared:
        id, version, mandatory, summary = "undeclared", "0", True, "says nothing"

        def analyse(self, ctx):
            return []

    run = run_plugins([Undeclared()], context(config))
    assert run.outcomes[0].status == "error"
    assert not run.complete


def test_builtin_plugins_are_listed_in_order():
    plugins = builtin_plugins()
    assert [p.id for p in plugins] == [
        "install-hooks",
        "code-behaviour",
        "secret-exfiltration",
        "manifest-integrity",
        "dependency-risk",
        "typosquat",
        "metadata-anomaly",
        "provenance",
    ]
    assert [p.mandatory for p in plugins] == [True] * 5 + [False] * 3


# install-hooks


def test_install_hooks_on_the_remote_install_fixture(config):
    ctx = context(config, build("bs-fixture-install-remote"), name="bs-fixture-install-remote")
    found = signals(InstallHooksPlugin().analyse(ctx))
    assert {
        "hooks.present",
        "hooks.runs_js",
        "hooks.network_fetch",
        "hooks.remote_exec",
        "hooks.ip_literal",
    } <= set(found)
    assert found["hooks.remote_exec"].severity == Severity.CRITICAL
    assert found["hooks.runs_js"].evidence[0].location == "package/install.js"
    assert found["hooks.remote_exec"].evidence[0].location == "package/package.json:6"
    assert all(f.evidence for f in found.values())


def test_a_script_with_very_many_findings_does_not_hold_up_the_scan(config):
    lines = tuple(
        Observation(KIND_SCRIPT_NETWORK, "package/setup.sh", line, "curl x", True, capability=None)
        for line in range(1, 200_001)
    )
    ctx = context(config)
    ctx = replace(ctx, extraction=replace(ctx.extraction, observations=lines + lines))
    started = time.perf_counter()
    (finding,) = InstallHooksPlugin().analyse(ctx)
    assert time.perf_counter() - started < 10  # a fraction of a second; an hour if quadratic
    assert [e.location for e in finding.evidence] == [f"package/setup.sh:{n}" for n in range(1, 6)]


def test_no_hooks_no_findings(config):
    assert list(InstallHooksPlugin().analyse(context(config))) == []


def test_binding_gyp_is_an_implicit_hook(config):
    ctx = context(config, build("bs-fixture-native"), name="bs-fixture-native")
    assert set(signals(InstallHooksPlugin().analyse(ctx))) == {"hooks.implicit_node_gyp"}


# code-behaviour


def test_install_time_code_is_raised(config):
    ctx = context(config, build("bs-fixture-new-package"), name="bs-fixture-new-package")
    found = signals(CodeBehaviourPlugin().analyse(ctx))
    assert found["net.outbound"].severity == Severity.MEDIUM
    assert found["net.ip_literal"].severity == Severity.HIGH
    assert found["env.read"].severity == Severity.LOW
    assert "install time" in found["net.outbound"].explanation


def test_ordinary_code_keeps_base_severities(config):
    data = make_tgz(
        [
            Member("package/package.json", manifest("p")),
            Member("package/index.js", b"const h = require('https');\nconst e = process.env.X;\n"),
        ]
    )
    found = signals(CodeBehaviourPlugin().analyse(context(config, data, name="p")))
    assert found["net.outbound"].severity == Severity.LOW
    assert found["env.read"].severity == Severity.INFO


def test_code_is_judged_by_capability_whatever_language_it_is_written_in(config):
    ctx = context(config)
    code = Observation(
        "py.call",
        "demo/setup.py",
        3,
        "subprocess.run(x)",
        True,
        "subprocess",
        capability=Capability.PROCESS,
    )
    unjudged = replace(code, detail="os.path", capability=None)
    extraction = replace(ctx.extraction, observations=(code, unjudged))
    (finding,) = CodeBehaviourPlugin().analyse(replace(ctx, extraction=extraction))
    assert (finding.signal_id, finding.severity) == ("exec.child_process", Severity.MEDIUM)
    assert [e.location for e in finding.evidence] == ["demo/setup.py:3"]


@pytest.mark.parametrize(
    "capability",
    [
        Capability.SENSITIVE_PATH,
        Capability.CREDENTIALS,
        Capability.AUTOSTART,
        Capability.AGENT_SETTINGS,
    ],
)
def test_every_sensitive_place_is_one_signal(config, capability):
    ctx = context(config)
    named = Observation("text.x", "package/a.js", 3, "x", detail="X", capability=capability)
    # The plugin for install scripts reports what their text shows.
    in_script = replace(named, kind="script.sensitive_path", path="package/package.json")
    extraction = replace(ctx.extraction, observations=(named, in_script))
    (finding,) = CodeBehaviourPlugin().analyse(replace(ctx, extraction=extraction))
    assert finding.signal_id == "fs.sensitive_path"
    assert [e.location for e in finding.evidence] == ["package/a.js:3"]


def python_findings(ctx, *observations):
    extraction = replace(ctx.extraction, observations=observations)
    return signals(CodeBehaviourPlugin().analyse(replace(for_pip(ctx), extraction=extraction)))


@pytest.mark.parametrize("mark", ["in_script", "at_start"])
def test_python_code_that_runs_by_itself_is_raised(config, mark):
    ctx = context(config)

    def judged(capability, **marks):
        o = Observation("py.name", "demo/a.py", 3, "x", capability=capability, **marks)
        ((_, found),) = python_findings(ctx, o).items()
        return found

    expected = {
        Capability.PROCESS: (Severity.LOW, Severity.MEDIUM),
        Capability.IP_LITERAL: (Severity.LOW, Severity.HIGH),
        Capability.REMOTE_CODE: (Severity.HIGH, Severity.CRITICAL),
        Capability.REMOTE_COMMAND: (Severity.LOW, Severity.HIGH),
        Capability.DYNAMIC_NAME: (Severity.INFO, Severity.LOW),
        # Less than in JavaScript, as builds of ordinary packages do this.
        Capability.DYNAMIC_CODE: (Severity.LOW, Severity.MEDIUM),
        Capability.ENCODED_PAYLOAD: (Severity.LOW, Severity.MEDIUM),
        Capability.CRYPTO: (Severity.INFO, Severity.INFO),
    }
    for capability, (ordinary, raised) in expected.items():
        assert judged(capability).severity == ordinary
        assert judged(capability, at_import=True).severity == ordinary
        assert judged(capability, **{mark: True}).severity == raised


def test_evidence_starts_with_the_code_that_runs_soonest(config):
    code = [
        Observation("py.name", f"{name}.py", 1, "x", capability=Capability.PROCESS, **marks)
        for name, marks in (("called", {}), ("imported", {"at_import": True}))
    ]
    start = replace(code[0], path="started.py", at_start=True)
    found = python_findings(context(config), *code, start)["exec.child_process"]
    assert [e.location for e in found.evidence] == ["started.py:1", "imported.py:1", "called.py:1"]
    assert (found.in_script, found.at_start) == (False, True)


def test_code_that_runs_by_itself_is_never_among_what_is_cut_off(config):
    def runs_text(name, capability=Capability.DYNAMIC_CODE, **marks):
        return Observation("py.name", f"{name}.py", 1, "x", capability=capability, **marks)

    many = [runs_text(number) for number in range(60)]
    needed_by_a_rule = [runs_text("rule"), runs_text("rule", Capability.ENCODED_PAYLOAD)]
    many += [*needed_by_a_rule, runs_text("setup", in_script=True)]
    ctx = context(config)
    extraction = replace(ctx.extraction, observations=tuple(many))
    findings = CodeBehaviourPlugin().analyse(replace(for_pip(ctx), extraction=extraction))
    files = [f.evidence[0].location for f in findings if f.signal_id == "code.dynamic_eval"]
    assert files[:2] == ["setup.py:1", "rule.py:1"]
    assert len(files) < 60


@pytest.mark.parametrize("marks", [{"in_script": True}, {"at_start": True}])
def test_a_file_that_decides_a_rule_is_shown_however_many_files_run_by_themselves(config, marks):
    def runs_text(name, capability=Capability.DYNAMIC_CODE, **marks):
        return Observation("py.name", f"{name}.py", 1, "x", capability=capability, **marks)

    # In sixty files, only one of the two runs by itself.
    signs = (Capability.DYNAMIC_CODE, Capability.ENCODED_PAYLOAD)
    others = [
        runs_text(f"{sign}{number}", capability, **(marks if capability is sign else {}))
        for sign in signs
        for number in range(30)
        for capability in signs
    ]
    others += [runs_text("z", capability, **marks) for capability in signs]
    ctx = context(config)
    extraction = replace(ctx.extraction, observations=tuple(others))
    findings = list(CodeBehaviourPlugin().analyse(replace(for_pip(ctx), extraction=extraction)))
    for signal in ("code.dynamic_eval", "obf.base64_payload"):
        shown = [f.evidence[0].location for f in findings if f.signal_id == signal]
        assert "z.py:1" in shown
        assert len(shown) <= 27


def test_a_file_that_decides_a_rule_is_shown_after_all_that_run_by_themselves(config):
    signs = (Capability.DYNAMIC_CODE, Capability.ENCODED_PAYLOAD)
    found = [("z", sign, False) for sign in signs] + [(f"a{n}", signs[0], True) for n in range(60)]
    observations = tuple(
        Observation("py.name", f"{name}.py", 1, "x", capability=sign, in_script=runs)
        for name, sign, runs in found
    )
    ctx = context(config)
    extraction = replace(ctx.extraction, observations=observations)
    findings = list(CodeBehaviourPlugin().analyse(replace(for_pip(ctx), extraction=extraction)))
    shown = {(f.signal_id, f.evidence[0].location) for f in findings}
    assert {("code.dynamic_eval", "z.py:1"), ("obf.base64_payload", "z.py:1")} <= shown


def test_code_can_run_both_at_the_installation_and_at_the_start(config):
    ctx = context(config)
    o = Observation(
        "script.runs_unreadable", "a.py", 0, "x", True, "b", at_start=True, capability=None
    )
    extraction = replace(ctx.extraction, observations=(o,))
    found = signals(InstallHooksPlugin().analyse(replace(for_pip(ctx), extraction=extraction)))
    assert set(found) == {"hooks.runs_unreadable", "startup.runs_unreadable"}
    hook, start = found["hooks.runs_unreadable"], found["startup.runs_unreadable"]
    assert (hook.in_script, hook.at_start) == (True, False)
    assert (start.in_script, start.at_start) == (False, True)


def test_the_same_evidence_is_shown_once(config):
    ctx = context(config)
    o = Observation("script.runs_unreadable", "a.py", 0, "x", True, "b", capability=None)
    extraction = replace(ctx.extraction, observations=(o, o, replace(o, path="c.py")))
    (found,) = InstallHooksPlugin().analyse(replace(for_pip(ctx), extraction=extraction))
    assert [e.location for e in found.evidence] == ["a.py", "c.py"]


def test_obfuscation_findings_are_per_file(config):
    data = make_tgz(
        [
            Member("package/package.json", manifest("p")),
            Member("package/a.js", b"var _0x1 = 1;"),
            Member("package/b.js", b"var _0x2 = 2;"),
        ]
    )
    found = list(CodeBehaviourPlugin().analyse(context(config, data, name="p")))
    mangling = [f for f in found if f.signal_id == "obf.identifier_mangling"]
    assert sorted(f.evidence[0].location for f in mangling) == ["package/a.js:1", "package/b.js:1"]


def test_parse_problems_are_reported(config):
    data = make_tgz(
        [Member("package/package.json", manifest("p")), Member("package/a.js", b"function ( {")]
    )
    found = signals(CodeBehaviourPlugin().analyse(context(config, data, name="p")))
    assert found["code.parse_errors"].severity == Severity.INFO


# typosquat


@pytest.mark.parametrize(
    ("name", "signal", "severity", "target"),
    [
        ("expresz", "name.edit_distance", Severity.HIGH, "express"),
        ("exrpess", "name.edit_distance", Severity.HIGH, "express"),  # transposition
        ("lodash_es", "name.separator_swap", Severity.HIGH, "lodash-es"),
        ("typescrpt", "name.edit_distance", Severity.HIGH, "typescript"),
    ],
)
def test_typosquat_signals(config, name, signal, severity, target):
    (finding,) = TyposquatPlugin().analyse(context(config, name=name))
    assert (finding.signal_id, finding.severity) == (signal, severity)
    assert target in finding.evidence[0].excerpt


def test_distance_two_and_length_gates(config):
    plugin = TyposquatPlugin(["abcdefgh", "abcd", "abc"])
    (finding,) = plugin.analyse(context(config, name="abxdefgy"))
    assert (finding.severity, finding.confidence) == (Severity.MEDIUM, 0.7)
    (tie,) = TyposquatPlugin(["abcdefgh", "abcdefij"]).analyse(context(config, name="abcdefxy"))
    assert "'abcdefgh'" in tie.explanation  # the better-known one
    assert list(plugin.analyse(context(config, name="abxd"))) != []  # 1 edit, 4 characters
    assert list(plugin.analyse(context(config, name="abx"))) == []  # 3 characters: too short
    assert list(plugin.analyse(context(config, name="abxy"))) == []  # 2 edits, too short


def test_popular_names_themselves_are_not_reported(config):
    assert "express" in popular_names("npm")
    assert list(TyposquatPlugin().analyse(context(config, name="express"))) == []


def test_no_popular_name_is_reported_against_another(config):
    base = context(config)
    plugin = TyposquatPlugin()
    reported = {}
    for name in popular_names("npm"):
        identity = PackageIdentity("npm", name, "1.0.0", REGISTRY)
        findings = list(plugin.analyse(replace(base, identity=identity)))
        if findings:
            reported[name] = findings[0].evidence[0].excerpt
    assert reported == {}


# Real packages with over 1,000,000 npm downloads a month that were once reported as look-alikes
# of a listed name, some with a Warn: safer-buffer against safe-buffer, color against colors,
# @babel/core against babel-core. A popular package is not a typosquat of another popular one.
POPULAR_NEIGHBOURS = [
    "safer-buffer",
    "is-stream",
    "is-promise",
    "extend",
    "color",
    "colord",
    "through",
    "object.assign",
    "recharts",
    "gaxios",
    "aws-cdk",
    "sockjs",
    "cookies",
    "parse-url",
    "tslint",
    "jsdoc",
    "uid",
    "bson",
    "fstream",
    "streamx",
    "@babel/core",
    "@babel/types",
]


@pytest.mark.parametrize("name", POPULAR_NEIGHBOURS)
def test_popular_neighbours_are_not_reported(config, name):
    assert list(TyposquatPlugin().analyse(context(config, name=name))) == []


def for_project(config, name):
    return replace(context(config), identity=PackageIdentity("pip", name, "1.0", ""))


@pytest.mark.parametrize(
    ("name", "signal", "target"),
    [
        ("reqeusts", "name.edit_distance", "requests"),
        ("Beautifulsoup_5", "name.edit_distance", "beautifulsoup4"),
        ("pythondateutil", "name.separator_swap", "python-dateutil"),
        # Popular on npm only
        ("expresz", None, None),
        # Other spellings of a popular name
        ("Python_DateUtil", None, None),
        ("ruamel.yaml", None, None),
        # Widely used, with a name close to a popular one
        ("cattrs", None, None),
        ("ujson", None, None),
        ("psycopg2", None, None),
        ("dash", None, None),
        ("motor", None, None),
    ],
)
def test_names_on_pypi_are_compared_with_popular_projects(config, name, signal, target):
    found = list(TyposquatPlugin().analyse(for_project(config, name)))
    assert [f.signal_id for f in found] == ([signal] if signal else [])
    assert all(repr(target) in f.explanation for f in found)


@pytest.mark.parametrize("ecosystem", ["npm", "pypi"])
def test_a_list_of_popular_names_holds_each_name_once_in_its_usual_form(ecosystem):
    names = popular_names(ecosystem)
    assert len(names) == len(set(names)) > 400
    if ecosystem == "pypi":
        assert all(is_valid_name(name) and canonical_name(name) == name for name in names)


def test_widely_used_neighbours_of_popular_names_are_listed_too():
    counts = {"attrs": 90, "requests": 80, "cattrs": 7, "cattr": 6, "unrelated": 5}
    # cattr is close to cattrs only, which is listed because of attrs
    assert select(counts, 2) == ["attrs", "requests", "cattrs", "cattr"]


def test_the_list_is_made_from_the_last_full_month():
    assert last_month(date(2027, 1, 31)) == date(2026, 12, 1)
    assert last_month(date(2027, 3, 1)) == date(2027, 2, 1)


def test_there_is_a_list_for_every_ecosystem_the_plugin_covers():
    assert TyposquatPlugin.ecosystems
    for ecosystem in TyposquatPlugin.ecosystems:
        assert popular_names(ecosystem)


def test_unknown_names_are_skipped(config):
    with pytest.raises(SkipPlugin):
        list(TyposquatPlugin().analyse(context(config, name="unknown")))


@pytest.mark.parametrize(
    ("a", "b", "distance"),
    [("express", "express", 0), ("express", "expresz", 1), ("ab", "ba", 1), ("abc", "xyz", 3)],
)
def test_osa_distance(a, b, distance):
    assert osa_distance(a, b, 3) == distance


# metadata-anomaly


def iso(days_ago):
    return (NOW - timedelta(days=days_ago)).isoformat().replace("+00:00", "Z")


def packument(**overrides):
    doc = {
        "name": "p",
        "time": {"created": iso(400), "1.0.0": iso(400), "1.1.0": iso(200), "2.0.0": iso(100)},
        "maintainers": [{"name": "alice"}, {"name": "bob"}],
        "versions": {
            "1.0.0": {"_npmUser": {"name": "alice"}, "repository": "github:x/p"},
            "1.1.0": {"_npmUser": {"name": "alice"}, "repository": "github:x/p"},
            "2.0.0": {
                "_npmUser": {"name": "alice"},
                "repository": "github:x/p",
                "maintainers": [{"name": "alice"}, {"name": "bob"}],
            },
        },
    }
    doc.update(overrides)
    return doc


def meta(config, doc, version="2.0.0"):
    return signals(
        MetadataAnomalyPlugin().analyse(context(config, name="p", version=version, packument=doc))
    )


def test_an_established_package_has_no_metadata_findings(config):
    assert meta(config, packument()) == {}


def test_new_package_with_few_versions_and_no_repository(config):
    doc = {
        "name": "p",
        "time": {"created": iso(2), "1.0.0": iso(1)},
        "maintainers": [{"name": "mallory"}],
        "versions": {"1.0.0": {"_npmUser": {"name": "mallory"}}},
    }
    found = meta(config, doc, version="1.0.0")
    assert set(found) == {
        "meta.new_package",
        "meta.new_version_recent",
        "meta.few_versions",
        "meta.no_repository",
        "meta.single_maintainer",
    }
    assert found["meta.new_package"].severity == Severity.MEDIUM


@pytest.mark.parametrize(("listed", "severity"), [(True, Severity.LOW), (False, Severity.MEDIUM)])
def test_publisher_change(config, listed, severity):
    doc = packument()
    entry = doc["versions"]["2.0.0"]
    entry["_npmUser"] = {"name": "bob" if listed else "mallory"}
    found = meta(config, doc)
    assert found["meta.publisher_change"].severity == severity


def test_an_unreadable_maintainer_list_does_not_soften_a_publisher_change(config):
    doc = packument()
    doc["versions"]["2.0.0"].update({"_npmUser": {"name": "bob"}, "maintainers": "bob"})
    assert meta(config, doc)["meta.publisher_change"].severity == Severity.MEDIUM


@pytest.mark.parametrize(("value", "reported"), [("", True), ({}, True), (0, False), ([], False)])
def test_only_a_missing_repository_is_reported(config, value, reported):
    doc = packument()
    doc["versions"]["2.0.0"]["repository"] = value
    assert ("meta.no_repository" in meta(config, doc)) is reported


def test_version_jump(config):
    doc = packument()
    doc["versions"]["99.0.0"] = dict(doc["versions"]["2.0.0"])
    doc["time"]["99.0.0"] = iso(50)
    assert "meta.version_jump" in meta(config, doc, version="99.0.0")


def released(*versions: tuple[str, float]) -> dict:
    """A package with these versions, each with its age in days."""
    return packument(
        time={"created": iso(4000)} | {version: iso(age) for version, age in versions},
        versions={version: {} for version, _ in versions},
    )


@pytest.mark.parametrize(
    ("versions", "reported"),
    [
        # A package that counts slowly gets past 50 without a jump.
        ([("79.0.1", 200), ("80.0.0", 100), ("80.9.0", 5)], False),
        ([("3.4.8", 200), ("35.0.0", 5)], True),
        ([("1.0.0", 200), ("10.0.0", 5)], False),
        ([("1.0.0", 200), ("11.0.0", 5)], True),
        # The second release after a jump is no better than the first.
        ([("1.0.0", 200), ("99.0.0", 6), ("99.0.1", 5)], True),
        ([("1.0.0", 200), ("99.0.0", 60), ("99.0.1", 5)], False),
        ([("1.0.0", 6), ("20.0.0", 5.5), ("20.0.1", 5)], True),
        ([("50.0.0", 5)], True),
        ([("49.0.0", 5)], False),
        ([("49.0.0", 6), ("50.0.0", 5)], True),
        # The date of the release (the clock stands in December 2026).
        ([("2026.1", 5)], False),
        ([("0.9.0", 200), ("2026.12.19", 5)], False),
        ([("0.9.0", 200), ("26.12.0", 5)], False),
        ([("0.9.0", 200), ("25.1", 5)], False),
        ([("0.9.0", 200), ("202612.0", 5)], False),
        ([("0.9.0", 200), ("20261219", 5)], False),
        ([("0.9.0", 200), ("20261219120000", 5)], False),
        # Numbers that only look like one.
        ([("0.9.0", 200), ("26.0.0", 5)], True),
        ([("0.9.0", 200), ("26.13.0", 5)], True),
        ([("0.9.0", 200), ("26", 5)], True),
        ([("0.9.0", 200), ("24.6.0", 5)], True),
        ([("0.9.0", 200), ("2020.1", 5)], True),
        ([("0.9.0", 200), ("202613.0", 5)], True),
        ([("0.9.0", 200), ("20261232", 5)], True),
        ([("0.9.0", 200), ("20269.0", 5)], True),
        ([("0.9.0", 200), ("9999.0.0", 5)], True),
        # Every way to write a number.
        ([("0.9.0", 200), ("99", 5)], True),
        ([("0.9.0", 200), ("99rc1", 5)], True),
        ([("0.9.0", 200), ("99+local", 5)], True),
        ([("0.9.0", 200), ("1!99.0", 5)], True),
        ([("0.9.0", 200), ("99999999999999999999.0.0", 5)], True),
        ([("0.9.0", 200), ("9" * 5000 + ".0.0", 5)], False),  # not a version anywhere
    ],
)
def test_a_jump_is_measured_against_how_the_package_counts(config, versions, reported):
    found = meta(config, released(*versions), version=versions[-1][0])
    assert ("meta.version_jump" in found) is reported


def test_a_high_version_without_a_date_is_reported(config):
    doc = packument(time={}, versions={"2026.1.0": {}})
    assert "meta.version_jump" in meta(config, doc, version="2026.1.0")


@pytest.mark.parametrize(
    "broken",
    [
        {"time": "yesterday"},
        {"time": {"created": "not a date", "2.0.0": 5}},
        {"versions": ["2.0.0"]},
        {"maintainers": "alice"},
        {"time": {"created": "2026-12-01"}},  # no timezone: not compared with an aware clock
    ],
)
def test_malformed_metadata_turns_checks_off_without_crashing(config, broken):
    meta(config, packument(**broken))


def test_what_a_registry_does_not_say_is_not_a_finding(config):
    known = package_history(packument(), "2.0.0")
    silent = replace(
        known,
        release=replace(known.release, published=None, publisher=None),
        created=None,
        maintainers=None,
        publisher_is_maintainer=None,
        has_repository=None,
    )
    ctx = replace(context(config, name="p", version="2.0.0"), history=silent)
    assert list(MetadataAnomalyPlugin().analyse(ctx)) == []


def test_local_tarballs_have_no_history(config):
    with pytest.raises(SkipPlugin):
        list(MetadataAnomalyPlugin().analyse(context(config)))
