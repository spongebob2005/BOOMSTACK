"""Plugins that the user adds: what they can report, and what they cannot do to a scan."""

import json
import multiprocessing
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest
from click.testing import CliRunner

from boomstack import cli
from boomstack.acquisition.unpack import read_archive
from boomstack.asked import AskedPip
from boomstack.ecosystems.pypi.spec import parse_spec
from boomstack.features.npm_extract import extract
from boomstack.models import Dependency, Manifest, Manifests, PackageIdentity, Severity
from boomstack.plugins import store
from boomstack.plugins.base import AnalysisContext, run_plugins
from boomstack.plugins.registry import builtin_plugins
from boomstack.policy.engine import load_policy
from boomstack.scan import run_scan
from boomstack.tree import scan_plan
from tests.conftest import REGISTRY, StaticAdvisories
from tests.fixtures.build_fixtures import Member, build, make_tgz, manifest
from tests.fixtures.python_packages import TARGET
from tests.unit.test_tree import WHEELS, index_with, plan_of

NOW = datetime(2026, 12, 27, 12, 0, tzinfo=UTC)
EXAMPLE = Path(__file__).parents[2] / "samples" / "plugins" / "wallet_files.py"
HEAD = """
from boomstack.plugins.api import *
class Plugin:
    id = "my-check"
    version = "1.2.3"
    ecosystems = {"npm", "pypi"}
    summary = "A check for tests"
    def analyse(self, context):
"""
FOUND = (
    'finding(self, "seen", Severity.HIGH, 0.8, [Evidence("file", "package/a.js:1", "x")], "Why.")'
)


def source(body: str) -> str:
    return HEAD + "".join(f"        {line}\n" for line in body.splitlines())


def write(folder: Path, text: str, name: str = "check.py") -> Path:
    path = folder / name
    path.write_text(text, encoding="utf-8")
    return path


def plugin(folder: Path, body: str, *, mandatory: bool = False, timeout_s: int = 30):
    return store.read_plugin(write(folder, source(body)), mandatory=mandatory, timeout_s=timeout_s)


@pytest.fixture
def context(config):
    contents = read_archive(build("bs-fixture-benign"), config.limits)
    identity = PackageIdentity("npm", "bs-fixture-benign", "1.0.0", REGISTRY)
    return AnalysisContext(identity, contents, extract(contents, config.limits), None, NOW)


def outcome(added, context):
    run = run_plugins([added], context)
    return run, run.outcomes[0]


# What it reports


def test_a_finding_arrives_whole(tmp_path, context):
    run, result = outcome(plugin(tmp_path, f"yield {FOUND}"), context)
    assert (result.status, result.findings) == ("ok", 1)
    assert len(result.sha256) == 64
    (finding,) = run.findings
    assert (finding.plugin_id, finding.plugin_version) == ("my-check", "1.2.3")
    assert finding.signal_id == "x_my_check.seen"
    assert (finding.severity, finding.confidence) == (Severity.HIGH, 0.8)
    assert finding.evidence[0].location == "package/a.js:1"
    assert finding.explanation == "Why."
    assert finding.in_script is None


def test_it_sees_the_package_as_the_built_in_plugins_do(tmp_path, context):
    body = """
yield finding(self, "seen", Severity.INFO, 1, [], repr((
    context.identity.spec, len(context.contents.files), len(context.extraction.observations),
    len(context.extraction.features.values), context.now.year)))
"""
    run, _ = outcome(plugin(tmp_path, body), context)
    assert run.findings[0].explanation == repr(
        (
            "bs-fixture-benign@1.0.0",
            len(context.contents.files),
            len(context.extraction.observations),
            len(context.extraction.features.values),
            2026,
        )
    )


def test_it_sees_what_the_index_and_the_file_say(tmp_path, context):
    listed = Manifest("index", dependencies=(Dependency("a", "^1"),))
    packaged = Manifest("file", install_scripts={"install": "x"}, commands={"p": "p.js"})
    body = """
listed, (packaged,) = context.manifests.listed, context.manifests.packaged
yield finding(self, "seen", Severity.INFO, 1, [], repr((
    [(d.name, d.wanted, d.kind) for d in listed.dependencies], listed.commands,
    dict(packaged.install_scripts), dict(packaged.commands))))
"""
    manifests = Manifests(listed, (packaged,))
    run, _ = outcome(plugin(tmp_path, body), replace(context, manifests=manifests))
    assert run.findings[0].explanation == repr(
        ([("a", "^1", "required")], None, {"install": "x"}, {"p": "p.js"})
    )


def test_it_can_tell_a_local_file_from_a_history_that_was_not_read(tmp_path, context):
    added = plugin(tmp_path, "raise SkipPlugin(f'{context.history} {context.is_local}')")
    local = replace(context, identity=replace(context.identity, registry=""), history=None)
    assert outcome(added, local)[1].detail == "None True"
    registry = replace(local, identity=replace(local.identity, registry=REGISTRY))
    assert outcome(added, registry)[1].detail == "None False"


def test_it_can_say_that_it_cannot_check_a_package(tmp_path, context):
    run, result = outcome(plugin(tmp_path, 'raise SkipPlugin("no history")'), context)
    assert (result.status, result.detail) == ("skipped", "no history")
    assert run.complete


# What it cannot do


@pytest.mark.parametrize(
    ("body", "detail"),
    [
        ("raise RuntimeError('boom')", "RuntimeError: boom"),
        ("import sys; sys.exit(0)", "SystemExit: 0"),
        ("import os; os._exit(0)", "ended without an answer (exit code 0)"),
        ("import os; os._exit(7)", "ended without an answer (exit code 7)"),
        ("return ['text']", "something other than a finding"),
        ("return None", "TypeError"),
        ("yield make_finding", "NameError"),
    ],
)
def test_a_faulty_plugin_ends_alone(tmp_path, context, body, detail):
    run, result = outcome(plugin(tmp_path, body), context)
    assert result.status == "error"
    assert detail in result.detail
    assert run.findings == ()
    assert run.complete
    assert not outcome(plugin(tmp_path, body, mandatory=True), context)[0].complete


FLOOD = """
yield finding(self, "seen", Severity.HIGH, 0.8, [], "decides")
for n in range(5000):
    yield finding(self, "seen", Severity.HIGH, 0.1, [], str(n))
    yield finding(self, "seen", Severity.INFO, 1, [], str(n))
yield finding(self, "seen", Severity.CRITICAL, 0.9, [], "last")
"""


def test_a_package_cannot_silence_a_plugin_by_giving_it_too_much_to_find(tmp_path, context):
    run, result = outcome(plugin(tmp_path, FLOOD), context)
    assert (result.status, result.findings, result.unfinished) == ("ok", 41, False)
    assert "more of the same" in result.detail
    assert run.complete  # what is missing would not change the decision
    assert {"decides", "last"} <= {f.explanation for f in run.findings}


def test_a_package_cannot_silence_a_plugin_with_long_texts(tmp_path, context):
    body = """
long = "\\U0001f600" * 100_000
for n in range(200):
    proof = [Evidence("file", long, long)] * 50
    yield finding(self, "seen", Severity.HIGH, 0.8, proof, long)
"""
    run, result = outcome(plugin(tmp_path, body), context)
    assert (result.status, result.findings, result.unfinished) == ("ok", 20, False)
    assert len(run.findings[0].evidence) == 10


def test_a_plugin_with_too_many_signals_leaves_the_scan_incomplete(tmp_path, context):
    body = """
for n in range(3000):
    yield finding(self, f"seen_{n}", Severity.HIGH, 0.1, [], str(n))
yield finding(self, "strong", Severity.HIGH, 0.8, [], "decides")
"""
    run, result = outcome(plugin(tmp_path, body), context)
    assert (result.status, result.findings, result.unfinished) == ("ok", 70, True)
    assert not run.complete  # though the plugin is optional
    assert "decides" in {f.explanation for f in run.findings}


def test_an_unknown_severity_is_refused(tmp_path, context):
    body = f"item = {FOUND}\nobject.__setattr__(item, 'severity', 'fatal')\nyield item"
    run, result = outcome(plugin(tmp_path, body), context)
    assert (result.status, run.findings) == ("error", ())


def test_it_is_stopped_at_its_time_limit(tmp_path, context):
    body = "import time\nwhile True: time.sleep(1)"
    _, result = outcome(plugin(tmp_path, body, timeout_s=1), context)
    assert "did not finish within 1 seconds" in result.detail


@pytest.mark.parametrize("signal", ["integrity.mismatch", "x_other.seen", "x_my_check"])
def test_it_cannot_speak_for_another_check(tmp_path, context, signal):
    body = f"""
from boomstack.plugins.base import make_finding
from types import SimpleNamespace
item = {FOUND}
object.__setattr__(item, "signal_id", {signal!r})
yield item
"""
    run, result = outcome(plugin(tmp_path, body), context)
    assert result.status == "error"
    assert "x_my_check." in result.detail
    assert run.findings == ()


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("confidence", 7),
        ("confidence", float("nan")),
        ("confidence", True),
        ("explanation", 3),
        ("in_script", "yes"),
    ],
)
def test_a_value_that_makes_no_sense_is_refused(tmp_path, context, name, value):
    shown = 'float("nan")' if value != value else repr(value)
    body = f"item = {FOUND}\nobject.__setattr__(item, {name!r}, {shown})\nyield item"
    run, result = outcome(plugin(tmp_path, body), context)
    assert result.status == "error"
    assert "a finding cannot be used" in result.detail
    assert run.findings == ()


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("confidence", "Decimal('0.5')"),
        ("explanation", "Decimal('0.5')"),
        ("signal_id", "b'x_my_check.seen'"),
        ("in_script", "{1}"),
    ],
)
def test_a_value_that_json_cannot_hold_is_named(tmp_path, context, name, value):
    body = f"""
from decimal import Decimal
item = {FOUND}
object.__setattr__(item, {name!r}, {value})
yield item
"""
    run, result = outcome(plugin(tmp_path, body), context)
    assert result.status == "error"
    assert f"{name} has to be a plain value, got {value}" in result.detail
    assert run.findings == ()


def test_evidence_that_json_cannot_hold_is_named(tmp_path, context):
    body = f"""
from pathlib import PurePosixPath
item = {FOUND}
object.__setattr__(item.evidence[0], "location", PurePosixPath("a.js"))
yield item
"""
    _, result = outcome(plugin(tmp_path, body), context)
    assert "location has to be a plain value, got PurePosixPath('a.js')" in result.detail


def test_what_it_prints_does_not_reach_the_answer(tmp_path, context, capfd):
    body = f"""
import os, sys
print("noise", flush=True)
os.write(1, b"noise")
print("noise", file=sys.stderr)
yield {FOUND}
"""
    run, _ = outcome(plugin(tmp_path, body), context)
    assert len(run.findings) == 1
    assert capfd.readouterr() == ("", "")


def test_it_gets_no_secrets_from_the_environment(tmp_path, context, monkeypatch):
    monkeypatch.setenv("NPM_TOKEN", "secret")
    body = 'import os\nyield finding(self, "seen", Severity.INFO, 1, [], str(sorted(os.environ)))'
    run, _ = outcome(plugin(tmp_path, body), context)
    assert "NPM_TOKEN" not in run.findings[0].explanation
    assert "PATH" in run.findings[0].explanation


def test_it_cannot_change_what_others_found(tmp_path, context):
    body = """
import boomstack.risk.engine as engine
engine.assess = None
object.__setattr__(context.extraction, "observations", ())
return []
"""
    before = context.extraction.observations
    outcome(plugin(tmp_path, body), context)
    assert context.extraction.observations is before


def test_a_long_text_is_cut(tmp_path, context):
    body = 'yield finding(self, "seen", Severity.INFO, 1, [], "a" * 9999)'
    run, _ = outcome(plugin(tmp_path, body), context)
    assert len(run.findings[0].explanation) == 500


# Reading a file


def test_a_file_is_not_run_to_read_what_it_says(tmp_path):
    marker = tmp_path / "ran"
    text = f"open({str(marker)!r}, 'w')\n" + source("return []")
    found = store.read_plugin(write(tmp_path, text), mandatory=True, timeout_s=5)
    assert (found.id, found.version, found.mandatory) == ("my-check", "1.2.3", True)
    assert found.ecosystems == {"npm", "pypi"}
    assert not marker.exists()


@pytest.mark.parametrize("spelling", ['["npm"]', '("npm",)', 'frozenset({"npm"})', '{"npm"}'])
def test_ecosystems_in_any_spelling(tmp_path, spelling):
    text = source("return []").replace('{"npm", "pypi"}', spelling)
    found = store.read_plugin(write(tmp_path, text), mandatory=False, timeout_s=5)
    assert found.ecosystems == {"npm"}


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ("class Plugin", "class Other", "no class 'Plugin'"),
        ("def analyse", "def check", "no method 'analyse'"),
        ('id = "my-check"', "", "'id'"),
        ('id = "my-check"', 'id = "my" + input()', "'id'"),
        ("my-check", "My Check", "lowercase"),
        ("my-check", "a" * 41, "lowercase"),
        ("my-check", "typosquat", "built-in"),
        ("my-check", "policy", "built-in"),
        ("my-check", "known-malicious", "built-in"),
        ("1.2.3", "1 2", "version"),
        ("A check for tests", "two\\nlines", "one line"),
        ('{"npm", "pypi"}', '{"cargo"}', "ecosystems"),
        ('{"npm", "pypi"}', "[]", "ecosystems"),
        ('{"npm", "pypi"}', '"npm"', "ecosystems"),
        ('{"npm", "pypi"}', "[[1]]", "ecosystems"),
        ("class Plugin:", "class Plugin", "not valid Python"),
        ("class Plugin:", "\0", "Python"),
    ],
)
def test_a_file_that_is_no_plugin_is_refused(tmp_path, old, new, message):
    path = write(tmp_path, source("return []").replace(old, new))
    with pytest.raises(store.PluginStoreError, match=message):
        store.read_plugin(path, mandatory=False, timeout_s=5)


def test_a_file_that_is_too_large_or_missing_is_refused(tmp_path):
    with pytest.raises(store.PluginStoreError, match="larger"):
        plugin(tmp_path, "return []\n" + "#" * (1024 * 1024))
    with pytest.raises(store.PluginStoreError, match="cannot read"):
        store.read_plugin(tmp_path / "none.py", mandatory=False, timeout_s=5)


# Keeping it


def test_it_is_kept_replaced_and_removed(tmp_path):
    folder = tmp_path / "store"
    assert store.load_added(folder, timeout_s=5) == ()
    first = plugin(tmp_path, "return []", mandatory=True, timeout_s=5)
    store.add(first, folder)
    assert store.load_added(folder, timeout_s=5) == (first,)
    second = plugin(tmp_path, "return []  # changed", timeout_s=5)
    store.add(second, folder)
    assert store.load_added(folder, timeout_s=5) == (second,)
    assert len(list(folder.iterdir())) == 2  # the list and one file
    store.remove("my-check", folder)
    assert store.load_added(folder, timeout_s=5) == ()
    assert [path.name for path in folder.iterdir()] == ["plugins.json"]
    with pytest.raises(store.PluginStoreError, match="no plugin"):
        store.remove("my-check", folder)


def test_what_a_new_version_would_replace_is_known(tmp_path):
    folder = tmp_path / "store"
    assert store.find("my-check", folder) is None
    added = plugin(tmp_path, "return []", mandatory=True)
    store.add(added, folder)
    assert store.find("my-check", folder) == store.Added("1.2.3", True)
    assert store.find("other", folder) is None
    (folder / f"{added.sha256}.py").unlink()
    assert store.find("my-check", folder) == store.Added(None, True)


def test_a_changed_or_missing_copy_is_never_skipped_silently(tmp_path):
    folder = tmp_path / "store"
    added = plugin(tmp_path, "return []")
    store.add(added, folder)
    copy = folder / f"{added.sha256}.py"
    copy.write_bytes(added.source + b"\n")
    with pytest.raises(store.PluginStoreError, match="changed on disk"):
        store.load_added(folder, timeout_s=5)
    copy.unlink()
    with pytest.raises(store.PluginStoreError, match="cannot be read"):
        store.load_added(folder, timeout_s=5)
    store.remove("my-check", folder)  # still possible, and the way out


@pytest.mark.parametrize(
    "text",
    [
        "",
        "[]",
        "{}",
        '{"plugins": []}',
        '{"plugins": {"a": 1}}',
        '{"plugins": {"a": {"sha256": "../../x", "mandatory": false}}}',
        '{"plugins": {"../a": {"sha256": "' + "0" * 64 + '", "mandatory": false}}}',
        '{"plugins": {"a": {"sha256": "' + "0" * 64 + '", "mandatory": 1}}}',
    ],
)
def test_a_damaged_list_is_an_error(tmp_path, text):
    write(tmp_path, text, "plugins.json")
    with pytest.raises(store.PluginStoreError, match="damaged"):
        store.load_added(tmp_path, timeout_s=5)


# The commands


@pytest.fixture
def run(monkeypatch):
    monkeypatch.delenv("CI", raising=False)
    return lambda *args, **options: CliRunner().invoke(cli.main, [*map(str, args)], **options)


@pytest.fixture
def benign(tmp_path):
    path = tmp_path / "benign.tgz"
    path.write_bytes(build("bs-fixture-benign"))
    return path


def test_an_added_plugin_counts_in_every_scan(run, tmp_path, benign, audit_log):
    assert run("scan", benign).exit_code == 0
    added = run("plugin", "add", write(tmp_path, source(f"yield {FOUND}")), "--yes")
    assert added.exit_code == 0
    assert "no sandbox" in added.stderr

    result = run("scan", benign, "--json")
    assert result.exit_code == 3
    report = json.loads(result.stdout)
    assert [p["id"] for p in report["plugins"]][-1] == "my-check"
    assert report["plugins"][-1]["status"] == "finding"
    assert report["plugins"][-1]["sha256"] in added.stdout
    assert report["plugins"][0]["sha256"] is None
    assert report["risk"]["family_scores"]["x_my_check"] == pytest.approx(0.44)
    assert report["risk"]["rules_fired"] == []
    event = json.loads(audit_log.read_text(encoding="utf-8").splitlines()[-1])
    assert event["plugins"][-1]["sha256"] == report["plugins"][-1]["sha256"]

    listed = run("plugin", "list").stdout
    assert "my-check           1.2.3    added     optional" in listed
    assert all(item.id in listed for item in builtin_plugins())
    assert run("plugin", "remove", "my-check").exit_code == 0
    assert run("scan", benign).exit_code == 0


def test_nothing_is_added_without_a_yes(run, tmp_path, plugin_folder, monkeypatch):
    path = write(tmp_path, source("return []"))
    result = run("plugin", "add", path)
    assert result.exit_code == 2
    assert "--yes" in result.stderr
    monkeypatch.setattr("boomstack.commands._interactive", lambda: True)
    assert run("plugin", "add", path, input="\n").exit_code == 2
    assert not plugin_folder.exists()
    assert run("plugin", "add", path, input="y\n").exit_code == 0
    assert plugin_folder.exists()


def test_a_plugin_that_is_added_again_stays_mandatory(run, tmp_path, plugin_folder):
    def kept():
        return store.find("my-check", plugin_folder)

    first = write(tmp_path, source("return []"))
    second = write(tmp_path, source("return []").replace("1.2.3", "2.0.0"), "second.py")
    done = run("plugin", "add", first, "--yes")
    assert "replaces" not in done.stdout
    assert not kept().mandatory
    run("plugin", "add", first, "--yes", "--mandatory")

    done = run("plugin", "add", second, "--yes")
    assert "kind:    mandatory" in done.stdout
    assert "replaces: 1.2.3, mandatory" in done.stdout
    assert kept() == store.Added("2.0.0", True)

    done = run("plugin", "add", first, "--yes", "--optional")
    assert "kind:    optional" in done.stdout
    assert "replaces: 2.0.0, mandatory" in done.stdout
    assert kept() == store.Added("1.2.3", False)


def test_a_mandatory_plugin_with_a_changed_copy_can_be_added_again(run, tmp_path, plugin_folder):
    path = write(tmp_path, source("return []"))
    run("plugin", "add", path, "--yes", "--mandatory")
    next(plugin_folder.glob("*.py")).write_text("", encoding="utf-8")
    done = run("plugin", "add", path, "--yes")
    assert done.exit_code == 0
    assert "replaces: a copy that can no longer be used, mandatory" in done.stdout
    assert store.find("my-check", plugin_folder) == store.Added("1.2.3", True)


def test_a_plugin_whose_id_became_that_of_a_built_in_one(
    run, tmp_path, benign, plugin_folder, monkeypatch
):
    path = write(tmp_path, source("return []"))
    run("plugin", "add", path, "--yes", "--mandatory")
    # As after an update that brings a check with this id.
    taken = store._taken_ids() | {"my-check"}
    monkeypatch.setattr(store, "_taken_ids", lambda: taken)
    for command in (("scan", benign), ("plugin", "list")):
        done = run(*command)
        assert (done.exit_code, done.stdout) == (2, "")
        assert "BoomStack now has itself" in done.stderr
        assert "`boomstack plugin remove my-check`" in done.stderr
        assert "add it again with another id and `--mandatory`" in done.stderr
    done = run("plugin", "add", path, "--yes")
    assert done.exit_code == 2
    assert "give yours another one" in done.stderr
    assert run("plugin", "remove", "my-check").exit_code == 0
    assert run("scan", benign).exit_code == 0


def test_a_kept_file_that_can_no_longer_be_used_says_how_to_go_on(tmp_path, monkeypatch):
    folder = tmp_path / "store"
    store.add(plugin(tmp_path, "return []"), folder)
    monkeypatch.setattr(store, "_MAX_SUMMARY", 3)  # as if a newer version wanted something else
    with pytest.raises(store.PluginStoreError, match="summary.*plugin remove my-check"):
        store.load_added(folder, timeout_s=5)


def test_a_failing_plugin_is_named_in_the_report(run, tmp_path, benign):
    path = write(tmp_path, source("raise RuntimeError('boom')"))
    run("plugin", "add", path, "--yes")
    result = run("scan", benign)
    assert result.exit_code == 0
    assert "The my-check plugin failed" in result.stdout.replace("\n", " ")
    run("plugin", "add", path, "--yes", "--mandatory")
    result = run("scan", benign, "--json")
    assert result.exit_code == 3
    report = json.loads(result.stdout)
    assert not report["risk"]["complete"]
    assert "mandatory plugin my-check failed" in report["risk"]["incomplete_reasons"][0]


def test_a_flood_of_one_signal_does_not_hide_one_that_the_policy_blocks(run, tmp_path, benign):
    body = """
yield finding(self, "rare", Severity.HIGH, 0.01, [], "blocked by the policy")
for n in range(5000):
    yield finding(self, "noise", Severity.HIGH, 0.1, [], str(n))
"""
    policy = """
version = "test"
[[rule]]
id = "no-rare"
when = { signal = "x_my_check.rare" }
action = "block"
[[rule]]
id = "default"
action = "allow"
"""
    run("plugin", "add", write(tmp_path, source(body)), "--yes")
    result = run("scan", benign, "--json", "--policy", write(tmp_path, policy, "policy.toml"))
    assert result.exit_code == 4
    assert json.loads(result.stdout)["decision"]["rule_id"] == "no-rare"


def test_the_report_says_that_not_all_findings_are_listed(run, tmp_path, benign):
    run("plugin", "add", write(tmp_path, source(FLOOD.replace("0.9", "0"))), "--yes")
    result = run("scan", benign, "--json")
    assert result.exit_code == 3
    report = json.loads(result.stdout)
    assert report["risk"]["complete"]
    assert report["risk"]["family_scores"]["x_my_check"] == pytest.approx(0.44)
    assert any(
        "What the my-check plugin reports is not complete" in n for n in report["limitations"]
    )


def test_there_is_no_scan_with_a_plugin_that_was_changed(run, tmp_path, benign, plugin_folder):
    run("plugin", "add", write(tmp_path, source("return []")), "--yes")
    next(plugin_folder.glob("*.py")).write_text("", encoding="utf-8")
    result = run("scan", benign)
    assert result.exit_code == 2
    assert "changed on disk" in result.stderr
    assert result.stdout == ""


def test_it_runs_for_every_package_of_an_install(tmp_path, config):
    added = plugin(tmp_path, f"yield {FOUND}")
    scans = scan_plan(
        AskedPip(parse_spec("app"), TARGET),
        plan_of(WHEELS),
        config,
        load_policy(),
        "developer",
        fetcher=index_with(WHEELS),
        advisories=StaticAdvisories(),
        now=NOW,
        added_plugins=[added],
    )
    assert len(scans) == len(WHEELS)
    for scan in scans:
        assert "x_my_check.seen" in {f["signal_id"] for f in scan.report["findings"]}
    assert multiprocessing.active_children() == []


# The example


def test_the_example_finds_what_it_says(tmp_path, config):
    added = store.read_plugin(EXAMPLE, mandatory=False, timeout_s=30)
    path = tmp_path / "p.tgz"
    code = b"// one\nconst place = 'Exodus/exodus.wallet';\n"
    members = [
        Member("package/package.json", manifest("p", scripts={"postinstall": "node a.js"})),
        Member("package/a.js", code),
        Member("package/b.js", code),
        Member("package/c.js", b"module.exports = 1;\n"),
    ]
    path.write_bytes(make_tgz(members))
    run = run_scan(str(path), config, load_policy(), "developer", now=NOW, added_plugins=[added])
    found = {
        f.evidence[0].location: f.severity
        for f in run.evaluation.assessment.findings
        if f.plugin_id == "wallet-files"
    }
    assert found == {"package/a.js:2": Severity.HIGH, "package/b.js:2": Severity.MEDIUM}
