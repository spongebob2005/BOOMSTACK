"""Property tests: hostile or broken input must end in a handled result, never a crash.

Each component that reads network or package data is given arbitrary input and may only answer in
its documented ways. An unexpected exception type would stop a scan without a report, so it fails
the test even when the input is nonsense.
"""

import gzip
import json
from datetime import UTC, datetime

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from boomstack.acquisition.acquire import acquire_registry
from boomstack.acquisition.fetch import RequestsFetcher, ResponseTooLarge, UrlRefused
from boomstack.acquisition.integrity import verify
from boomstack.acquisition.unpack import read_archive
from boomstack.advisories import AdvisoryCache, InvalidAnswer, OsvClient, parse_osv_page
from boomstack.config import load_config
from boomstack.deadline import NO_DEADLINE
from boomstack.ecosystems.errors import PackageNotFound, RegistryError, VersionNotFound
from boomstack.ecosystems.npm.history import package_history
from boomstack.ecosystems.npm.registry import resolve
from boomstack.ecosystems.npm.spec import parse_spec
from boomstack.features.js_ast import analyse_js
from boomstack.features.npm_extract import extract
from boomstack.features.scripts import analyse_scripts
from boomstack.models import PackageIdentity
from boomstack.plugins.base import AnalysisContext, run_plugins
from boomstack.plugins.builtin.metadata_anomaly import MetadataAnomalyPlugin
from boomstack.plugins.registry import builtin_plugins
from boomstack.policy.engine import PolicyError, load_policy
from boomstack.report import build_report, dump_report
from boomstack.scan import run_scan
from boomstack.untrusted import MAX_JSON_DEPTH, parse_json
from tests.conftest import REGISTRY, FakeFetcher, serve
from tests.fixtures.build_fixtures import Member, build, make_tgz
from tests.strategies import FUZZ, json_values

CONFIG = load_config()
NOW = datetime(2026, 12, 9, tzinfo=UTC)
BENIGN_TAR = gzip.decompress(build("bs-fixture-benign"))


def packument_like():
    """Documents shaped roughly like a packument, so the deeper checks are reached too."""
    entry = st.fixed_dictionaries(
        {},
        optional={
            "name": st.sampled_from(["express", "other"]) | json_values,
            "version": st.sampled_from(["1.0.0", "2.0.0"]) | json_values,
            "dist": st.fixed_dictionaries(
                {},
                optional={
                    "tarball": st.text(max_size=40) | json_values,
                    "integrity": st.text(max_size=40) | json_values,
                    "shasum": st.text(max_size=40) | json_values,
                },
            )
            | json_values,
        },
    )
    return st.fixed_dictionaries(
        {},
        optional={
            "name": st.sampled_from(["express", "other"]) | json_values,
            "dist-tags": st.dictionaries(st.sampled_from(["latest", "next"]), json_values)
            | json_values,
            "versions": st.dictionaries(st.sampled_from(["1.0.0", "2.0.0", "x"]), entry)
            | json_values,
        },
    )


@FUZZ
@given(doc=packument_like() | json_values, spec=st.sampled_from(["express", "express@1.0.0"]))
def test_resolve_only_raises_registry_errors(doc, spec):
    if not isinstance(doc, dict):
        return
    try:
        resolution = resolve(parse_spec(spec), doc)
    except RegistryError:
        return
    assert resolution.name == "express"
    assert isinstance(resolution.tarball_url, str)


@FUZZ
@given(url=st.text(max_size=80) | st.from_regex(r"https://[^/]{0,30}/[a-z]{0,10}", fullmatch=True))
def test_url_check_only_refuses(url):
    fetcher = RequestsFetcher(REGISTRY, connect_timeout_s=1, read_timeout_s=1, deadline=NO_DEADLINE)
    try:
        fetcher.check_url(url)
    except UrlRefused:
        return


@FUZZ
@given(
    data=st.binary(max_size=64),
    integrity=st.none() | st.text(max_size=120),
    shasum=st.none() | st.text(max_size=60),
)
def test_integrity_check_always_returns_a_status(data, integrity, shasum):
    result = verify(data, integrity, shasum)
    assert result.status in ("verified", "weak_sha1", "missing", "unverifiable", "mismatch")


@FUZZ
@given(data=st.binary(max_size=2048))
def test_archive_reader_never_raises_on_arbitrary_bytes(data):
    contents = read_archive(data, CONFIG.limits)
    assert not contents.complete


@FUZZ
@given(
    edits=st.lists(st.tuples(st.integers(0, len(BENIGN_TAR) - 1), st.integers(0, 255)), max_size=8)
)
def test_archive_reader_never_raises_on_damaged_tarballs(edits):
    raw = bytearray(BENIGN_TAR)
    for offset, value in edits:
        raw[offset] = value
    read_archive(gzip.compress(bytes(raw)), CONFIG.limits)


@FUZZ
@given(doc=packument_like() | json_values, raw=st.none() | st.binary(max_size=200))
def test_acquisition_ends_in_a_result_or_a_usage_error(doc, raw):
    body = raw if raw is not None else json.dumps(doc).encode()
    fetcher = FakeFetcher({f"{REGISTRY}/express": body})
    try:
        result = acquire_registry(parse_spec("express"), CONFIG, fetcher)
    except (PackageNotFound, VersionNotFound):
        return
    # Nothing here serves a tarball that matches, so no scan can be complete.
    assert not result.complete
    assert result.findings


@FUZZ
@given(
    doc=packument_like().map(lambda d: d.get("versions")) | json_values,
    spec=st.sampled_from(["express", "express@1.0.0"]),
    raw=st.none() | st.binary(max_size=200),
)
def test_the_document_of_one_version_ends_in_a_result_too(doc, spec, raw):
    if isinstance(doc, dict) and "1.0.0" in doc:
        doc = doc["1.0.0"]
    body = raw if raw is not None else json.dumps(doc).encode()
    responses = {f"{REGISTRY}/express": ResponseTooLarge("too big")}
    responses |= {f"{REGISTRY}/express/{selector}": body for selector in ("latest", "1.0.0")}
    result = acquire_registry(parse_spec(spec), CONFIG, FakeFetcher(responses))
    assert not result.complete
    assert result.findings


# Analysis: package text and registry history are attacker-controlled too.


@FUZZ
@given(source=st.text(max_size=400))
def test_javascript_analyser_never_raises(source):
    for use_tree in (True, False):
        result = analyse_js("package/a.js", source, use_tree=use_tree)
        assert all(o.path == "package/a.js" for o in result.observations)


@FUZZ
@given(manifest=json_values, text=st.text(max_size=200))
def test_script_analyser_never_raises(manifest, text):
    if isinstance(manifest, dict):
        files = {"package/a.js": "1;"}
        analyse_scripts(manifest, text, "package/package.json", "package", files, True)


# Commands built from the words that steer hook following, so the fuzzer reaches the resolver,
# the shell and npm branches and the nesting limits rather than only unmatched text.
_SHELL_WORDS = st.sampled_from(
    ["node", "sh", "-c", "cmd", "/c", "npm", "run", "yarn", "a", "b", "x.sh", "x.js", "./x.sh"]
    + ["../x.js", "/etc/x", "C:/x", "&&", "|", ";", "'", '"', "(", "`", "-e", "bin/run", "\\"]
    + ["<", "<<", "<<<", "EOF", ">", "2>&1", "-r", "--require", "--run", "--", "-", "cat", "echo"]
    + ["source", ".", "python3", "-m", "powershell", "-File", "-Command", "npx", "install"]
    + ["curl", "https://example.test/x", "require('./a')", "\n"]
)
_COMMANDS = st.lists(_SHELL_WORDS | st.text(max_size=8), max_size=30).map(" ".join)


@FUZZ
@given(
    scripts=st.dictionaries(
        st.sampled_from(["preinstall", "install", "postinstall", "a", "b"]), _COMMANDS
    ),
    files=st.dictionaries(
        st.sampled_from(["package/x.sh", "package/x.js", "package/bin/run", "package/a"]),
        st.none() | _COMMANDS.map(lambda c: c.replace(" ; ", "\n")),
    ),
)
def test_hook_following_never_raises_and_stays_in_the_package(scripts, files):
    manifest = {"name": "p", "version": "1.0.0", "scripts": scripts}
    observations = analyse_scripts(manifest, "{}", "package/package.json", "package", files, False)
    for o in observations:
        assert o.in_script
        if o.kind in ("script.runs_js", "script.runs_file"):
            assert files.get(o.path) is not None  # only files whose text was read are followed


@FUZZ
@given(
    scripts=st.dictionaries(
        st.sampled_from(["preinstall", "install", "postinstall", "test"]), st.text(max_size=120)
    ),
    code=st.text(max_size=300),
)
def test_scan_of_arbitrary_package_text_ends_in_a_decision(scripts, code):
    data = make_tgz(
        [
            Member("package/package.json", json.dumps({"name": "p", "scripts": scripts}).encode()),
            Member("package/index.js", code.encode("utf-8", "surrogatepass")),
        ]
    )
    contents = read_archive(data, CONFIG.limits)
    identity = PackageIdentity("npm", "p", "1.0.0", REGISTRY)
    context = AnalysisContext(identity, contents, extract(contents, CONFIG.limits), None, NOW)
    run = run_plugins(builtin_plugins(), context)
    assert all(o.status != "error" for o in run.outcomes), run.outcomes


def manifest_like():
    """The fields of a package.json that installers act on, some in forms that npm takes too."""
    names = st.sampled_from(["a", "@s/b", "../npm", "constructor", "\ud800", ""])
    values = st.sampled_from(["^1", "u/r#x", "git@github.com:u/r", "bin/a", "node a.js", "\ud800"])
    tables = (
        st.dictionaries(names, values | json_values, max_size=3)
        | st.lists(values, max_size=3)
        | values
        | json_values
    )
    fields = ["dependencies", "optionalDependencies", "peerDependencies", "peerDependenciesMeta"]
    scripts = st.dictionaries(st.sampled_from(["preinstall", "install", "test"]), values)
    return st.fixed_dictionaries(
        {},
        optional={
            **dict.fromkeys([*fields, "bin", "gypfile"], tables),
            "scripts": scripts | json_values,
            "directories": st.fixed_dictionaries({"bin": values | json_values}) | json_values,
        },
    )


ADDED = {
    "dependencies": {"added": "1"},
    "optionalDependencies": {"added": "u/r"},
    "peerDependencies": {"added": "*"},
    "scripts": {"postinstall": "node added.js"},
    "bin": {"added": "added.js"},
}


@settings(FUZZ, max_examples=150)  # each one is a whole scan
@given(
    file=manifest_like(),
    entry=st.none() | manifest_like(),
    added=st.none() | st.sampled_from(sorted(ADDED)),
    package_manager=st.sampled_from(["npm", "bun"]),
)
def test_what_only_the_registry_names_is_always_reported(file, entry, added, package_manager):
    identity = {"name": "p", "version": "1.0.0"}
    data = make_tgz([Member("package/package.json", json.dumps({**identity, **file}).encode())])
    fetcher = serve("p", {"1.0.0": data})
    document = json.loads(fetcher.responses[f"{REGISTRY}/p"])
    listed = document["versions"]["1.0.0"]
    if entry is not None:
        document["versions"]["1.0.0"] = listed = {**identity, **entry, "dist": listed["dist"]}
    if added is not None:
        old = listed.get(added)
        listed[added] = {**(old if isinstance(old, dict) else {}), **ADDED[added]}
        # npm then does not install or create it either.
        listed.pop("peerDependenciesMeta", None)
    fetcher.responses[f"{REGISTRY}/p"] = json.dumps(document).encode()

    run = run_scan(
        "p",
        CONFIG,
        load_policy(),
        "developer",
        package_manager=package_manager,
        fetcher=fetcher,
        now=NOW,
    )
    assessment = run.evaluation.assessment
    assert all(o.status != "error" for o in run.evaluation.plugin_run.outcomes)
    found = [f for f in assessment.findings if f.plugin_id == "manifest-integrity"]
    if added is not None:
        assert found
    elif entry is None:
        assert not found
    dump_report(build_report(run, CONFIG, load_policy())).encode()


targets = st.recursive(
    st.text(alphabet="./*#?%2exp \t\\", max_size=8) | st.sampled_from(["./x.txt", "fs", "p/x"]),
    lambda inner: (
        st.lists(inner, max_size=3)
        | st.dictionaries(st.sampled_from([".", "./*", "./x", "#x", "#*", "node"]), inner)
    ),
    max_leaves=8,
)


@FUZZ
@given(
    tables=st.fixed_dictionaries({}, optional=dict.fromkeys(["exports", "imports"], targets)),
    specifier=st.text(alphabet="./*#?%2exp \t:", max_size=8) | st.sampled_from(["#x", "p", "p/x"]),
)
def test_any_table_of_modules_ends_in_a_result(tables, specifier):
    document = {"name": "p", "main": specifier, "scripts": {"install": "node i"}, **tables}
    code = f"require({json.dumps(specifier)}); new Worker({json.dumps(specifier)})"
    members = [
        Member("package/package.json", json.dumps(document).encode()),
        Member("package/i.js", code.encode()),
        Member("package/x.txt", b"1"),
    ]
    extraction = extract(read_archive(make_tgz(members), CONFIG.limits), CONFIG.limits)
    assert "package/i.js" in extraction.script_files <= {member.name for member in members}


@FUZZ
@given(doc=packument_like() | json_values, version=st.sampled_from(["1.0.0", "2.0.0", "x"]))
def test_metadata_plugin_never_fails_on_arbitrary_history(doc, version):
    if not isinstance(doc, dict):
        return
    contents = read_archive(build("bs-fixture-benign"), CONFIG.limits)
    identity = PackageIdentity("npm", "express", version, REGISTRY)
    history = package_history(doc, version)
    context = AnalysisContext(identity, contents, extract(contents, CONFIG.limits), history, NOW)
    list(MetadataAnomalyPlugin().analyse(context))


# Advisory lookup: OSV's answers come over the network, the cache file from disk.


def osv_like():
    """Answers shaped roughly like OSV's, so the per-advisory checks are reached too."""
    advisory = st.fixed_dictionaries(
        {},
        optional={
            "id": st.sampled_from(["MAL-2025-1", "GHSA-a-b", "x"]) | json_values,
            "summary": st.text(max_size=20) | json_values,
            "database_specific": st.fixed_dictionaries(
                {},
                optional={
                    "cwe_ids": st.lists(st.sampled_from(["CWE-506", "CWE-79"])) | json_values
                },
            )
            | json_values,
        },
    )
    return st.fixed_dictionaries(
        {},
        optional={
            "vulns": st.lists(advisory, max_size=3) | json_values,
            "next_page_token": st.none() | st.text(max_size=5) | json_values,
        },
    )


@FUZZ
@given(doc=osv_like() | json_values)
def test_osv_answer_parser_only_raises_invalid_answer(doc):
    try:
        advisories, _ = parse_osv_page(doc)
    except InvalidAnswer:
        return
    assert all(a.malicious for a in advisories if a.id.startswith("MAL-"))


class _Response:
    def __init__(self, status, body):
        self.status_code, self.headers, self._body = status, {}, body

    def iter_content(self, size):
        yield self._body

    def close(self):
        pass


class _Session:
    def __init__(self, status, body):
        self.response, self.auth = _Response(status, body), None

    def post(self, url, **kwargs):
        return self.response


@FUZZ
@given(
    status=st.sampled_from([200, 200, 200, 404, 500]),
    body=st.binary(max_size=200) | (osv_like() | json_values).map(lambda d: json.dumps(d).encode()),
)
def test_osv_lookup_always_ends_in_a_result(status, body):
    osv = OsvClient(
        connect_timeout_s=1, read_timeout_s=1, deadline=NO_DEADLINE, session=_Session(status, body)
    )
    result = osv.lookup(PackageIdentity("npm", "express", "5.2.1", REGISTRY))
    assert result.status in ("ok", "failed")
    if result.status == "failed":
        assert result.failure_signal in ("advisory.unreachable", "advisory.invalid_answer")


@FUZZ
@given(content=st.binary(max_size=300) | json_values.map(lambda d: json.dumps(d).encode()))
def test_advisory_cache_reader_never_raises(content, tmp_path_factory):
    cache = AdvisoryCache(tmp_path_factory.mktemp("cache"))
    package = PackageIdentity("npm", "express", "5.2.1", REGISTRY)
    cache.store(package, [], datetime.now(UTC))
    [file] = cache.folder.iterdir()
    file.write_bytes(content)
    cached = cache.load(package)
    assert cached is None or isinstance(cached, tuple)


@FUZZ
@given(text=st.text(max_size=300))
def test_policy_loader_only_raises_policy_errors(text, tmp_path_factory):
    path = tmp_path_factory.mktemp("policy") / "policy.toml"
    path.write_text(text, encoding="utf-8", errors="surrogatepass")
    try:
        load_policy(path)
    except PolicyError:
        return


@pytest.mark.parametrize("text", ["\ufeff{}", "\ufeff{}".encode()])
def test_a_byte_order_mark_before_json_is_skipped_as_npm_does(text):
    assert parse_json(text) == {}
    with pytest.raises(ValueError, match="BOM|Expecting"):
        parse_json("\ufeff\ufeff{}")


@pytest.mark.parametrize(("opening", "closing"), [("[", "]"), ('{"a":', "}")])
def test_json_nesting_has_the_same_limit_on_every_python(opening, closing):
    def nested(depth):
        return opening * (depth - 1) + "[]" + closing * (depth - 1)

    parse_json(nested(MAX_JSON_DEPTH))
    for depth in (MAX_JSON_DEPTH + 1, 100_000):
        with pytest.raises(ValueError, match="too deep"):
            parse_json(nested(depth))


@pytest.mark.parametrize("use_tree", [True, False])
def test_digits_of_other_scripts_do_not_stop_the_analysis(use_tree):
    # A digit that is not ASCII is not part of an address, and must not end the scan either.
    source = "a = '1.1.1.\u0663'; b = '192.0.2.\uff11'; require('child_process');"
    found = analyse_js("package/a.js", source, use_tree=use_tree).observations
    assert [o.detail for o in found] == ["child_process"]
