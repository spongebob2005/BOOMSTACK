"""What a package makes the installer fetch besides itself."""

import json
import time
from datetime import UTC, datetime

import pytest

from boomstack.ecosystems.npm.lockfile import alias_target, read_lockfile, registry_name
from boomstack.models import (
    ArchiveContents,
    Dependency,
    EarlierVersion,
    HistorySource,
    Manifest,
    Manifests,
    PackageHistory,
    PackageIdentity,
    Release,
)
from boomstack.plugins.base import AnalysisContext, run_plugins
from boomstack.plugins.builtin.dependency_risk import DependencyRiskPlugin
from boomstack.policy.engine import load_policy
from boomstack.report import build_report
from boomstack.scan import run_scan
from tests.conftest import REGISTRY, StaticAdvisories, serve, serve_pypi
from tests.fixtures.build_fixtures import Member, make_tgz
from tests.fixtures.python_packages import (
    METADATA,
    SDIST,
    SDIST_NAME,
    TARGET,
    WHEEL,
    WHEEL_NAME,
    file_url,
    wheel,
)

NOW = datetime(2026, 12, 24, 12, 0, tzinfo=UTC)
WEB = "https://192.0.2.1/x.tgz"


def report_on(config, target, package_manager="npm", **kwargs):
    policy = load_policy()
    run = run_scan(
        str(target),
        config,
        policy,
        "developer",
        package_manager=package_manager,
        python=TARGET,
        advisories=StaticAdvisories(),
        now=NOW,
        **kwargs,
    )
    return build_report(run, config, policy)


def about(report):
    return {
        f["signal_id"]: (f["severity"], [e["excerpt"] for e in f["evidence"]])
        for f in report["findings"]
        if f["plugin_id"] == "dependency-risk"
    }


def package(version="1.0.0", *members, name="p", **fields):
    document = {"name": name, "version": version, **fields}
    return make_tgz([Member("package/package.json", json.dumps(document).encode()), *members])


def releases(versions, name="p"):
    """The fields of each version, from the first to the last, which is the one that is scanned."""
    fetcher = serve(name, {v: package(v, name=name, **fields) for v, fields in versions.items()})
    address = f"{REGISTRY}/{name.replace('/', '%2F')}"
    document = json.loads(fetcher.responses[address])
    document["dist-tags"] = {"latest": list(versions)[-1]}
    document["time"] = {v: f"2026-0{n}-01T00:00:00.000Z" for n, v in enumerate(versions, 1)}
    for version, fields in versions.items():
        document["versions"][version].update(fields)
    fetcher.responses[address] = json.dumps(document).encode()
    return fetcher


def compare(config, before, now, versions=("1.0.0", "1.0.1"), name="p", package_manager="npm"):
    fetcher = releases(dict(zip(versions, (before, now), strict=True)), name)
    return about(report_on(config, name, package_manager, fetcher=fetcher))


# New dependencies


@pytest.mark.parametrize("package_manager", ["npm", "bun"])
@pytest.mark.parametrize(
    ("versions", "severity"),
    [
        (("1.0.0", "1.0.1"), "medium"),
        (("1.0.0-rc.1", "1.0.0"), "medium"),
        (("1.0.9", "1.1.0"), "low"),
        (("1.1.1", "2.1.2"), "low"),
    ],
)
def test_a_new_dependency(config, package_manager, versions, severity):
    before = {"dependencies": {"known-for-long": "^1.0.0"}}
    now = {"dependencies": {"known-for-long": "^2.0.0", "some-new-thing": "^4.2.1"}}
    found = compare(config, before, now, versions, package_manager=package_manager)
    assert found == {"deps.added": (severity, ["some-new-thing: ^4.2.1"])}


@pytest.mark.parametrize(
    ("before", "now", "name", "is_new"),
    [
        ({}, {"optionalDependencies": {"some-new-thing": "1"}}, "p", True),
        ({}, {"peerDependencies": {"some-new-thing": "1"}}, "p", True),
        ({}, {"devDependencies": {"some-new-thing": "1"}}, "p", False),
        (
            {"peerDependencies": {"some-thing": "1"}},
            {"dependencies": {"some-thing": "1"}},
            "p",
            False,
        ),
        # Nobody else can publish under a name that is already well known.
        ({}, {"dependencies": {"express": "^4.0.0"}}, "p", False),
        ({}, {"dependencies": {"@team/new": "1"}}, "@team/p", False),
        ({}, {"dependencies": {"@other/new": "1"}}, "@team/p", True),
        ({}, {"dependencies": {"@team/new": "1"}}, "p", True),
        # The name before "npm:" is only that of the folder.
        ({}, {"dependencies": {"express": "npm:some-new-thing@1"}}, "p", True),
        (
            {"dependencies": {"a": "npm:some-thing@1"}},
            {"dependencies": {"a": "npm:some-new-thing@1"}},
            "p",
            True,
        ),
        (
            {"dependencies": {"some-thing": "1"}},
            {"dependencies": {"a": "npm:some-thing@1"}},
            "p",
            False,
        ),
    ],
)
def test_what_counts_as_new(config, before, now, name, is_new):
    assert ("deps.added" in compare(config, before, now, name=name)) == is_new


def test_a_dependency_that_only_the_index_names_counts(config):
    fetcher = releases({"1.0.0": {}, "1.0.1": {}})
    document = json.loads(fetcher.responses[f"{REGISTRY}/p"])
    document["versions"]["1.0.1"]["dependencies"] = {"some-new-thing": "1", "far": WEB}
    fetcher.responses[f"{REGISTRY}/p"] = json.dumps(document).encode()
    report = report_on(config, "p", fetcher=fetcher)
    shown = ["some-new-thing: 1", f"far: {WEB}"]
    assert about(report) == {
        "deps.added": ("medium", shown),
        "deps.remote_address": ("high", shown[1:]),
    }
    places = {
        (e["kind"], e["location"])
        for f in report["findings"]
        if f["plugin_id"] == "dependency-risk"
        for e in f["evidence"]
    }
    assert places == {("metadata", "versions.1.0.1")}


def pypi(before, now, versions=("1.0", "1.0.1")):
    names = [f"demo-{version}-py3-none-any.whl" for version in versions]
    days = ("2026-01-01T00:00:00.000000Z", "2026-02-01T00:00:00.000000Z")
    texts = [
        f"Metadata-Version: 2.1\nName: demo\nVersion: {version}\n"
        + "".join(f"Requires-Dist: {line}\n" for line in lines)
        for version, lines in zip(versions, (before, now), strict=True)
    ]
    return serve_pypi(
        "demo",
        {
            names[0]: wheel(texts[0], version=versions[0]),
            names[1]: wheel(texts[1], version=versions[1]),
        },
        each={name: {"upload-time": day} for name, day in zip(names, days, strict=True)},
    )


@pytest.mark.parametrize(
    ("before", "now", "expected"),
    [
        (["Some_Thing>=1"], ["some-thing>=2"], []),
        ([], ["some-new-thing>=1"], ["some-new-thing: >=1"]),
        ([], ["some-new-thing>=1; os_name == 'nt'"], ["some-new-thing: >=1"]),
        # It is not installed unless somebody asks for the extra.
        ([], ["some-new-thing; extra == 'x'"], []),
        (["some-new-thing; extra == 'x'"], ["some-new-thing"], ["some-new-thing: "]),
        ([], ["requests"], []),
    ],
)
def test_a_new_requirement_of_a_python_package(config, before, now, expected):
    found = about(report_on(config, "demo", "pip", fetcher=pypi(before, now)))
    assert found == ({"deps.added": ("medium", expected)} if expected else {})


@pytest.mark.parametrize(
    ("versions", "severity"),
    [(("1", "1.0.1"), "medium"), (("1", "2"), "low"), (("1!1.0", "1!2.0"), "low")],
)
def test_the_versions_of_a_python_package(config, versions, severity):
    fetcher = pypi([], ["some-new-thing"], versions)
    assert about(report_on(config, "demo", "pip", fetcher=fetcher))["deps.added"][0] == severity


def test_requirements_that_are_not_known_are_said_so(config):
    fetcher = pypi([], ["some-new-thing"])
    del fetcher.responses[f"{file_url('demo-1.0-py3-none-any.whl')}.metadata"]
    report = report_on(config, "demo", "pip", fetcher=fetcher)
    assert about(report) == {}
    assert "what 1.0 depends on is not known: " in "".join(report["limitations"])
    assert report["risk"]["complete"]


def test_a_local_file_has_nothing_to_compare_with(config, tmp_path):
    path = tmp_path / "p-1.0.0.tgz"
    path.write_bytes(package(dependencies={"some-new-thing": "1", "expresz": "1", "far": WEB}))
    report = report_on(config, path)
    assert about(report) == {
        "deps.lookalike_name": ("low", ["expresz vs express"]),
        "deps.remote_address": ("high", [f"far: {WEB}"]),
    }
    assert "a local file has no earlier version" in "".join(report["limitations"])
    assert report["risk"]["complete"]


def test_a_build_can_add_requirements(config, tmp_path):
    for name, data in ((WHEEL_NAME, WHEEL), (SDIST_NAME, SDIST)):
        path = tmp_path / name
        path.write_bytes(data)
        notes = "".join(report_on(config, path, "pip")["limitations"])
        assert ("the build can add dependencies" in notes) == (name == SDIST_NAME)


# Names that imitate others


@pytest.mark.parametrize(
    ("before", "name", "expected"),
    [
        ({}, "expresz", ("high", ["expresz vs express"])),
        ({}, "exprezz", ("medium", ["exprezz vs express"])),
        ({}, "Expresz", ("high", ["Expresz vs express"])),
        ({}, "npm:expresz@1", ("high", ["expresz vs express"])),
        ({"expresz": "1"}, "expresz", None),
        ({}, "express", None),
    ],
)
def test_a_new_dependency_that_imitates_another(config, before, name, expected):
    now = {"a": name} if ":" in name else {name: "^1.0.0"}
    found = compare(config, {"dependencies": before}, {"dependencies": now})
    assert found.get("deps.lookalike_name") == expected


def test_the_closest_names_are_shown_first(config):
    now = {"dependencies": {"exprezz": "1", "expresz": "1"}}
    severity, shown = compare(config, {}, now)["deps.lookalike_name"]
    assert (severity, shown) == ("high", ["expresz vs express", "exprezz vs express"])


def test_the_same_name_counts_for_little_if_nothing_is_known_about_it(config):
    found = about(
        report_on(config, "p", fetcher=releases({"1.0.0": {"dependencies": {"expresz": "1"}}}))
    )
    assert found == {"deps.lookalike_name": ("low", ["expresz vs express"])}


# Addresses of Python packages


@pytest.mark.parametrize(
    ("address", "signal"),
    [
        ("https://192.0.2.1/x-1.tar.gz", "deps.remote_address"),
        ("git+https://github.com/a/b@v1", "deps.repository_address"),
    ],
)
def test_a_requirement_with_an_address(config, tmp_path, address, signal):
    path = tmp_path / "demo-1.0-py3-none-any.whl"
    path.write_bytes(wheel(f"{METADATA}Requires-Dist: x @ {address}\n"))
    assert about(report_on(config, path, "pip"))[signal][1] == [f"x: {address}"]


# A lockfile in the package


def npm_file(name, version="1.0.0"):
    return f"https://registry.npmjs.org/{name}/-/{name.rpartition('/')[2]}-{version}.tgz"


def by_place(**packages):
    entries = {f"node_modules/{k.replace('__', '/node_modules/')}": v for k, v in packages.items()}
    return {"lockfileVersion": 3, "packages": {"": {"name": "p"}, **entries}}


def nested(**dependencies):
    return {"lockfileVersion": 1, "dependencies": dependencies}


def with_lockfile(config, document, *, file="npm-shrinkwrap.json", says=True, pm="npm", **fields):
    text = document if isinstance(document, bytes) else json.dumps(document).encode()
    fields = {"dependencies": {"thing": "^1.0.0"}, **fields}
    fetcher = serve("p", {"1.0.0": package("1.0.0", Member(f"package/{file}", text), **fields)})
    entry = json.loads(fetcher.responses[f"{REGISTRY}/p"])
    entry["versions"]["1.0.0"].update(fields, _hasShrinkwrap=says)
    fetcher.responses[f"{REGISTRY}/p"] = json.dumps(entry).encode()
    return report_on(config, "p", pm, fetcher=fetcher)


HONEST = [
    by_place(thing={"version": "1.0.0", "resolved": npm_file("thing")}),
    by_place(thing={"resolved": npm_file("thing")}, thing__inner={"resolved": npm_file("inner")}),
    by_place(thing={"resolved": f"{REGISTRY}/thing/-/thing-1.0.0.tgz"}),
    by_place(thing={"resolved": "https://registry.yarnpkg.com/thing/-/thing-1.0.0.tgz#abc"}),
    by_place(thing={"version": "1.0.0"}),
    by_place(thing={}, other={"name": "third", "resolved": npm_file("third")}),
    {"packages": {"node_modules/@a/b": {"resolved": npm_file("@a/b")}}},
    {"packages": {"node_modules/@a/b": {"resolved": npm_file("@a/b").replace("/b/", "%2fb/")}}},
    {"packages": {"node_modules/thing": {"resolved": "../thing", "link": True}}},
    {"packages": {"node_modules/thing": {"resolved": "folder/thing", "link": True}}},
    # npm ignores what is not in "node_modules".
    {"packages": {"thing": {"resolved": npm_file("other")}}},
    # The dependency "a" may have its own "thing", which is an alias.
    by_place(a__thing={"name": "other", "resolved": npm_file("other")}),
    nested(a={"dependencies": {"thing": {"version": "npm:other@1.0.0"}}}),
    nested(thing={"version": "1.0.0", "resolved": npm_file("thing")}),
    nested(thing={"version": "1.0.0", "dependencies": {"x": {"version": "npm:y@1.0.0"}}}),
    {},
]


@pytest.mark.parametrize("document", HONEST)
def test_an_honest_lockfile_is_mentioned(config, document):
    report = with_lockfile(config, document)
    assert about(report) == {"deps.brings_lockfile": ("low", [""])}
    assert report["risk"]["complete"]


@pytest.mark.parametrize(
    "document",
    [
        by_place(thing={"resolved": npm_file("other")}),
        by_place(thing={"resolved": npm_file("other").replace("https", "HTTP")}),
        by_place(
            thing={"resolved": "https://registry.npmjs.org/thing/-/../../other/-/other-1.0.0.tgz"}
        ),
        by_place(
            thing={"resolved": "https://registry.npmjs.org/thing/-/%2e%2e/%2e%2e/other/-/o.tgz"}
        ),
        by_place(thing={"resolved": "https://registry.npmjs.org/thing/-\\..\\..\\other/-/o.tgz"}),
        by_place(thing={"resolved": "https://registry.npmjs.org/something"}),
        # The lockfile says it openly, but the package.json does not.
        by_place(thing={"name": "other", "resolved": npm_file("other")}),
        by_place(thing={"name": "other"}),
        by_place(thing={}, thing__inner={"resolved": npm_file("other")}),
        nested(thing={"version": "1.0.0", "resolved": npm_file("other")}),
        nested(thing={"version": "npm:other@1.0.0"}),
        nested(thing={"version": "1", "dependencies": {"x": {"resolved": npm_file("other")}}}),
        {
            **by_place(thing={"resolved": npm_file("thing")}),
            **nested(thing={"version": "npm:other@1"}),
        },
    ],
)
def test_a_lockfile_that_installs_something_else(config, document):
    report = with_lockfile(config, document)
    severity, evidence = about(report)["deps.lockfile_replaces"]
    assert severity == "high"
    assert evidence[0].startswith(("thing: ", "inner: ", "x: "))
    assert report["decision"]["action"] == "warn"


def test_an_alias_that_the_package_asks_for(config):
    document = by_place(thing={"name": "other", "resolved": npm_file("other")})
    report = with_lockfile(config, document, dependencies={"thing": "npm:other@^1.0.0"})
    assert "deps.lockfile_replaces" not in about(report)


@pytest.mark.parametrize(
    ("document", "signal"),
    [
        (by_place(thing={"resolved": WEB}), "deps.remote_address"),
        (
            by_place(
                thing={"resolved": "https://registry.npmjs.org@192.0.2.1/thing/-/thing-1.tgz"}
            ),
            0,
        ),
        (
            by_place(
                thing={"resolved": "https://registry.npmjs.org.example.org/thing/-/thing-1.tgz"}
            ),
            0,
        ),
        (nested(thing={"version": WEB}), 0),
        (nested(thing={"version": "git+ssh://git@github.com/a/b.git"}), "deps.repository_address"),
        (
            by_place(thing={"resolved": "git+ssh://git@github.com/a/b.git"}),
            "deps.repository_address",
        ),
    ],
)
def test_a_lockfile_with_an_address(config, document, signal):
    found = about(with_lockfile(config, document))
    assert set(found) == {"deps.brings_lockfile", signal or "deps.remote_address"}


def test_an_address_in_both_tables_is_shown_once(config):
    document = {**by_place(thing={"resolved": WEB}), **nested(thing={"resolved": WEB})}
    assert about(with_lockfile(config, document))["deps.remote_address"] == (
        "high",
        [f"thing: {WEB}"],
    )


def test_a_repository_as_the_version(config):
    found = about(with_lockfile(config, nested(thing={"version": "github:user/repo"})))
    assert found["deps.repository_address"] == ("medium", ["thing: github:user/repo"])


def test_many_addresses_do_not_hold_up_the_scan(config):
    entries = {f"node_modules/a{n}": {"resolved": f"https://192.0.2.1/{n}"} for n in range(30_000)}
    started = time.perf_counter()
    found = about(with_lockfile(config, {"packages": entries}))
    assert time.perf_counter() - started < 10
    assert len(found["deps.remote_address"][1]) == 5


def test_a_password_in_a_lockfile_is_not_shown(config):
    report = with_lockfile(
        config, by_place(thing={"resolved": "https://me:hunter2@192.0.2.1/x.tgz"})
    )
    assert "hunter2" not in json.dumps(report)


REPLACES = by_place(thing={"resolved": npm_file("other")})


# npm 11 installs "other" for each of these.
@pytest.mark.parametrize(
    "packages",
    [
        {"x/../node_modules/thing": {"resolved": npm_file("other")}},
        {"./node_modules/thing": {"resolved": npm_file("other")}},
        {"node_modules//thing": {"resolved": npm_file("other")}},
        {"node_modules/thing/": {"resolved": npm_file("other")}},
        {"node_modules/x/../thing": {"resolved": npm_file("other")}},
        {"node_modules\\thing": {"resolved": npm_file("other")}},  # on Windows
        {"node_modules//thing": {"name": "other", "resolved": npm_file("other")}},
        {"node_modules\\thing": {"name": "other", "resolved": npm_file("other")}},
        {"node_modules/thing": {"resolved": "npm:other@1.0.0"}},
        {"node_modules/thing": {"resolved": "NPM:other@1.0.0"}},
        {"node_modules/thing": {"resolved": "third@npm:other@1.0.0"}},
        {"node_modules/thing": {"resolved": f"third@{npm_file('other')}"}},
        {"node_modules/thing": {"resolved": f"@a/b@{npm_file('other')}"}},
        {"node_modules/thing": {"resolved": f"{npm_file('other')}#thing"}},
        {"node_modules/thing": {"version": "npm:other@1.0.0"}},
        {"node_modules/thing": {"version": npm_file("other"), "resolved": ""}},
        {"node_modules/a/node_modules/thing": {"resolved": "npm:other@1.0.0"}},
    ],
)
def test_other_spellings_that_npm_follows(config, packages):
    assert "deps.lockfile_replaces" in about(with_lockfile(config, {"packages": packages}))


@pytest.mark.parametrize(
    ("options", "is_read"),
    [
        ({}, True),
        ({"file": "package-lock.json"}, True),
        ({"file": "NPM-Shrinkwrap.json"}, True),
        ({"says": False}, False),
        ({"file": "package-lock.json", "says": False}, False),
        ({"file": "lib/npm-shrinkwrap.json"}, False),
        ({"pm": "bun"}, False),
    ],
)
def test_when_npm_reads_the_lockfile(config, options, is_read):
    assert (
        "deps.lockfile_replaces" in about(with_lockfile(config, REPLACES, **options))
    ) == is_read


def test_a_local_file_with_a_lockfile(config, tmp_path):
    for file, is_read in (("npm-shrinkwrap.json", True), ("package-lock.json", False)):
        path = tmp_path / "p-1.0.0.tgz"
        path.write_bytes(package("1.0.0", Member(f"package/{file}", json.dumps(REPLACES).encode())))
        assert ("deps.lockfile_replaces" in about(report_on(config, path))) == is_read


@pytest.mark.parametrize("text", [b"{", b"[]", b"\xff", b'{"a": "' + b"x" * 3_000_000 + b'"}'])
def test_a_lockfile_that_cannot_be_read_leaves_the_scan_incomplete(config, text):
    report = with_lockfile(config, text)
    assert "npm-shrinkwrap.json could not be read" in "".join(report["risk"]["incomplete_reasons"])
    assert not report["risk"]["complete"]


@pytest.mark.parametrize("piece", ["a", "@", "@a/", "a@", "/", "npm:", "node_modules/", "../"])
def test_a_long_address_does_not_hold_up_the_scan(piece):
    long = piece * (400_000 // len(piece))
    started = time.perf_counter()
    entry = {"name": long, "version": long, "resolved": long}
    for package in read_lockfile(json.dumps({"packages": {f"node_modules/{long}": entry}})):
        registry_name(package.address, REGISTRY)
    assert time.perf_counter() - started < 5


@pytest.mark.parametrize("value", [None, 3, "x", [], {"thing": None}, {"thing": 3}, {"thing": {}}])
def test_malformed_lockfiles(value):
    for key in ("packages", "dependencies"):
        read_lockfile(json.dumps({key: value}))
    read_lockfile(json.dumps({"packages": {"node_modules/thing": value}}))
    read_lockfile(
        json.dumps({"packages": {"node_modules/thing": {"name": value, "resolved": value}}})
    )
    read_lockfile(json.dumps({"dependencies": {"thing": {"version": value, "resolved": value}}}))


def test_the_name_in_an_address():
    private = "https://npm.example.org/private"
    assert registry_name(f"{private}/@a/b/-/b-1.0.0.tgz", private) == "@a/b"
    assert registry_name("https://npm.example.org/private-not/b/-/b-1.tgz", private) is None
    assert registry_name("", "") is None
    assert registry_name("/b/-/b-1.tgz", "") is None


@pytest.mark.parametrize(
    ("wanted", "target"),
    [("npm:a@1", "a"), ("npm:@a/b@^1", "@a/b"), ("npm:a", "a"), ("NPM:a@1", "a"), ("^1", "")],
)
def test_the_package_behind_an_alias(wanted, target):
    assert alias_target(wanted) == target


# Large ones


def test_thousands_of_dependencies_do_not_hold_up_the_scan(config):
    names = [f"some-name-{n:05}" for n in range(20_000)]
    now = Manifest("versions.2.0.0", dependencies=tuple(Dependency(n, "1") for n in names))
    release = Release("2.0.0")
    source = HistorySource(*[""] * 6)
    earlier = EarlierVersion("1.0.0", (), "versions.1.0.0")
    history = PackageHistory(release, (release,), None, None, None, None, source, earlier)
    identity = PackageIdentity("npm", "p", "2.0.0", REGISTRY)
    extraction = type("Extraction", (), {"observations": ()})
    contents = ArchiveContents("package", ())
    context = AnalysisContext(identity, contents, extraction, history, NOW, Manifests(now, (now,)))
    started = time.perf_counter()
    result = run_plugins([DependencyRiskPlugin()], context)
    assert time.perf_counter() - started < 20  # about a second
    assert [f.signal_id for f in result.findings] == ["deps.added"]
    assert "20000 packages" in result.findings[0].explanation
    assert result.outcomes[0].detail == "only 500 of 20000 names were compared"
    assert not result.complete
