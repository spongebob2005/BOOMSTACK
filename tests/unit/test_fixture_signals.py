"""What a scan makes of the handmade packages, and that they show every signal there is."""

import ast
from pathlib import Path

import pytest

from boomstack.plugins import builtin
from boomstack.policy.engine import load_policy
from boomstack.scan import run_scan
from tests.conftest import StaticAdvisories
from tests.fixtures import build_fixtures, python_packages
from tests.fixtures.served_packages import NAME, NOW, SERVED

# They judge the name and the history of a project, for which a package is not needed.
_ABOUT_THE_PROJECT = {"typosquat", "metadata_anomaly"}


def scan(config, target, package_manager, **options):
    run = run_scan(
        target,
        config,
        load_policy(),
        "developer",
        package_manager=package_manager,
        python=python_packages.TARGET,
        **options,
    )
    found = {f.signal_id for f in run.evaluation.plugin_run.findings}
    return run.evaluation.decision.action, found


def scan_npm(config, folder, name, package_manager="npm"):
    path = folder / f"{name}-1.0.0.tgz"
    path.write_bytes(build_fixtures.build(name))
    return scan(config, str(path), package_manager)


def scan_served(config, name):
    package_manager, index = SERVED[name]
    return scan(
        config, NAME, package_manager, fetcher=index(), advisories=StaticAdvisories(), now=NOW
    )


NODE_PACKAGES = [
    ("bs-fixture-shell-install", "block", {"hooks.sensitive_path", "secrets.credentials"}),
    ("bs-fixture-steals-logins", "block", {"secrets.credentials"}),
    # Code that runs when a package is loaded is only told apart from the rest in Python.
    ("bs-fixture-sends-variables", "allow", {"secrets.all_variables", "secrets.token_variable"}),
    ("bs-fixture-persists", "warn", {"persist.autostart", "persist.agent_settings"}),
    ("bs-fixture-spread", "warn", {"secrets.spread"}),
    ("bs-fixture-collects-tokens", "allow", {"secrets.several_services"}),
    ("bs-fixture-large-file", "allow", {"code.unparseable"}),
    ("bs-fixture-uses-a-token", "allow", {"secrets.token_variable"}),
    ("bs-fixture-runs-answers", "warn", {"code.received_code"}),
    ("bs-fixture-dependencies", "warn", {"deps.remote_address", "deps.repository_address"}),
    ("bs-fixture-two-manifests", "warn", {"manifest.copies_differ"}),
    ("bs-fixture-bun", "block", {"secrets.credentials", "secrets.all_variables"}),
]


@pytest.mark.parametrize("package_manager", ["npm", "bun"])
@pytest.mark.parametrize(("name", "action", "signals"), NODE_PACKAGES)
def test_packages_for_npm_and_bun(config, tmp_path, package_manager, name, action, signals):
    decision, found = scan_npm(config, tmp_path, name, package_manager)
    if name == "bs-fixture-bun" and package_manager == "npm":
        signals = signals - {"secrets.credentials"}  # Node has no "Bun.secrets"
    assert decision == action
    assert signals <= found


def test_only_npm_follows_the_lockfile_in_a_package(config, tmp_path):
    assert scan_npm(config, tmp_path, "bs-fixture-lockfile") == (
        "warn",
        {"deps.brings_lockfile", "deps.lockfile_replaces"},
    )
    assert scan_npm(config, tmp_path, "bs-fixture-lockfile", "bun") == ("allow", set())


@pytest.mark.parametrize(
    ("name", "action", "signal"),
    [
        ("index-hides-a-dependency", "warn", "manifest.dependencies_differ"),
        ("index-names-another-script", "warn", "manifest.scripts_differ"),
        ("index-names-another-command", "allow", "manifest.commands_differ"),
        ("adds-a-dependency", "allow", "deps.added"),
        ("loses-its-build-record", "allow", "provenance.missing"),
        ("index-has-other-metadata", "warn", "manifest.metadata_differs"),
        ("adds-a-requirement", "allow", "deps.added"),
        ("version-loses-its-build-record", "allow", "provenance.missing"),
        ("file-has-no-build-record", "allow", "provenance.missing_for_file"),
    ],
)
def test_packages_of_an_index(config, name, action, signal):
    decision, found = scan_served(config, name)
    assert decision == action
    assert signal in found


def _signals_in(path):
    """Every text in a plugin that is written like the name of a signal."""
    families = ("code", "deps", "env", "exec", "files", "fs", "hooks", "manifest", "net", "obf")
    families += ("os", "persist", "provenance", "secrets", "startup", "archive")
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            family, dot, name = node.value.partition(".")
            if dot and family in families and name.isidentifier():
                yield node.value


def test_every_signal_has_a_package(config, tmp_path):
    raised = set()
    for name in build_fixtures.FIXTURES:
        for package_manager in ("npm", "bun"):
            raised |= scan_npm(config, tmp_path, name, package_manager)[1]
    for file, data in python_packages.FIXTURES.values():
        (tmp_path / file).write_bytes(data)
        raised |= scan(config, str(tmp_path / file), "pip")[1]
    for name in SERVED:
        raised |= scan_served(config, name)[1]
    plugins = Path(builtin.__file__).parent.glob("*.py")
    signals = {s for p in plugins if p.stem not in _ABOUT_THE_PROJECT for s in _signals_in(p)}
    assert len(signals) > 60
    assert signals - raised == set()
