"""The terminal view: colour, the integrity line, the score line and the pipeline."""

import copy
import json

import click
import pytest
from click.testing import CliRunner

from boomstack import cli
from boomstack.acquisition.integrity import compute_sri
from boomstack.report import render_text
from tests.fixtures.build_fixtures import Member, build, make_tgz, manifest
from tests.unit.test_report import HOSTILE, local_report


@pytest.fixture(autouse=True)
def no_ci_or_color_env(monkeypatch):
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.delenv("NO_COLOR", raising=False)


def test_colour_never_lets_package_text_act_on_the_terminal(config, tmp_path):
    members = [
        Member(
            "package/package.json", manifest("p", scripts={"postinstall": f'node -e "{HOSTILE}"'})
        )
    ]
    report = local_report(config, tmp_path, "hostile", data=make_tgz(members))
    coloured = render_text(report, color=True)
    assert "\x1b[" in coloured  # BoomStack's own styles are there...
    # ...and once they are removed, no escape from the package is left, and the words match
    # the plain view exactly.
    assert click.unstyle(coloured) == render_text(report)
    assert "\x1b" not in click.unstyle(coloured)


def test_plain_by_default(config, tmp_path):
    assert "\x1b" not in render_text(local_report(config, tmp_path, "bs-fixture-benign"))


@pytest.mark.parametrize(
    ("args", "env", "styled"),
    [([], {}, True), (["--no-color"], {}, False), ([], {"NO_COLOR": "1"}, False)],
)
def test_no_color_and_the_no_color_variable(tmp_path, monkeypatch, args, env, styled):
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    path = tmp_path / "p.tgz"
    path.write_bytes(build("bs-fixture-install-remote"))
    # color=True makes the test runner behave like a terminal that accepts colour.
    result = CliRunner().invoke(cli.main, ["scan", str(path), *args], color=True)
    assert ("\x1b[" in result.stdout) is styled


def test_json_output_has_no_styles(tmp_path):
    path = tmp_path / "p.tgz"
    path.write_bytes(build("bs-fixture-install-remote"))
    result = CliRunner().invoke(cli.main, ["scan", str(path), "--json"], color=True)
    json.loads(result.stdout)
    assert "\x1b" not in result.stdout


def _integrity_line(report):
    return next(line for line in render_text(report).splitlines() if line.startswith("Integrity:"))


def test_the_integrity_line_says_how_far_the_bytes_were_checked(config, tmp_path):
    local = local_report(config, tmp_path, "bs-fixture-benign")
    assert "not checked against a registry" in _integrity_line(local)

    registry = copy.deepcopy(local)
    registry["package"]["registry"] = "https://registry.npmjs.org"
    registry["package"]["integrity_verified"] = True
    assert _integrity_line(registry) == "Integrity: sha512 verified against registry.npmjs.org"

    weak = copy.deepcopy(registry)
    weak["package"]["integrity"] = compute_sri(b"legacy package", "sha1")
    assert "sha1 only (weak)" in _integrity_line(weak)

    unverified = copy.deepcopy(registry)
    unverified["package"]["integrity_verified"] = False
    assert "NOT verified" in _integrity_line(unverified)

    unresolved = copy.deepcopy(local)
    unresolved["package"] = None
    assert _integrity_line(unresolved) == "Integrity: not resolved"


def test_the_score_line_shows_the_formula_inputs(config, tmp_path):
    text = render_text(local_report(config, tmp_path, "bs-fixture-install-remote"))
    assert "s_rule 1.00" in text
    assert "s_ml disabled" in text
    assert "(s = max(s_rule, s_plugin))" in text


def test_the_pipeline_lists_every_stage_in_order_within_the_width(config, tmp_path):
    report = local_report(config, tmp_path, "bs-fixture-install-remote")
    text = render_text(report)
    start = text.index("Pipeline:")
    block = text[start : text.index("\n\n", start)]
    assert all(len(line) <= 100 for line in block.splitlines())
    flat = " ".join(part.strip() for part in block.removeprefix("Pipeline:").splitlines())
    stages = [f"{s['id']} {s['status']}" for s in report["stages"]]
    assert flat.split(" > ") == stages


def test_plugin_list_names_the_built_in_plugins():
    result = CliRunner().invoke(cli.main, ["plugin", "list"])
    assert result.exit_code == 0
    for plugin_id in ("install-hooks", "code-behaviour", "typosquat", "metadata-anomaly"):
        assert plugin_id in result.stdout


def test_plugin_add_without_a_file_is_refused():
    result = CliRunner().invoke(cli.main, ["plugin", "add", "x\x1b[2J"])
    assert result.exit_code == 2
    assert "added from a file" in result.stderr
    assert "\x1b" not in result.stderr


def test_the_integrity_line_never_shows_text_from_the_integrity_string(config, tmp_path):
    report = local_report(config, tmp_path, "bs-fixture-benign")
    report["package"]["registry"] = "https://registry.npmjs.org"
    report["package"]["integrity_verified"] = True
    report["package"]["integrity"] = "\x1b[2Jevil-AAAA " + report["package"]["integrity"]
    line = _integrity_line(report)
    assert line == "Integrity: sha512 verified against registry.npmjs.org"
