import pytest

from tests.fixtures.build_fixtures import FIXTURES, VERSION, build, main


@pytest.mark.parametrize("name", sorted(FIXTURES))
def test_fixtures_are_reproducible(name):
    assert build(name) == build(name)


def test_cli_writes_named_fixtures(tmp_path, capsys):
    assert main(["--out", str(tmp_path), "expresz"]) == 0
    assert (tmp_path / f"expresz-{VERSION}.tgz").read_bytes() == build("expresz")
    assert "expresz" in capsys.readouterr().out


def test_cli_rejects_unknown_names(tmp_path):
    with pytest.raises(SystemExit):
        main(["--out", str(tmp_path), "no-such-fixture"])


def test_fixtures_only_use_documentation_addresses():
    # Every IPv4 literal in a fixture must be in 192.0.2.0/24 (RFC 5737), which is never routed.
    import re

    for members in FIXTURES.values():
        for member in members:
            for ip in re.findall(rb"\b\d{1,3}(?:\.\d{1,3}){3}\b", member.data):
                assert ip.startswith(b"192.0.2."), ip
