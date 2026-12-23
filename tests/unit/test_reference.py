from typing import get_args

import pytest
from hypothesis import given
from hypothesis import strategies as st

from boomstack.ecosystems.reference import PackageReference, parse_reference
from boomstack.models import Ecosystem, PackageIdentity


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("express", ("npm", "express", None)),
        ("express@5.2.1", ("npm", "express", "5.2.1")),
        ("@types/node", ("npm", "@types/node", None)),
        ("npm:@types/node@22.10.1", ("npm", "@types/node", "22.10.1")),
        ("pypi:requests", ("pypi", "requests", None)),
        ("pypi:PyYAML@5.3", ("pypi", "PyYAML", "5.3")),
    ],
)
def test_references(text, expected):
    assert parse_reference(text) == PackageReference(*expected)


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("", "not a valid npm name"),
        ("npm:", "not a valid npm name"),
        ("express@", "not an exact npm version"),
        ("express@latest", "not an exact npm version"),
        ("express@5.2.1\n", "not an exact npm version"),
        ("pip:requests", "unknown ecosystem 'pip'"),
        ("PYPI:requests", "unknown ecosystem 'PYPI'"),
        (":requests", "unknown ecosystem ''"),
        ("pypi:npm:requests", "not a valid pypi name"),
        ("pypi:requests==2.34.2", "not a valid pypi name"),
        ("pypi:requests[socks]@2.34.2", "not a valid pypi name"),
        ("pypi:requests@>=2", "not an exact pypi version"),
        ("pypi:requests@", "not an exact pypi version"),
    ],
)
def test_malformed_references_say_what_is_wrong(text, reason):
    with pytest.raises(ValueError, match=reason):
        parse_reference(text)


def test_npm_names_are_compared_exactly():
    # npm still serves old packages whose names differ from others only in case.
    reference = parse_reference("JSONStream")
    assert reference.matches(PackageIdentity("npm", "JSONStream", "1.3.5", ""))
    assert not reference.matches(PackageIdentity("npm", "jsonstream", "1.3.5", ""))


def test_a_version_that_was_never_resolved_matches_only_a_name():
    unresolved = PackageIdentity("pip", "requests", "unknown", "")
    assert parse_reference("pypi:requests").matches(unresolved)
    assert not parse_reference("pypi:requests@2.34.2").matches(unresolved)


def test_every_ecosystem_can_be_referenced():
    for ecosystem in get_args(Ecosystem):
        assert parse_reference(f"{ecosystem}:demo").ecosystem == ecosystem


@given(
    text=st.text(max_size=60)
    | st.builds("{}:{}@{}".format, st.sampled_from(["npm", "pypi"]), st.text(), st.text()),
    manager=st.sampled_from(["npm", "bun", "pip"]),
    name=st.text(max_size=30),
    version=st.text(max_size=30),
)
def test_any_text_is_a_reference_or_a_value_error(text, manager, name, version):
    try:
        reference = parse_reference(text)
    except ValueError:
        return
    # The scanned identity can be anything a tarball claims, so matching must not raise either.
    assert isinstance(reference.matches(PackageIdentity(manager, name, version, "")), bool)
