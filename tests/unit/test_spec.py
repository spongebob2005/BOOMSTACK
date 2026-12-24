import pytest

from boomstack.ecosystems.errors import SpecError
from boomstack.ecosystems.npm.spec import (
    MAX_NAME_LENGTH,
    encode_name,
    is_exact_version,
    is_valid_name,
    parse_spec,
)


@pytest.mark.parametrize(
    ("text", "name", "selector", "kind"),
    [
        ("express", "express", "latest", "tag"),
        ("express@5.2.1", "express", "5.2.1", "version"),
        ("express@next", "express", "next", "tag"),
        ("@types/node", "@types/node", "latest", "tag"),
        ("@types/node@22.10.1", "@types/node", "22.10.1", "version"),
        ("@scope/pkg@beta.2", "@scope/pkg", "beta.2", "tag"),
        ("left-pad@1.0.0-rc.1+build.5", "left-pad", "1.0.0-rc.1+build.5", "version"),
        ("JSONStream@1.3.5", "JSONStream", "1.3.5", "version"),  # legacy uppercase name
        ("  lodash  ", "lodash", "latest", "tag"),
    ],
)
def test_valid_specs(text, name, selector, kind):
    spec = parse_spec(text)
    assert (spec.name, spec.selector, spec.kind) == (name, selector, kind)


@pytest.mark.parametrize(
    "text",
    [
        "express@^5",
        "express@~5.2.0",
        "express@>=5",
        "express@5",
        "express@5.x",
        "express@x",
        "express@*",
        "express@1 || 2",
        "express@v5",
        "express@5.2",
    ],
)
def test_ranges_are_refused(text):
    with pytest.raises(SpecError) as caught:
        parse_spec(text)
    assert caught.value.kind == "range"


@pytest.mark.parametrize(
    "text",
    [
        "user/repo",
        "git+https://github.com/x/y.git",
        "file:../pkg",
        "https://x.example/a.tgz",
        "npm:other@1.0.0",
        "./pkg.tgz",
        "pkg.tar.gz",
    ],
)
def test_non_registry_specs_are_refused(text):
    with pytest.raises(SpecError) as caught:
        parse_spec(text)
    assert caught.value.kind == "unsupported"


@pytest.mark.parametrize(
    "text",
    [
        "",
        "express@",
        ".hidden",
        "_private",
        "has space",
        "@scope/",
        "@/name",
        "a" * (MAX_NAME_LENGTH + 1),
        # cmd.exe metacharacters must never reach the npm.CMD command line.
        "express&calc",
        "express|calc",
        "express>out",
        "express<in",
        "express^x",
        "express%PATH%",
        'express"',
        "express@1.0.0&calc",
        "express@latest;calc",
        "expr\u00e9ss",
    ],
)
def test_invalid_specs_are_refused(text):
    with pytest.raises(SpecError):
        parse_spec(text)


def test_name_length_limit_includes_scope():
    assert is_valid_name("a" * MAX_NAME_LENGTH)
    assert not is_valid_name("@s/" + "a" * (MAX_NAME_LENGTH - 2))


def test_a_trailing_newline_is_not_part_of_a_name_or_version():
    # A registry can send one in a dist-tag; "$" in a pattern would let it through.
    assert not is_valid_name("express\n")
    assert not is_exact_version("5.2.1\n")


@pytest.mark.parametrize("end", ["\n", "\r\n", "\r", "\x0b", "\x1c", "\x85", "\u2028"])
@pytest.mark.parametrize("spec", ["express", "express@5.2.1", "express@next", "@types/node"])
def test_line_breaks_around_a_spec_are_refused_not_trimmed(spec, end):
    for text in (spec + end, end + spec, f" {spec}{end} "):
        with pytest.raises(SpecError, match="line break") as caught:
            parse_spec(text)
        assert caught.value.kind == "invalid"


def test_scoped_names_are_encoded_for_urls():
    assert encode_name("@types/node") == "@types%2Fnode"
    assert encode_name("express") == "express"
    with pytest.raises(SpecError):
        encode_name("../etc")


@pytest.mark.parametrize("version", ["1\uff12.0.0", "1.0.0-\u0661a", "1.0.0-1\u0661"])
def test_digits_of_other_scripts_are_not_a_version(version):
    assert not is_exact_version(version)
    with pytest.raises(SpecError):
        parse_spec(f"express@{version}")
