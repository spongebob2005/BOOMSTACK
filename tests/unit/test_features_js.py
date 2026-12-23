import re
import time

import pytest
from hypothesis import given
from hypothesis import strategies as st

from boomstack.features import js_ast
from boomstack.features.js_ast import (
    MAX_OBSERVATIONS_PER_KIND,
    analyse_js,
    hides_text_in_escapes,
    normalise_module,
)
from boomstack.features.patterns import is_base64_payload, public_ipv4_literals
from boomstack.features.schema import (
    KIND_BASE64_LITERAL,
    KIND_BASE64_STRING,
    KIND_BUFFER,
    KIND_BYTE_STRING,
    KIND_DYNAMIC_FUNCTION,
    KIND_ENV,
    KIND_EVAL,
    KIND_IP,
    KIND_MANGLED,
    KIND_MODULE,
    KIND_OS_CALL,
    KIND_SENSITIVE_PATH,
    KIND_URL,
    Capability,
)
from tests.conftest import ExpiresAfter

PAYLOAD = "Y29uc29sZS5sb2coImJvb21zdGFjayBmaXh0dXJlOiBoYXJtbGVzcyIp"  # console.log(...)


def kinds(source, use_tree=True):
    return {o.kind for o in analyse_js("package/a.js", source, use_tree=use_tree).observations}


def modules(source, use_tree=True):
    result = analyse_js("package/a.js", source, use_tree=use_tree)
    return {o.detail for o in result.observations if o.kind == KIND_MODULE}


@pytest.mark.parametrize("use_tree", [True, False])
def test_module_loading_forms(use_tree):
    source = (
        "const a = require('node:https');\n"
        'import b from "axios/lib/x";\n'
        "const c = await import('child_process');\n"
        "export * from '@scope/pkg/sub';\n"
    )
    assert {"https", "axios", "child_process", "@scope/pkg"} <= modules(source, use_tree)


def test_comments_and_strings_are_not_code():
    source = (
        "// require('child_process'); eval(x)\n"
        "/* process.env.SECRET; new Function('x') */\n"
        "const doc = \"require('net')\";\n"
    )
    assert kinds(source) == set()


@pytest.mark.parametrize(
    ("source", "kind"),
    [
        ("x = process.env.HOME;", KIND_ENV),
        ("x = process['env'];", KIND_ENV),
        ("eval(code);", KIND_EVAL),
        ("const f = new Function('a', body);", KIND_DYNAMIC_FUNCTION),
        ("const f = Function(body);", KIND_DYNAMIC_FUNCTION),
        ("vm.runInThisContext(code);", KIND_DYNAMIC_FUNCTION),
        ("new vm.Script(code);", KIND_DYNAMIC_FUNCTION),
        ("Buffer.from(x, 'hex');", KIND_BUFFER),
        ("var _0x4f2a = 1;", KIND_MANGLED),
        ("s = '\\x63\\x6f\\x6e\\x73';", KIND_BYTE_STRING),
        ("t = 'base64';", KIND_BASE64_LITERAL),
        (f"p = '{PAYLOAD}';", KIND_BASE64_STRING),
        ("h = 'http://192.0.2.1/c';", KIND_IP),
        ("u = `https://example.test/${p}`;", KIND_URL),
        ("p = '/home/u/.ssh/id_rsa';", KIND_SENSITIVE_PATH),
    ],
)
def test_each_observation_fires(source, kind):
    assert kind in kinds(source)


@pytest.mark.parametrize("use_tree", [True, False])
@pytest.mark.parametrize(
    ("source", "capability"),
    [
        ("require('child_process');", Capability.PROCESS),
        ("require('node:https');", Capability.NETWORK),
        ("require('axios/lib/x');", Capability.NETWORK),
        ("require('fs/promises');", Capability.FILE_SYSTEM),
        ("require('zlib');", Capability.CRYPTO),
        ("x = process.env.HOME;", Capability.ENVIRONMENT),
        ("eval(code);", Capability.DYNAMIC_CODE),
        ("const f = new Function('a', body);", Capability.DYNAMIC_CODE),
        ("var _0x4f2a = 1;", Capability.MANGLED_NAMES),
        ("s = '\\x63\\x6f\\x6e\\x73';", Capability.ESCAPED_TEXT),
        (f"p = '{PAYLOAD}';", Capability.ENCODED_PAYLOAD),
        ("h = '192.0.2.1';", Capability.IP_LITERAL),
        ("p = '/home/u/.ssh/id_rsa';", Capability.SENSITIVE_PATH),
        # Seen and used as features, but nothing a plugin judges.
        ("require('left-pad');", None),
        ("Buffer.from(x, 'hex');", None),
        ("t = 'base64';", None),
        ("u = 'https://example.test/';", None),
    ],
)
def test_each_observation_names_its_capability(source, capability, use_tree):
    observations = analyse_js("package/a.js", source, use_tree=use_tree).observations
    assert {o.capability for o in observations} == {capability}


def test_asking_about_the_system_is_a_capability():
    result = analyse_js("package/a.js", "const os = require('os');\nos.hostname();")
    assert [o.capability for o in result.observations] == [None, Capability.SYSTEM_INFO]


def test_every_capability_is_recognised_in_javascript():
    from boomstack.features import js_ast

    known = {*js_ast._MODULE_CAPABILITIES.values(), *js_ast._KIND_CAPABILITIES.values()}
    assert known == set(Capability)


@pytest.mark.parametrize(
    "source",
    [
        "var root = Function('return this')();",  # the global-object idiom
        "_.runInContext();",  # lodash's own method, not node:vm
        "x = { '\\xc0': 'A', '\\xc1': 'A', '\\xc2': 'A', '\\xc3': 'A' };",  # accent table
        "r = '\\x00-\\x2f\\x3a-\\x40';",  # regex range of control characters
        "h = 'ab12cd34ef56ab12cd34ef56ab12cd34';",  # hex digest, not a payload
        "ip = '10.0.0.1' + '127.0.0.1' + '192.168.1.1';",  # private and loopback
        "v = '1.2.3';",
    ],
)
def test_near_misses_do_not_fire(source):
    assert (
        kinds(source) & {KIND_DYNAMIC_FUNCTION, KIND_BYTE_STRING, KIND_BASE64_STRING, KIND_IP}
        == set()
    )


def test_os_calls_count_only_where_the_os_module_is_loaded():
    assert KIND_OS_CALL not in kinds("os.hostname();")  # minified code: just a variable
    assert KIND_OS_CALL in kinds("const os = require('os');\nos.hostname();")


def test_observations_keep_line_numbers_and_excerpts():
    result = analyse_js("package/a.js", "\n\nconst cp = require('child_process');\n")
    (observation,) = result.observations
    assert observation.location == "package/a.js:3"
    assert "child_process" in observation.excerpt


def test_relative_requires_are_collected_for_reachability():
    result = analyse_js("package/a.js", "require('./b'); import c from '../c.js';")
    assert result.relative_requires == ["./b", "../c.js"]


def test_syntax_errors_do_not_stop_the_analysis():
    result = analyse_js("package/a.js", "function ( {\nrequire('child_process');\n")
    assert result.had_errors
    assert result.method == "ast"


def test_deeply_nested_code_does_not_hit_the_recursion_limit():
    source = "x = " + "[" * 50_000 + "]" * 50_000 + "; eval(y);"
    assert KIND_EVAL in kinds(source)


def test_observations_per_kind_are_capped():
    source = "\n".join(f"eval(a{i});" for i in range(50))
    result = analyse_js("package/a.js", source)
    assert sum(o.kind == KIND_EVAL for o in result.observations) == MAX_OBSERVATIONS_PER_KIND


@pytest.mark.parametrize(
    ("name", "expected"),
    [("node:fs", "fs"), ("fs/promises", "fs/promises"), ("a/b/c", "a"), ("@s/p/q", "@s/p")],
)
def test_module_names_are_normalised(name, expected):
    assert normalise_module(name) == expected


def test_pattern_helpers():
    assert is_base64_payload(PAYLOAD)
    assert not is_base64_payload("short")
    assert not is_base64_payload("A" * 40 + "!")
    assert public_ipv4_literals("a 192.0.2.1 b 8.8.8.8 c 10.1.2.3 d 999.1.1.1") == [
        "192.0.2.1",
        "8.8.8.8",
    ]
    assert hides_text_in_escapes("\\x61\\x62\\x63\\x64")
    assert not hides_text_in_escapes("\\x00\\x01\\x02\\x03\\x04")


@pytest.mark.parametrize("use_tree", [True, False])
@pytest.mark.parametrize(
    "source",
    [
        "require(`child_process`)",
        r"require('child\x5fprocess')",
        "require('child" + chr(92) + "u005fprocess')",
        r"require('child\u{5f}process')",
        r'require("node:child\x5fprocess")',
    ],
)
def test_module_names_are_compared_as_javascript_evaluates_them(source, use_tree):
    # An escape or a template literal must not hide which module is loaded.
    assert "child_process" in modules(source, use_tree)


@pytest.mark.parametrize("use_tree", [True, False])
def test_relative_requires_in_templates_are_followed(use_tree):
    result = analyse_js("package/a.js", "require(`./lib/payload`)", use_tree=use_tree)
    assert "./lib/payload" in result.relative_requires


@pytest.mark.parametrize("use_tree", [True, False])
def test_templates_with_substitutions_are_not_constant_names(use_tree):
    assert modules("require(`child_${x}process`)", use_tree) == set()


@pytest.mark.parametrize("escape", [r"\x", r"\u{FFFFFFFFFF}", r"\u12", "\\"])
def test_malformed_escapes_in_module_names_do_not_raise(escape):
    for use_tree in (True, False):
        analyse_js("package/a.js", f"require('a{escape}b')", use_tree=use_tree)


@pytest.mark.parametrize(
    "source",
    [
        "const load = new Function('specifier', 'return import(specifier)');",
        "const g = Function('return this')();",
        "vm.runInThisContext('1 + 1');",
    ],
)
def test_constant_compiled_code_is_not_dynamic(source):
    # The code is a constant string in the file, so nothing is hidden: it is analysed in place.
    assert KIND_DYNAMIC_FUNCTION not in kinds(source)


@pytest.mark.parametrize(
    "source",
    [
        "new Function(\"require('child_process').exec('id')\")();",
        "vm.runInThisContext(\"require('child_process')\");",
        "[].constructor.constructor(\"require('child_process')\")();",
    ],
)
def test_constant_compiled_code_is_analysed_in_place(source):
    result = analyse_js("package/a.js", source)
    (module,) = [o for o in result.observations if o.kind == KIND_MODULE]
    assert (module.detail, module.line) == ("child_process", 1)


@pytest.mark.parametrize(
    "source",
    [
        "new Function(atob(payload))();",
        "vm.runInThisContext(fs.readFileSync(f, 'utf8'));",
        "new Function('a', 'b' + c);",
    ],
)
def test_computed_compiled_code_is_dynamic(source):
    assert KIND_DYNAMIC_FUNCTION in kinds(source)


def test_constant_code_nested_without_end_is_reported_as_dynamic():
    source = "x"
    for _ in range(6):
        source = "Function(" + repr(source) + ")()"
    assert KIND_DYNAMIC_FUNCTION in kinds(source)


# Hostile source must not be able to hold up a scan


# The plain form of the search for string literals. It takes quadratic time on hostile lines.
_LITERAL_RE = re.compile(r"""'((?:[^'\\]|\\.)*)'|"((?:[^"\\]|\\.)*)"|`((?:[^`\\$]|\\.)*)`""")


@given(line=st.text(alphabet="'\"`\\$ab", max_size=40))
def test_string_literals_are_the_ones_a_plain_search_finds(line):
    plain = [next(g for g in m.groups() if g is not None) for m in _LITERAL_RE.finditer(line)]
    assert list(js_ast._string_literals(line)) == plain


@pytest.mark.parametrize("quote", ["'", '"', "`"])
def test_a_line_of_escaped_quotes_is_read_in_linear_time(quote):
    source = quote + ("\\" + quote) * 50_000
    started = time.perf_counter()
    analyse_js("package/a.js", source, use_tree=False)
    assert time.perf_counter() - started < 10  # well under a second; minutes if quadratic


def test_a_long_member_chain_is_not_copied_for_every_link(monkeypatch):
    copied = []
    original = js_ast._text

    def counting(source, node):
        text = original(source, node)
        copied.append(len(text))
        return text

    monkeypatch.setattr(js_ast, "_text", counting)
    source = "a" + ".b()" * 5_000 + ".env"
    analyse_js("package/a.js", source)
    # At most the bounded object text for each link, never the whole chain before it.
    assert sum(copied) < 20 * len(source)


def test_the_excerpt_of_a_line_is_made_once():
    excerpts = js_ast._Excerpts("  " + "x" * 1000)
    assert excerpts[0] is excerpts[0]
    assert excerpts[0] == "x" * 160
    assert excerpts[5] == ""


@pytest.mark.parametrize("spacing", ["", " ", "\n    "])
def test_known_objects_are_recognised_however_the_member_is_spaced(spacing):
    source = f"process{spacing}.env; vm{spacing}.runInThisContext(x); globalThis{spacing}.eval(y)"
    assert {KIND_ENV, KIND_DYNAMIC_FUNCTION, KIND_EVAL} <= kinds(source)


# The deadline

CALLS = "eval(x);\n" + "f(1);\n" * 20_000 + "require('child_process');\n"


@pytest.mark.parametrize("use_tree", [True, False])
def test_analysis_stops_at_the_deadline_and_keeps_what_it_found(use_tree):
    late = ExpiresAfter(10**9)
    complete = analyse_js("package/a.js", CALLS, use_tree=use_tree, deadline=late)
    assert {o.kind for o in complete.observations} == {KIND_EVAL, KIND_MODULE}
    # Late enough for the tree to be built, too early for the whole walk.
    deadline = ExpiresAfter(late.checked - 10)
    partial = analyse_js("package/a.js", CALLS, use_tree=use_tree, deadline=deadline)
    assert [o.kind for o in partial.observations] == [KIND_EVAL]
    assert partial.method == complete.method


def test_a_file_after_an_interrupted_one_gets_its_own_tree():
    interrupted = analyse_js("package/a.js", CALLS, deadline=ExpiresAfter(5))
    assert interrupted.observations == []
    following = analyse_js("package/b.js", "const cp = require('child_process');\n")
    assert [(o.kind, o.detail) for o in following.observations] == [(KIND_MODULE, "child_process")]


def test_one_very_long_line_does_not_hold_up_the_pattern_pass():
    deadline = ExpiresAfter(3)
    line = "eval(x);" + "'a.b';" * 100_000 + "'169.254.169.254'"
    result = analyse_js("package/a.js", line, use_tree=False, deadline=deadline)
    assert deadline.expired
    assert KIND_IP not in {o.kind for o in result.observations}


@pytest.mark.parametrize("end", ["\r", "\u2028", "\n", "\r\n"])
def test_a_hashbang_line_ends_where_javascript_ends_it(end):
    result = analyse_js("x.js", f"#!/usr/bin/env node{end}require('child_process');")
    assert "child_process" in {o.detail for o in result.observations}


@pytest.mark.parametrize(
    "source",
    ["/*\0*/ require('child_process');", "new Function(\"/*\\0*/ require('child_process')\")"],
)
def test_a_zero_byte_in_a_comment_does_not_end_the_code(source):
    result = analyse_js("x.js", source)
    assert "child_process" in {o.detail for o in result.observations}
