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
    KIND_DYNAMIC_NAME,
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


@pytest.mark.parametrize("use_tree", [True, False])
@pytest.mark.parametrize(
    ("name", "is_mangled"),
    [
        ("_0x71n", False),  # the number 0x71n in libraries for cryptography
        ("_0x71", True),
        ("_0x4f2ab1", True),
        ("_0x71na", True),
        ("_0x71nn", True),
    ],
)
def test_a_constant_named_after_its_value_is_not_mangled(name, is_mangled, use_tree):
    assert (KIND_MANGLED in kinds(f"const {name} = 1;", use_tree)) is is_mangled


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
        ("p = '/etc/hosts';", Capability.SENSITIVE_PATH),
        ("p = '/home/u/.kube/config';", Capability.CREDENTIALS),
        ("p = '/home/u/.config/fish/config.fish';", Capability.AUTOSTART),
        ("p = '/home/u/.cursorrules';", Capability.AGENT_SETTINGS),
        ("fetch(u);", Capability.NETWORK),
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
    only_python = {Capability.REMOTE_COMMAND, Capability.STARTUP_FILE}
    only_python |= {Capability.PUBLISH}  # JavaScript that starts such a command uses the network
    assert known == set(Capability) - only_python


@pytest.mark.parametrize("use_tree", [True, False])
@pytest.mark.parametrize(
    ("source", "loader"),
    [
        ("require(name);", "require"),
        ("require(__dirname + '/x');", "require"),
        ("require(`./${name}`);", "require"),
        ("module.require(name);", "require"),
        ("require?.(name);", "require"),
        ("import(name).then(f);", "import"),
        ("import(`./${name}.js`);", "import"),
        ("Module._load(name);", "_load"),
        ("process.getBuiltinModule(name);", "getBuiltinModule"),
        ("new Worker(name);", "Worker"),
        ("new Worker(new URL(name, base));", "Worker"),
        ("require(require.resolve(name));", "require"),
        ("require(path.resolve('./x'));", "require"),
        ("require(require.other('./x'));", "require"),
        ("require('child_process').fork(name);", "fork"),
        ("const { fork } = require('child_process'); fork(name, []);", "fork"),
        # Nothing is loaded, or nothing is hidden
        ("require('./x');", None),
        ("require(`./x`);", None),
        ("require('./' + 'x');", None),
        ("require(/* webpackIgnore: true */ './x');", None),
        ("require(12);", None),
        ("require();", None),
        ("require(require.resolve('./x'));", None),
        ("function require(name) {}", None),
        ("new Worker('./x.js');", None),
        ("new Worker(new URL('./x.js', base));", None),
        ("require('child_process').fork('./x.js');", None),
        ("fork(saga);", None),
        ("import { fork } from 'redux-saga'; fork(saga);", None),
        ("cluster.fork();", None),
        ("this._load(data);", None),
    ],
)
def test_loading_by_a_name_that_only_shows_at_run_time(source, loader, use_tree):
    found = analyse_js("package/a.js", source, use_tree=use_tree).observations
    names = [o for o in found if o.kind == KIND_DYNAMIC_NAME]
    assert [o.detail for o in names] == ([loader] if loader else [])
    assert all(o.capability == Capability.DYNAMIC_NAME for o in names)


def test_calls_that_only_look_like_loading_do_not_crowd_out_the_rest():
    found = analyse_js("package/a.js", "fork(saga);\n" * 50 + "require(name);").observations
    assert [(o.kind, o.detail) for o in found] == [(KIND_DYNAMIC_NAME, "require")]


def test_a_loader_made_by_create_require_can_get_an_unknown_name():
    (found,) = analyse_js("package/a.js", "createRequire(url)(name);").observations
    assert (found.kind, found.detail) == (KIND_DYNAMIC_NAME, "require")


def test_a_few_addresses_of_a_file_are_enough():
    source = "\n".join(f"a = '192.0.2.{number}';" for number in range(50))
    found = analyse_js("package/a.js", source).observations
    assert len([o for o in found if o.kind == KIND_IP]) == MAX_OBSERVATIONS_PER_KIND


def test_the_excerpt_shows_what_loads_the_name():
    (found,) = analyse_js("package/a.js", "import(\n  name\n);").observations
    assert (found.line, found.excerpt) == (1, "import(")


def test_what_require_resolve_names_is_followed():
    assert analyse_js("package/a.js", "require(require.resolve('./x'));").relative_requires == [
        "./x"
    ]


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


@pytest.mark.parametrize(
    "text", ["types-setuptools==67.2.0.1", "lz4 >= 1.7.4.2", "a[b]~=192.0.2.1", "a===192.0.2.1"]
)
def test_the_version_in_a_requirement_is_no_address(text):
    assert public_ipv4_literals(text) == []


@pytest.mark.parametrize(
    "text",
    [
        "ip=192.0.2.1",
        '"$ip" == 192.0.2.1',
        "== 192.0.2.1",
        "a > 192.0.2.1",
        "a >=\n192.0.2.1",
        "a==b 192.0.2.1",
    ],
)
def test_other_numbers_with_four_parts_are_addresses(text):
    assert public_ipv4_literals(text) == ["192.0.2.1"]


def test_letters_written_as_escapes_hide_a_text():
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
    original = js_ast.node_text

    def counting(source, node):
        text = original(source, node)
        copied.append(len(text))
        return text

    monkeypatch.setattr(js_ast, "node_text", counting)
    source = "a" + ".b()" * 5_000 + ".env"
    analyse_js("package/a.js", source)
    # At most the bounded object text for each link, never the whole chain before it.
    assert sum(copied) < 20 * len(source)


def test_the_excerpt_of_a_line_is_made_once():
    excerpts = js_ast.Excerpts("  " + "x" * 1000)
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


# Every spelling below was run with Node, which reads it in this way

LOADS = "require('child_process')"


@pytest.mark.parametrize(
    "call",
    [
        "require(/* x */ 'net')",
        "require(// x\n'net')",
        "(require /* x */)('net')",
        "(0, require /* x */)('net')",
        "require('n' + 'e' + `t`)",
        "require((0, 'net'))",
        "require('net', 'x')",
        "(r = require)('net')",
        "process.getBuiltinModule('node:net')",
        "require('module').createRequire(__filename)('net')",
        r"module.r\u0065quire('net')",
    ],
)
def test_a_loader_is_known_however_the_call_is_written(call):
    assert "net" in modules(call)


@pytest.mark.parametrize(
    "call",
    [
        "require(...['child_process'])",
        "require.call(null, 'child_process')",
        "require.apply(null, ['child_process'])",
        "[require][0]('child_process')",
        "(true ? require : 0)('child_process')",
        "new require('child_process')",
        "r('child_process')",
        "import('data:text/javascript,import%20\"child_process\"')",
        "import('data:text/javascript;base64,aW1wb3J0ICdjaGlsZF9wcm9jZXNzJw==')",
        "import 'data:text/javascript,import%20\"child_process\"';",
        "new Function('a = require(`child_process`)', 'return a')()",
        "new (require('worker_threads').Worker)('require(`child_process`)', { eval: true })",
    ],
)
def test_a_module_is_seen_however_the_call_is_written(call):
    assert "child_process" in modules(call)


@pytest.mark.parametrize(
    ("source", "kind"),
    [
        ("(process).env", KIND_ENV),
        ("(0, process).env", KIND_ENV),
        ("process/* x */.env", KIND_ENV),
        ("global['process'].env", KIND_ENV),
        ("globalThis[`process`][`env`]", KIND_ENV),
        ("globalThis.globalThis.process.env", KIND_ENV),
        ("require('node:process').env", KIND_ENV),
        ("process.getBuiltinModule('process').env", KIND_ENV),
        (r"process.\u0065nv", KIND_ENV),
        (r"pr\u006fcess.env", KIND_ENV),
        (r"\u0065val(x)", KIND_EVAL),
        (r"globalThis.\u0065val(x)", KIND_EVAL),
        (r"F\u0075nction(x)()", KIND_DYNAMIC_FUNCTION),
        ("(() => {}).constructor(x)()", KIND_DYNAMIC_FUNCTION),
        ("[]['constructor']['constructor'](x)()", KIND_DYNAMIC_FUNCTION),
        ("f['constructor'](x)()", KIND_DYNAMIC_FUNCTION),
        ("Function(')(')()", KIND_DYNAMIC_FUNCTION),
        ("require('vm').runInThisContext(x)", KIND_DYNAMIC_FUNCTION),
        ("new (require('vm').Script)(x)", KIND_DYNAMIC_FUNCTION),
        ("import('data:application/wasm;base64,AGFzbQ==')", KIND_DYNAMIC_FUNCTION),
        ("require('os').hostname()", KIND_OS_CALL),
    ],
)
def test_an_object_is_seen_however_it_is_reached(source, kind):
    assert kind in kinds(source)


@pytest.mark.parametrize(
    "source",
    [
        "Object.defineProperty(exports, 'child_process', { enumerable: true });",
        "x.constructor(y);",
        "const type = TABLE['Function'];",
        "const t\u00e4sk = require('./t\u00e4sk');",
        "const \\u00e4 = '\\u0061';",
    ],
)
@pytest.mark.parametrize("use_tree", [True, False])
def test_ordinary_code_with_these_words_is_not_reported(source, use_tree):
    assert kinds(source, use_tree) == set()


@pytest.mark.parametrize("use_tree", [True, False])
@pytest.mark.parametrize("name", [r"r\u0065quire", r"r\u{65}quire", r"r\u{000065}quire"])
def test_ascii_letters_written_as_escapes_are_what_obfuscators_do(name, use_tree):
    source = f"{name}('child_process')"
    assert {KIND_MANGLED, KIND_MODULE} <= kinds(source, use_tree) or not use_tree
    assert "child_process" in modules(source, use_tree)


@pytest.mark.parametrize(
    "before",
    [
        "\ufeff",
        "<!-- x\r",
        "x\r--> y\r",
        "// x\r",
        "// x\u2028",
        "var\u00a0a\u3000=\ufeff1;\x0b\x0c",
    ],
)
def test_code_after_an_odd_space_or_line_end_is_seen(before):
    result = analyse_js("package/a.js", before + LOADS)
    assert not result.uncertain
    assert "child_process" in {o.detail for o in result.observations}


@pytest.mark.parametrize(
    "source",
    [
        "a<!--`\n;require('net');//`",
        "var await = 4, g = 2; await /2; require('net'); 1/g",
        "var await = 4, g = 2; await\u00a0/2; require('net'); 1/g",
        "var yield = 4, g = 2; yield/**/ /2; require('net'); 1/g",
        "var await = 4, g = 2; await ++ /2; require('net'); 1/g",
        "/x//*\n*/require('net');",
    ],
)
def test_code_the_parser_reads_in_another_way_than_node_is_searched_as_text(source):
    # As the parser reads it, the call is in a string or in a regular expression, or has no name.
    result = analyse_js("package/a.js", source)
    assert result.uncertain
    assert "net" in {o.detail for o in result.observations}


def test_an_element_after_await_is_searched_as_text():
    # Node knows no elements, so in code that it runs the "<" is a comparison.
    result = analyse_js("package/a.js", "await <a>{b}require('net')</a>/g;")
    assert (result.uncertain, result.package_requires) == (True, ["net"])


def test_ordinary_code_is_not_uncertain():
    source = "async () => { await f(/x/g); a < b; a / b / g; `<!--`; '-->'; }\n/* <!-- */"
    result = analyse_js("package/a.js", source)
    assert (result.method, result.uncertain) == ("ast", False)


def test_line_numbers_count_the_line_ends_of_the_file():
    source = "a;\r\nb;\rc = '\u2028\x85';\n" + LOADS
    (found,) = analyse_js("package/a.js", source).observations
    assert (found.line, found.excerpt) == (4, LOADS)


def test_files_run_by_a_worker_are_collected():
    source = "new Worker('./a.js'); new Worker(new URL('./b.js', import.meta.url));"
    assert analyse_js("package/a.js", source).worker_files == ["./a.js", "./b.js"]


@pytest.mark.parametrize("use_tree", [True, False])
def test_a_long_path_is_still_a_path(use_tree):
    path = "./" + "/" * 5_000 + "x.js"
    result = analyse_js("package/a.js", f"require('{path}')", use_tree=use_tree)
    assert result.relative_requires == [path]


@pytest.mark.parametrize("start", ["require(/*", "require(/**/", "require('", "import 'a"])
def test_calls_that_are_never_closed_are_read_in_linear_time(start):
    started = time.perf_counter()
    analyse_js("package/a.js", start * 60_000, use_tree=False)
    assert time.perf_counter() - started < 20  # about a second; many minutes if quadratic
