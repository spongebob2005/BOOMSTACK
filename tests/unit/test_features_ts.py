"""TypeScript is read like JavaScript: whatever is left when the types are gone is code."""

import time

import pytest

from boomstack.features.js_ast import analyse_js
from boomstack.features.schema import (
    KIND_DYNAMIC_FUNCTION,
    KIND_DYNAMIC_NAME,
    KIND_ENV,
    KIND_EVAL,
    KIND_MODULE,
)


def analysed(source, name="a.ts", **options):
    return analyse_js(f"package/{name}", source, **options)


def seen(analysis):
    return {(o.kind, o.detail) for o in analysis.observations}


@pytest.mark.parametrize("name", ["a.ts", "a.mts", "a.cts", "a.tsx", "A.TS"])
def test_types_are_no_syntax_errors(name):
    source = (
        "import { type A, b } from './b';\n"
        "enum Level { Low = 'low', High = 'high' }\n"
        "declare const c: A;\n"
        "export abstract class Q<T extends object> implements I {\n"
        "  constructor(private readonly x: T, y?: string) { super(); }\n"
        "  abstract get z(): (a: number) => asserts a is 1;\n"
        "}\n"
        "export const f = async <T,>(x: T): Promise<T> => x satisfies T as unknown as T;\n"
    )
    analysis = analysed(source, name)
    assert (analysis.method, analysis.had_errors) == ("ast", False)
    assert analysis.relative_requires == ["./b"]


def test_a_type_before_a_value_is_only_known_in_ts():
    assert not analysed("const a = <any>b;", "a.ts").had_errors
    assert analysed("const a = <any>b;", "a.tsx").had_errors
    assert not analysed("const a = <b>text</b>;", "a.tsx").had_errors


@pytest.mark.parametrize("name", ["a.js", "a.jsx", "data.txt", "command"])
def test_other_files_are_javascript(name):
    assert analysed("const a: number = 1;", name).had_errors


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("import a = require('net')", (KIND_MODULE, "net")),
        ("export import a = require('net')", (KIND_MODULE, "net")),
        ("import type from 'net'", (KIND_MODULE, "net")),
        ("import type, { a } from 'net'", (KIND_MODULE, "net")),
        ("export = require('net')", (KIND_MODULE, "net")),
        ("require!('net')", (KIND_MODULE, "net")),
        ("require<string>('net')", (KIND_MODULE, "net")),
        ("require?.<any>('net')", (KIND_MODULE, "net")),
        ("(require as any)('net')", (KIND_MODULE, "net")),
        ("(<any>require)('net')", (KIND_MODULE, "net")),
        ("require('net' as string)", (KIND_MODULE, "net")),
        ("require(<any>'net')", (KIND_MODULE, "net")),
        ("r(('child_' as string) + 'process'!)", (KIND_MODULE, "child_process")),
        ("enum E { A = require('net') }", (KIND_MODULE, "net")),
        ("namespace N { export const a = require('net') }", (KIND_MODULE, "net")),
        ("class Q { @(import('net')) a }", (KIND_MODULE, "net")),
        ("class Q { constructor(private a = require('net')) {} }", (KIND_MODULE, "net")),
        ("x = y / require!(name) / 1", (KIND_DYNAMIC_NAME, "require")),
        ("(globalThis as any).eval(x)", (KIND_EVAL, "")),
        ("globalThis!['eval'](x)", (KIND_EVAL, "")),
        ("import e = globalThis.eval", (KIND_EVAL, "")),
        ("(process as any).env.TOKEN", (KIND_ENV, "")),
        ("import e = process.env", (KIND_ENV, "")),
        ("new (Function as any)(x)", (KIND_DYNAMIC_FUNCTION, "")),
        ("(<any>Function)(x)", (KIND_DYNAMIC_FUNCTION, "")),
    ],
)
def test_types_hide_nothing(source, expected):
    assert expected in seen(analysed(source))


@pytest.mark.parametrize(
    "source",
    [
        "import type { a } from 'net'",
        "import type a from 'net'",
        "import type * as a from 'net'",
        "import type a = require('net')",
        "export type { a } from 'net'",
    ],
)
def test_importing_only_types_loads_nothing(source):
    analysis = analysed(source)
    assert (seen(analysis), analysis.had_errors) == (set(), False)


@pytest.mark.parametrize(
    ("source", "kind"),
    [
        # A word at the end of a line is a name, and what follows is code.
        ("interface\nFoo\n{ eval(code) }", KIND_EVAL),
        ("interface /*\n*/ Foo /*\n*/ { eval(code) }", KIND_EVAL),
        ("x /*\n*/ as /*\n*/ eval(code)", KIND_EVAL),
        ("a = b as c\n[process.env]", KIND_ENV),
        ("let v: { a: 1 } /*\n*/ globalThis.eval", KIND_EVAL),
        # Divisions, where the parser sees a comparison with a regular expression.
        ("a<b>/eval(c)/1", KIND_EVAL),
        ("a<b>/a++ /eval(c)/1/1", KIND_EVAL),
    ],
)
def test_what_bun_reads_in_another_way_is_searched_as_text(source, kind):
    analysis = analysed(source)
    assert analysis.uncertain
    assert kind in {o.kind for o in analysis.observations}


@pytest.mark.parametrize(
    "source",
    [
        "interface Foo\n{ a: string }",
        "type A =\n  | 'a'\n  | 'b';",
        "declare module 'x'\n{ export const a: string }",
        "const a = b as\n  unknown as string[];",
        "export abstract class Q\n{ abstract a(): void }",
        "const a = (b as c)[0], d = e![0];",
        "@dec()\nexport abstract class Q {}",
    ],
)
def test_ordinary_line_breaks_are_no_doubt(source):
    assert not analysed(source).uncertain


@pytest.mark.parametrize(
    "source",
    ["require!('net')", "require<any>('net')", "(require as any)('net')", "require!<T>('net')"],
)
def test_large_files_are_searched_for_the_same_calls(source):
    assert (KIND_MODULE, "net") in seen(analysed(source, use_tree=False))
    unknown = source.replace("'net'", "name")
    assert (KIND_DYNAMIC_NAME, "require") in seen(analysed(unknown, use_tree=False))


@pytest.mark.parametrize("use_tree", [True, False])
@pytest.mark.parametrize(
    ("source", "kind"),
    [
        ("new Function <> (code)", KIND_DYNAMIC_FUNCTION),
        ("x = !Function(code)", KIND_DYNAMIC_FUNCTION),
        ("globalThis.Function(code)", KIND_DYNAMIC_FUNCTION),
        ("(Function as any)(code)", KIND_DYNAMIC_FUNCTION),
        ("eval!(code)", KIND_EVAL),
        ("x = globalThis <> .eval / 1", KIND_EVAL),
        ("x = globalThis?.eval", KIND_EVAL),
    ],
)
def test_calls_that_run_text_are_seen_with_and_without_a_tree(source, kind, use_tree):
    assert kind in {o.kind for o in analysed(source, use_tree=use_tree).observations}


@pytest.mark.parametrize("use_tree", [True, False])
@pytest.mark.parametrize(
    "source",
    ["Function('return this')()", "isFunction(a)", "function Function(a) {}", "a == Function"],
)
def test_other_uses_of_the_word_function_run_no_text(source, use_tree):
    assert not analysed(source, use_tree=use_tree).observations


@pytest.mark.parametrize("use_tree", [True, False])
@pytest.mark.parametrize(
    "unit",
    [
        "eval<a ",
        "globalThis<",
        "a<b>/",
        "require!<",
        "require as a)",
        "a as b[",
        "x!",
        "interface\n",
        "a>/",
        "<T>(",
    ],
)
def test_long_files_take_linear_time(unit, use_tree):
    started = time.perf_counter()
    analysed(unit * (60_000 // len(unit)), use_tree=use_tree)
    assert time.perf_counter() - started < 5
