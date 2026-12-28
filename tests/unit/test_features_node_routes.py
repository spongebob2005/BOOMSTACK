"""Ways to run code or start programs in Node that name neither eval nor child_process."""

import time

import pytest

from boomstack.features.js_ast import analyse_js
from boomstack.features.schema import (
    KIND_DYNAMIC_FUNCTION,
    KIND_DYNAMIC_NAME,
    KIND_EVAL,
    KIND_MODULE,
)

STARTS = (KIND_MODULE, "child_process")
DYNAMIC = {KIND_EVAL, KIND_DYNAMIC_FUNCTION, KIND_DYNAMIC_NAME}


def seen(source, name="a.js", **options):
    return {
        (o.kind, o.detail) for o in analyse_js(f"package/{name}", source, **options).observations
    }


def runs(source, name="a.js", **options):
    """What it says about code that is built, or loaded by a name nobody can tell."""
    return {kind for kind, _ in seen(source, name, **options)} & DYNAMIC


@pytest.mark.parametrize("use_tree", [True, False])
@pytest.mark.parametrize(
    "source",
    [
        "process.execve('/bin/x', ['x'])",
        "const { execve } = process",
        "require('cluster').setupPrimary({ exec: file })",
        "cluster.setupMaster({ exec: file })",
        "process.dlopen(module, file)",
    ],
)
def test_programs_can_start_without_child_process(source, use_tree):
    assert STARTS in seen(source, use_tree=use_tree)


@pytest.mark.parametrize(
    ("source", "found"),
    [
        ("f = x.constructor; new (f(1))(y)", {KIND_DYNAMIC_FUNCTION}),
        ("const { constructor: f } = () => {}; new (f(x))", {KIND_DYNAMIC_FUNCTION}),
        ("f = x.constructor; new (f('eval(x)'))()", {KIND_EVAL}),
        ("f = x.constructor; new (f())", set()),
    ],
)
def test_what_a_renamed_constructor_makes_can_be_constructed(source, found):
    """Minified bundles have the first one, for a module that they look up by its number."""
    assert runs(source) == found


@pytest.mark.parametrize(
    "source",
    [
        "const p = process; p.binding('spawn_sync').spawn(x)",
        "const { binding: b } = process; b('process_wrap')",
    ],
)
def test_an_internal_part_of_node_is_seen_whatever_loads_it(source):
    assert STARTS in seen(source)


@pytest.mark.parametrize("use_tree", [True, False])
@pytest.mark.parametrize(
    "source",
    [
        "module._compile(text, 'x')",
        "const M = require('module');\nnew M('x')._compile(text, 'x')",
        "const run = m._compile;",
        "require.extensions['.txt'] = require.extensions['.js']",
        "require('module')._extensions['.js'](module, file)",
        "const { runInThisContext: go } = require('vm'); go(text)",
        "const v = require('vm'); v.runInThisContext(text)",
        "import v from 'node:vm'; v.compileFunction(text)",
        "const i = require('inspector'); s.post('Runtime.evaluate', { expression: text })",
        "const M = require('module'); M.registerHooks({ load })",
        "import { registerHooks as r } from 'node:module'; r({ load })",
        "const M = require('module'); new M.Module('x').load(file)",
        "new module.constructor('x').load(file)",
        "Function.call(null, text)()",
        "Function.apply(null, [text])()",
        "[Function][0](text)()",
        "(F => F(text)())(Function)",
        "class F extends Function {}\nnew F(text)()",
        "Reflect.construct(Function, [text])()",
    ],
)
def test_text_can_become_code_by_many_ways(source, use_tree):
    assert KIND_DYNAMIC_FUNCTION in runs(source, use_tree=use_tree)


def test_a_text_without_a_tree_shows_that_function_gets_another_name():
    assert runs("F = Function;", use_tree=False) == {KIND_DYNAMIC_FUNCTION}


@pytest.mark.parametrize(
    "source",
    [
        # The class of asynchronous functions has no name.
        "const A = (async () => {}).constructor; A(text)()",
        "const { constructor: A } = async () => {}; A(text)()",
        "Object.getPrototypeOf(async () => {}).constructor(text)()",
        "(async () => {}).__proto__.constructor(text)()",
        "const f = async () => {}; f.constructor(text)()",
        "const f = async () => {}; const g = new f.constructor(text); g()",
        "function f() {} const C = f.constructor; const g = C(text); g()",
        "const C = x.constructor; C(text)()",
        "const { constructor: C } = x; C(text)()",
        "const g = [].at.constructor(text); g()",
        "const g = Function.prototype.constructor; const h = g(text); h()",
        "x.constructor(text)()",
        "(new x.constructor(text))()",
        "const F = Function; F(text)()",
        "const F = globalThis.Function; F(text)()",
        "const [F] = [Function]; F(text)()",
        "const F = x || Function; F(text)()",
        "const f = (F = Function) => F(text)()",
        "const f = () => Function; f()(text)()",
        "use(globalThis.Function)",
        "Reflect.get(globalThis, 'Function')(text)()",
        "Reflect.get(globalThis, 'eval')(text)",
        # Parts of modules with ordinary names.
        "const M = require('module'); M.wrapper[0] += text",
        "require('node:module').wrap = make",
        "import M from 'module'; M.wrap = make",
        "import * as M from 'module'; M.register(file, base)",
        "import { register } from 'node:module'; register(file, base)",
        "const m = __importStar(require('module')); m.default.register(file)",
        "require('repl').start({ input })",
        "const { REPLServer } = require('node:repl')",
        "require('node:test').run({ files })",
        "const t = await import('node:test'); t.run({ files })",
        # The address is code, but not all of it is known.
        "go('data:text/javascript;base64,' + text)",
        "go(`data:text/javascript,${text}`)",
    ],
)
def test_the_tree_shows_more_of_them(source):
    assert KIND_DYNAMIC_FUNCTION in runs(source, "a.mjs")


def test_eval_can_be_taken_under_another_name():
    assert KIND_EVAL in runs("const { eval: e } = globalThis; e(text)")


@pytest.mark.parametrize(
    "source",
    [
        "const [r] = [require]; r(name)",
        "(r => r(name))(require)",
        "const o = { require }; o.require",
        "const o = { r: require }; o.r(name)",
        "function f(r = require) { r(name) }",
        "const r = x ? require : 0; r(name)",
        "require.call(null, name)",
        "const r = require.bind(null); r(name)",
        "const r = require; r(name)",
        "const { require: r } = module; r(name)",
        "const { createRequire: c } = require('module'); const r = c(__filename); r(name)",
        "const { createRequire: c } = require('module'); c(__filename)(name)",
        "const g = process.getBuiltinModule; g(name)",
        "use(process.getBuiltinModule)",
        "M._resolveFilename = () => file; require('x')",
        "M._findPath = () => file",
        "require('module').runMain()",
        "globalThis[name](text)",
        "const f = globalThis[name]",
        "const { Worker: W } = require('worker_threads'); new W(file)",
    ],
)
def test_what_loads_files_is_seen_when_it_goes_elsewhere(source):
    assert KIND_DYNAMIC_NAME in runs(source)


def test_a_name_that_stands_for_several_things_counts_as_each():
    source = "let r = require; r(name); r = require('module'); r = 0;"
    assert KIND_DYNAMIC_NAME in runs(source)


@pytest.mark.parametrize("quote", ["'", "`"])
def test_modules_behind_other_names_are_loaded(quote):
    source = f"const r = require; r({quote}./x{quote}); const c = r('child_' + 'process')"
    result = analyse_js("package/a.js", source)
    assert "./x" in result.relative_requires
    assert (KIND_MODULE, "child_process") in {(o.kind, o.detail) for o in result.observations}


def test_a_file_that_changes_loading_is_followed():
    source = "require('module').register('./hooks.mjs', base)"
    assert "./hooks.mjs" in analyse_js("package/a.js", source).relative_requires


@pytest.mark.parametrize("use_tree", [True, False])
@pytest.mark.parametrize(
    "source",
    [
        "this._extensions[name] = 1; websocket._extensions[name].cleanup()",  # of ws
        "const b = require('./b'); b.wrap(text); b.register(x); b.run(); b.start()",
        "import { test } from 'node:test'; test('a', () => runner.run())",
        "import { createRequire } from 'module'; const require = createRequire(import.meta.url);"
        " exports.wrap = 1; app.register(plugin)",
        "const toString = Function.call.bind(Object.prototype.toString)",
        "this._compile(template); engine.runInContext(x)",
        "x instanceof Function; typeof Function; type === Function; Function.prototype.bind",
        "switch (type) { case Function: break }",
        "new x.constructor(1); this.constructor(1); y = new this.constructor()",
        "function e() {} function g(e) { return new e.constructor(1) }",
        "const { constructor: C } = x; C.name; new C(1)",
        "typeof require === 'function'; require.main === module; require.resolve('x')",
        "const self = this; return self[name]",
        "if (globalThis[name]) delete globalThis[name]; globalThis[name] = 1; globalThis[0]",
        "new WebAssembly.Module(bytes); require('module')",
        "const type = 'data:text/plain,x'; s.post('Runtime.enable')",
    ],
)
def test_ordinary_code_with_these_names_is_not_reported(source, use_tree):
    assert runs(source, use_tree=use_tree) == set()


@pytest.mark.parametrize(
    "source",
    [
        "const props = { click: Function, value: { type: [String, Function] } }",
        "const kinds = [Function, Array]",
        "__metadata('design:type', Function)",
    ],
)
def test_a_list_of_types_is_only_worth_a_note(source):
    assert runs(source) == {KIND_DYNAMIC_NAME}


def test_names_that_need_a_module_do_not_use_up_the_place_of_others():
    padding = "x.runInContext(1);\n" * 50
    found = seen(padding + "new Function(text)")
    assert found == {(KIND_DYNAMIC_FUNCTION, "")}


@pytest.mark.parametrize("for_bun", [True, False])
@pytest.mark.parametrize("use_tree", [True, False])
@pytest.mark.parametrize(
    "unit",
    [
        "Bun||",
        "Bun,",
        "[Function,",
        "(require)=>",
        "f.constructor(",
        "f.constructor(1)()\n",
        "import('bun')||",
        "import {a as b} from 'bun';",
        "import x from 'y' with {",
        "import('y',{with:{",
        "M._extensions[",
        "new Module(",
        "{Bun:",
        "globalThis[x]||",
        "const f=g.constructor;f(1)();",
        " ",
        ".",
        "= ",
        "class ",
    ],
)
def test_long_files_take_linear_time(unit, use_tree, for_bun):
    started = time.perf_counter()
    analyse_js("package/a.js", unit * (60_000 // len(unit)), use_tree=use_tree, for_bun=for_bun)
    assert time.perf_counter() - started < 10  # about a second; minutes if quadratic
