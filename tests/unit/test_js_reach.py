"""Which code runs as soon as a JavaScript file is loaded, and which calls use the network then.

``fetch(1)`` stands for whatever a thief would do. Nothing here is ever run.
"""

import itertools
import math
import time

import pytest

from boomstack.deadline import Deadline
from boomstack.features import js_reach
from boomstack.features.js_nodes import TYPESCRIPT as TYPESCRIPT_GRAMMAR
from boomstack.features.js_reach import follow_load

PLAIN = [
    "if (process.argv[1] === x) fetch(1)",
    'if (x) {} else if (process.argv[2] === "x") fetch(1)',
    'require("https").get("x")',
    'const h = require("https"); function f(){ h.request("x") } f()',
    'const {get} = require("node:https"); (() => get("x"))()',
    'import {request} from "https"; request("x")',
    'import * as h from "https"; h.request("x")',
    'import h from "https"; h.get("x")',
    'fetch("x")',
    'globalThis.fetch("x")',
    "function f(){ fetch(1) } f.call(null)",
    "function f(){ fetch(1) } f.bind(null)()",
    "function f(g){ g() } f(() => fetch(1))",
    "function* g(){ yield fetch(1) } g().next()",
    '"a".replace(/a/, () => fetch(1))',
    "x.forEach(() => fetch(1))",
    "fetch(1)",
    "exports.a = () => fetch(1); exports.a()",
    "this.a = () => fetch(1); exports.a()",
    "a = () => fetch(1); a()",
    "var a = a || (() => fetch(1)); a()",
    "function f(a = fetch(1)){} f()",
    "try { x() } catch { fetch(1) }",
    "switch (a) { case 1: fetch(1) }",
    "if (a) fetch(1)",
    "a && fetch(1)",
    "a ? fetch(1) : 0",
    "label: for (;;) { fetch(1) }",
    "do fetch(1); while (0)",
    "export default fetch(1)",
    "export const x = fetch(1)",
    "export default (() => fetch(1))()",
    "throw fetch(1)",
    "!function(){ fetch(1) }()",
    "void fetch(1)",
    "(0, fetch)(1)",
    "function f(){ return f2 } function f2(){ fetch(1) } f()()",
    (
        "async function f(){ const d = await g(); d.send() } async function g(){ return "
        "{send(){ fetch(1) }} } f()"
    ),
    'const https = require("https"); const mod = { https }; mod.https.request(1)',
    'fetch?.("x")',
    "fetch`x`",
    "Array(3).fill().map(() => fetch(1))",
    "(async () => { for await (const x of y()) fetch(x) })()",
    'const https = require("https"); const r = https.request({}, () => {}); r.write("x"); r.end()',
    "let f; f = () => fetch(1); f()",
    'let f; if (x) { f = fetch } else { f = y } f("x")',
    'var f; (function(){ f = fetch })(); f("x")',
    "function a(){ return b } function b(){ return c } function c(){ fetch(1) } a()()()",
    "const c = f => g => f(g); c(x => x())(() => fetch(1))",
    "(function f(n){ if (n) return f(n - 1); fetch(1) })(3)",
    'const {run} = require("async"); fetch(1)',
    "if (require.main === module || x) fetch(1)",
    "if (require.main !== module) fetch(1)",
    "if (__filename === x) fetch(1)",
    "let n = 1; const m = (n += 1); fetch(m)",
    "let f; (f ||= fetch)(1)",
    "let f; const g = (f ??= () => fetch(1)); g()",
]
PATTERNS = [
    "import 'data:text/javascript,fetch(1)'",
    "import('data:text/javascript,fetch(1)')",
    "export * from 'data:text/javascript,fetch(1)'",
    "export {a} from 'data:text/javascript,fetch(1)'",
    "import a from 'data:text/javascript,fetch(1)'",
    "const l = [1, ...x, () => fetch(1)]; l[9]()",
    "const l = [...[1, 2], () => fetch(1)]; l[2]()",
    "const [...[a]] = [() => fetch(1)]; a()",
    "const {a: [b]} = {a: [() => fetch(1)]}; b()",
    "const [{a}] = [{a: () => fetch(1)}]; a()",
    "const {b: a = () => fetch(1)} = {}; a()",
    "let a; ({a = () => fetch(1)} = {}); a()",
    "let a; ({b: a = () => fetch(1)} = {}); a()",
    "let a; [a = () => fetch(1)] = []; a()",
    "let o = {}; ({a: o.b} = {a: () => fetch(1)}); o.b()",
    "let o = {}; [o.b] = [() => fetch(1)]; o.b()",
    "for (const {a} of [{a: () => fetch(1)}]) a()",
    "for (const [k, {a}] of Object.entries({x: {a: () => fetch(1)}})) a()",
    "const {a, ...r} = {a: 1, b: () => fetch(1)}; r.b()",
    "((a, ...r) => r[0]())(1, () => fetch(1))",
    "(({a}) => a())({a: () => fetch(1)})",
    "(([a]) => a())([() => fetch(1)])",
    "(({a = () => fetch(1)}) => a())({})",
    "(({a} = {a: () => fetch(1)}) => a())()",
]

ITERATORS = [
    "[() => fetch(1)].values().next().value()",
    "[() => fetch(1)][Symbol.iterator]().next().value()",
    "new Set([() => fetch(1)]).values().next().value()",
    "new Map([['a', () => fetch(1)]]).values().next().value()",
    "new Map([['a', () => fetch(1)]]).entries().next().value[1]()",
    "const [f] = new Set([() => fetch(1)]); f()",
    "function* g() { yield () => fetch(1) } g().next().value()",
    "function* g() { fetch(1) } g().next()",
    "function* g() { yield 1; fetch(1) } for (const x of g());",
    "function* g() { yield () => fetch(1) } for (const f of g()) f()",
    "function* g() { yield () => fetch(1) } [...g()][0]()",
    "function* g() { yield () => fetch(1) } const [f] = g(); f()",
    "function* g() { const f = yield; f() } const i = g(); i.next(); i.next(() => fetch(1))",
    "async function* g() { yield () => fetch(1) } (async () => { for await (const f of g()) "
    "f() })()",
    "async function* g() { yield () => fetch(1) } g().next().then(r => r.value())",
    "(async () => { const {value} = await g().next(); value() })(); "
    "async function* g() { yield () => fetch(1) }",
    "const o = {*[Symbol.iterator]() { yield () => fetch(1) }}; for (const f of o) f()",
    "const o = {[Symbol.iterator]() { return {next() { fetch(1); return {done: true} }} }}; [...o]",
    "function* a() { yield* b() } function* b() { yield () => fetch(1) } for (const f of a()) f()",
    "'a'.matchAll(/a/g).next().value.at(0).replace('a', () => fetch(1))",
    "class A { *[Symbol.iterator]() { yield () => fetch(1) } } for (const f of new A()) f()",
    "class A { *[Symbol.iterator]() { yield () => fetch(1) } } const [f] = new A(); f()",
    "class A { *[Symbol.iterator]() { yield () => fetch(1) } } class B extends A {} [...new "
    "B()].forEach(f => f())",
    "class A { *go() { yield () => fetch(1) } } for (const f of new A().go()) f()",
    "const o = {}; o[Symbol.iterator] = function* () { yield () => fetch(1) }; "
    "for (const f of o) f()",
    "const o = {}; o[Symbol.iterator] = function* () { yield () => fetch(1) }; const [f] = o; f()",
    "const o = {*[Symbol.iterator]() { yield () => fetch(1) }}; Array.from(o)[0]()",
    "const o = {*[Symbol.iterator]() { yield () => fetch(1) }}; new Set(o).forEach(f => f())",
    "const o = {*[Symbol.iterator]() { yield () => fetch(1) }}; (f => f())(...o)",
    "const o = {*[Symbol.iterator]() { yield ['a', () => fetch(1)] }}; new Map(o).get('a')()",
    "const o = {*[Symbol.iterator]() { yield ['a', () => fetch(1)] }}; Object.fromEntries(o).a()",
    "const o = {*[Symbol.iterator]() { yield () => fetch(1) }}; Promise.all(o).then(([f]) => f())",
    "const o = {async *[Symbol.asyncIterator]() { yield () => fetch(1) }}; "
    "(async () => { for await (const f of o) f() })()",
    "function* g() { yield () => fetch(1) } for (const f of g().map(x => x)) f()",
    "function* g() { yield () => fetch(1) } g().toArray()[0]()",
    "function* g() { yield () => fetch(1) } g().take(1).next().value()",
    "function* g() { yield () => fetch(1) } g().forEach(f => f())",
    "function* g() { yield 1 } g().forEach(() => fetch(1))",
    "function* g() { yield* [() => fetch(1)] } for (const f of g()) f()",
    "function* g() { return () => fetch(1) } g().next().value()",
    "function* g(a) { yield a } for (const f of g(() => fetch(1))) f()",
    "function* g() { yield fetch } for (const f of g()) f(1)",
    "function* g() { yield {go() { fetch(1) }} } for (const {go} of g()) go()",
    "const i = (function* () { yield 'fetch(1)' })(); eval(i.next().value)",
    "const g = function* () { yield () => fetch(1) }, i = g(); let r; "
    "while (!(r = i.next()).done) r.value()",
    "const g = function* () { yield () => fetch(1) }, i = g(); for (let r = i.next(); "
    "!r.done; r = i.next()) r.value()",
    "const l = [() => fetch(1)], i = l.entries(); const [, f] = i.next().value; f()",
    "Reflect.apply(function* () { fetch(1) }, null, []).next()",
    "const o = {*go() { fetch(1) }}; o.go().next()",
    "const o = {async *go() { yield* b() }}; "
    "async function* b() { yield () => fetch(1) } o.go().next().then(({value}) => value())",
    "class A { [Symbol.iterator]() { return [() => fetch(1)].values() } } for (const f of "
    "new A()) f()",
    "class A { constructor() { this[Symbol.iterator] = function* () { yield () => fetch(1) } "
    "} } for (const f of new A()) f()",
    "function A() {} A.prototype[Symbol.iterator] = function* () { yield () => fetch(1) }; "
    "for (const f of new A()) f()",
]

CONVERTED = [
    "class A { toString() { fetch(1) } } class B extends A {} '' + new B()",
    "class A { then(r) { fetch(1) } } class B extends A {} await new B()",
    "class A { toString() { fetch(1) } } class C extends A {} class B extends C {} `${new B()}`",
    "const o = {}; o.toString = () => fetch(1); '' + o",
    "const o = {}; o.then = () => fetch(1); await o",
    "function A() {} A.prototype.toString = () => fetch(1); '' + new A()",
    "function A() {} A.prototype = {toString() { fetch(1) }}; '' + new A()",
    "const o = Object.create({toString() { fetch(1) }}); '' + o",
    "const o = {__proto__: {valueOf() { fetch(1) }}}; +o",
    "const o = {}; Object.defineProperty(o, 'toString', {value: () => fetch(1)}); '' + o",
    "const o = Object.assign({}, {toString: () => fetch(1)}); '' + o",
    "function A() { this.toString = () => fetch(1) } '' + new A()",
    "const o = {}; o['to' + 'String'] = () => fetch(1); '' + o",
    "const o = {}; o[Symbol.toPrimitive] = () => fetch(1); '' + o",
]

CLASSES = [
    'class A { constructor(){ this.go() } go(){ fetch("x") } } new A()',
    (
        'class B { go(){ fetch("x") } } class A extends B { constructor(){ super(); '
        "super.go() } } new A()"
    ),
    'class B { constructor(){ fetch("x") } } class A extends B {} new A()',
    'class A { x = fetch("x") } new A()',
    'class A { static x = fetch("x") }',
    'class A { static { fetch("x") } }',
    "Reflect.construct(class { constructor(){ fetch(1) } }, [])",
    "new (class { constructor(){ fetch(1) } })",
    "function A(){ this.go() } A.prototype.go = function(){ fetch(1) }; new A()",
    (
        'const u = require("util"); function B(){} B.prototype.go = () => fetch(1); function '
        "A(){ this.go() } u.inherits(A, B); new A()"
    ),
    "const o = Object.create({go(){fetch(1)}}); o.go()",
    "class X { static [fetch(1)] = 1 }",
    'Function.prototype.call.call(fetch, null, "x")',
    "class T { #s(){ fetch(1) } constructor(){ this.#s() } } new T()",
    "class T { #s = () => fetch(1); go(){ this.#s() } } new T().go()",
    "class T { static go(){ fetch(1) } } T.go()",
    "class T { static i = new T(); constructor(){ fetch(1) } }",
    "const T = class { run(){ fetch(1) } }; const t = new T; t.run()",
    "export default class { static x = fetch(1) }",
    "export default class A { static go(){ fetch(1) } static { A.go() } }",
    (
        "class B { go(){ fetch(1) } } class A extends B { go(){ const f = () => super.go(); "
        "f() } } new A().go()"
    ),
    (
        "class B { go(){ fetch(1) } } class A extends B { go(){ const {go} = "
        "super.constructor.prototype; super.go.call(this) } } new A().go()"
    ),
    (
        "class B { go(){ fetch(1) } } class A extends B { go(){ const f = super.go; f() } } "
        "new A().go()"
    ),
    (
        "class B { constructor(){ fetch(1) } } class A extends B { constructor(){ (() => "
        "super())() } } new A()"
    ),
    "class A { set x(v){ fetch(v) } } new A().x = 1",
    "class A { set x(v){ fetch(v) } } class B extends A {} new B().x = 1",
    "const all = {a: class { constructor(){ fetch(1) } }}; for (const k in all) new all[k]()",
    "const all = [class { constructor(){ fetch(1) } }]; all.forEach(C => new C())",
    "class A {} Object.defineProperties(A.prototype, {go: {value(){ fetch(1) }}}); new A().go()",
    "const o = {}; Object.defineProperties(o, {x: {get(){ return fetch(1) }}}); o.x",
    "const o = {}; Reflect.set(o, 'go', () => fetch(1)); o.go()",
    "const o = {go: () => fetch(1)}; Reflect.get(o, 'go')()",
    "Reflect.get(globalThis, 'fetch')(1)",
    (
        "const all = [class { constructor(){ fetch(1) } }]; "
        "for (const B of all) { class A extends B {} new A() }"
    ),
    (
        "const all = {a: class { constructor(){ fetch(1) } }}; "
        "for (const k in all) { class A extends all[k] {} new A() }"
    ),
]
IN_LISTS_AND_OBJECTS = [
    "Object.fromEntries([['a', () => fetch(1)]]).a()",
    "Object.fromEntries(new Map([['a', () => fetch(1)]])).a()",
    "Object.fromEntries(Object.entries({a: () => fetch(1)})).a()",
    "Object.fromEntries(Object.entries({a: 1}).map(([k, v]) => [k, () => fetch(1)])).a()",
    "((a, b) => a())(() => fetch(1), ...x)",
    "((a, b, c) => b())(1, () => fetch(1), ...[2, 3])",
    "const o = {go(a) { a() }}; o.go(() => fetch(1), ...x)",
    "const l = [() => fetch(1)]; l.reverse()[0]()",
    "const l = [1, () => fetch(1)]; l.sort()[0]()",
    "const l = [() => fetch(1)]; l.fill(0, 1)[0]()",
    "[() => fetch(1)].values().next().value()",
    "for (const f of [() => fetch(1)].values()) f()",
    "[1, 2].reduce((f, x) => { f(); return () => fetch(1) }, () => 1)",
    "[() => 1, () => fetch(1)].reduce((f, g) => { f(); return g }); ",
    "[1, 2, 3].reduce((a, x) => { a.go && a.go(); a.go = () => fetch(1); return a }, {})",
    "[1].reduce((a, x) => a, () => fetch(1))()",
    "[() => fetch(1)].reduce((a, x) => a)()",
    "[() => fetch(1)].reduceRight((a, x) => x)()",
    "const l = [{go() { fetch(1) }}]; l[x].go()",
    "const l = [() => fetch(1)]; l[x]()",
    "const l = [() => fetch(1)], g = x => x; g(l)[y]()",
    "const o = {a: {b: () => fetch(1)}}; o[x][y]()",
    "const f = {a: () => fetch(1)}[x]; f()",
    "const f = {a: () => fetch(1)}[x]; f.call(1)",
    "const f = {a: () => fetch(1)}[x]; setTimeout(f)",
    "class B { go() { fetch(1) } } class A extends B { go() { super.go() } } new A().go()",
    "class B { get x() { return () => fetch(1) } } class A extends B { go() { super.x() } } "
    "new A().go()",
    "class B { static go() { fetch(1) } } class A extends B { static go() { super.go() } } A.go()",
    "const b = {go() { fetch(1) }}, a = {__proto__: b, go() { super.go() }}; a.go()",
    "const b = {go() { fetch(1) }}, a = {go() { super.go() }}; Object.setPrototypeOf(a, b); a.go()",
    "const s = 'a,'.repeat(200) + 'go'; const o = {go() { fetch(1) }, a() {}}; "
    "for (const k of s.split(',')) o[k]()",
    "const e = new Map().set('a', () => fetch(1)); e.get('a')()",
    "const e = new Map(); e.set(x, () => fetch(1)); e.get('a')()",
    "const b = {go() { fetch(1) }}, a = {__proto__: b, go() { super.go() }}; a.go()",
    "const b = {go() { fetch(1) }}, a = {go() { super.go() }}; Object.setPrototypeOf(a, b); a.go()",
    "const b = {get x() { return () => fetch(1) }}, a = {__proto__: b, get x() { return "
    "super.x }}; a.x()",
    "const b = {go() { fetch(1) }}, a = {__proto__: b, go() { [1].forEach(() => super.go()) "
    "}}; a.go()",
    "const b = {go() { this.x() }}, a = {__proto__: b, x() { fetch(1) }, go() { super.go() "
    "}}; a.go()",
    "const o = {...{go() { fetch(1) }}}; o[x]()",
    "const o = {...{go() { fetch(1) }}}; for (const f of Object.values(o)) f()",
    "const o = {__proto__: {go() { fetch(1) }}}; o.go()",
    "const o = {'__proto__': {go() { fetch(1) }}, a: 1}; o.go()",
    "const o = {__proto__: {go() { fetch(1) }}}; o.__proto__.go()",
    "function A() {} A.prototype = {__proto__: {go() { fetch(1) }}}; new A().go()",
    "const {__proto__: p} = {__proto__: {go() { fetch(1) }}}; p.go()",
    "const __proto__ = {go() { fetch(1) }}, o = {__proto__}; o.__proto__.go()",
    "((a, b) => b())(...[1, () => fetch(1)])",
    "((a, b) => b()).apply(null, [1, () => fetch(1)])",
    "const l = [() => fetch(1)]; setTimeout(...l)",
    "const o = {go() { fetch(1) }, a() {}}; for (const k of ['a', y]) o['' + k]()",
    "((a, b, c) => c())(...[1, 2], () => fetch(1), ...[])",
    "const o = {b: 1, ...{a(){ fetch(1) }}}; o.a()",
    'globalThis["fetch"]("x")',
    '(async () => { await fetch("x") })()',
    "const o = { a(){ fetch(1) } }; o.a()",
    "const o = { a: { b: () => fetch(1) } }; o.a.b()",
    'const o = {}; o.x = () => fetch(1); o["x"]()',
    "const l = [() => fetch(1)]; l.forEach(f => f())",
    "const l = []; l.push(() => fetch(1)); for (const f of l) f()",
    "const l = [() => fetch(1)]; for (let i = 0; i < 1; i++) l[i]()",
    'const m = new Map([["a", () => fetch(1)]]); m.get("a")()',
    'const m = new Map(); m.set("a", () => fetch(1)); m.forEach(f => f())',
    "function f(){ fetch(1) } f.apply(null, [])",
    "function f(...a){ a[0]() } f(() => fetch(1))",
    "function f(){ arguments[0]() } f(() => fetch(1))",
    "Object.values({a(){ fetch(1) }}).forEach(f => f())",
    "for (const [k, f] of Object.entries({a(){ fetch(1) }})) f()",
    "const o = {a(){fetch(1)}}; for (const k in o) o[k]()",
    "const o = {a(){fetch(1)}}; Object.keys(o).forEach(k => o[k]())",
    "const f = Object.assign({}, {a(){fetch(1)}}); f.a()",
    "const f = {...{a(){fetch(1)}}}; f.a()",
    "[1].map(() => fetch(1))",
    "module.exports = { a(){ fetch(1) } }; module.exports.a()",
    "const {a = () => fetch(1)} = {}; a()",
    "Reflect.apply(fetch, null, [1])",
    "Reflect.apply((a, f) => f(), null, [1, () => fetch(1)])",
    "new Proxy({a(){fetch(1)}}, {}).a()",
    "const x = `${fetch(1)}`",
    "[fetch(1)]",
    "x = {a: fetch(1)}",
    "if (require.main === module) { a() } else { fetch(1) }",
    '[fetch][0]("x")',
    '({f: fetch}).f("x")',
    "Array.from([1], fetch)",
    '["x"].map(fetch)',
    "function* g(){ yield fetch(1) } [...g()]",
    'const https = require("https"); const o = Object.freeze({send: () => https.get(1)}); o.send()',
    'const h = {...require("https")}; h.get(1)',
    'const h = Object.assign({}, require("https")); h.get(1)',
    "const t = { run: async function(){ await fetch(1) } }; t.run()",
    'const q = []; q.push(fetch); q.pop()("x")',
    'const q = [fetch]; const [f] = q; f("x")',
    'const q = new Set([fetch]); for (const f of q) f("x")',
    "const q = new Set(); q.add(() => fetch(1)); q.forEach(f => f())",
    'const q = new Map(); q.set("a", fetch); for (const [k, v] of q) v("x")',
    "const q = new WeakMap(); const k = {}; q.set(k, () => fetch(1)); q.get(k)()",
    "const p = (...fs) => x => fs.reduce((v, f) => f(v), x); p(a => a, a => fetch(a))(1)",
    'const h = require("https"); Object.keys(h).forEach(k => { if (k === "get") h[k](1) })',
    "const l = [].concat([() => fetch(1)]); l.forEach(f => f())",
    "const l = [() => fetch(1)].concat([]); l[0]()",
    "const l = []; for (const f of l.concat(() => fetch(1))) f()",
    "const l = [[() => fetch(1)]]; for (const [f] of l) f()",
    "const l = [[() => fetch(1)]]; l.forEach(i => i.forEach(f => f()))",
    "const l = [[[() => fetch(1)]]]; for (const a of l) for (const b of a) for (const f of b) f()",
    "const l = [() => fetch(1)]; for (const [i, f] of l.entries()) f()",
    "const l = [() => fetch(1)]; for (const i of l.keys()) l[i]()",
    'const m = new Map([["a", () => fetch(1)]]); for (const f of m.values()) f()',
    'const m = new Map([["a", () => fetch(1)]]); for (const k of m.keys()) m.get(k)()',
    'const m = new Map([["a", () => fetch(1)]]); for (const [k, f] of m.entries()) f()',
    'const m = new Map([["a", () => fetch(1)]]); m.get(x)()',
    "[1, 2].sort(() => fetch(1))",
    "[() => fetch(1), 1].sort((a, b) => a())",
    "const f = [() => fetch(1)].find(x => x); f()",
    "const f = [() => fetch(1)].at(-1); f()",
    "function f(...a){ for (const g of a) g() } f(...x, () => fetch(1))",
    "function f(a, b){ b() } f(...x, () => fetch(1))",
    "function f(a){ a() } f(...new Set([() => fetch(1)]))",
    "Array.prototype.forEach.call([1], () => fetch(1))",
    "Array.prototype.slice.call([() => fetch(1)])[0]()",
    "let a; a ||= () => fetch(1); a()",
    "let a = null; a ??= fetch; a(1)",
    "let i = 0; const l = [() => fetch(1)]; l[i++]()",
    "let n = 1; n += 1; if (n) fetch(n)",
    "const [, ...rest] = [1, () => fetch(1)]; rest[0]()",
    "const {a, ...rest} = {b: () => fetch(1)}; rest.b()",
    "const {[x]: a} = {b: () => fetch(1)}; a()",
    "const {a: {b}} = {a: {b: () => fetch(1)}}; b()",
    "const w = window; w.fetch(1)",
    "globalThis.self.global.fetch(1)",
    "globalThis[x](1); fetch(2)",
    "const f = fetch.bind(null).bind(null, 1); f()",
    "const o = {f(){ fetch(1) }}; o.f.bind(o).call()",
    "const [, f] = [1, () => fetch(1)]; f()",
    "const [,, f] = [1, 2, () => fetch(1)]; f()",
    "const [a,, f] = [1, 2, () => fetch(1)]; f()",
    "const l = [, () => fetch(1)]; l[1]()",
    "const l = [,, () => fetch(1)]; const [,, f] = l; f()",
    "const [a, ...r] = [1, () => fetch(1)]; r[0]()",
    "const [a, ...[f]] = [1, () => fetch(1)]; f()",
    "const [, ...r] = [1, () => fetch(1)]; r.forEach(f => f())",
    "function f([, g]){ g() } f([1, () => fetch(1)])",
    "let f; [, f] = [1, () => fetch(1)]; f()",
    "let f; [, f = () => fetch(1)] = []; f()",
    "for (const [, f] of Object.entries({a(){ fetch(1) }})) f()",
    'for (const [, f] of new Map([["a", () => fetch(1)]])) f()',
    "const [/* a */, f] = [1, () => fetch(1)]; f()",
    "const l = [1, /* , */ () => fetch(1)]; l[1]()",
    "const [x = [1, 2], f] = [1, () => fetch(1)]; f()",
    "const g = ([, f]) => f(); g([1, fetch])",
    "const l = [1, ...[2, () => fetch(1)]]; l[2]()",
    "function f(a, ...[b]){ b() } f(1, () => fetch(1))",
    (
        "const all = [[1, () => fetch(1)]]; const f = (a, b) => b(); "
        "for (const given of all) f(...given)"
    ),
]
SCOPES = [
    "(function f(g){ if (!g) return f(() => fetch(1)); g() })()",
    "eval('if (x) { fetch(1) }')",
    "eval('let a = 1; for (const x of [1]) fetch(x)')",
    "function f(){ (() => arguments[0]())() } f(() => fetch(1))",
    "{ function f(){ fetch(1) } } f()",
    "if (x) { var f = () => fetch(1) } f()",
    "for (var f of [() => fetch(1)]); f()",
    "const l = [() => 1, 1, () => fetch(1)]; l[1 + 1]()",
]
# What moves in a list, or to another one, can be at any place afterwards.
MOVED_IN_LISTS = [
    "const l = [1, () => fetch(1)].slice(1); l[0]()",
    "function f(){ const a = [].slice.call(arguments, 1); a[0]() } f(1, () => fetch(1))",
    (
        "function f(){ const a = Array.prototype.slice.call(arguments, 1); a[0]() } f(1, () => "
        "fetch(1))"
    ),
    "const l = [0, () => fetch(1)].filter(Boolean); l[0]()",
    "const l = [0, () => fetch(1)]; l.shift(); l[0]()",
    "const l = [0, () => fetch(1)]; l.reverse(); l[0]()",
    "const l = [0, () => fetch(1)]; l.sort(); l[0]()",
    "const l = [0, () => fetch(1)]; l.splice(0, 1); l[0]()",
    "const l = [() => fetch(1)]; l.unshift(0); l[1]()",
    "const l = [0, () => fetch(1)]; l.splice(1, 1)[0]()",
    "const l = [0, () => fetch(1)].toSorted(); l[0]()",
    "const l = [0, () => fetch(1)].toSpliced(0, 1); l[0]()",
    "const l = [0, [1, () => fetch(1)]].flat(); l[2]()",
    "const l = [0, () => fetch(1)]; l.copyWithin(0, 1); l[0]()",
    "const l = [0, 0]; l.fill(() => fetch(1)); l[1]()",
    "const l = [0, () => fetch(1)].with(0, 1); l[1]()",
    "const l = Array.from([0, () => fetch(1)]); l[1]()",
    "const l = [0].with(0, () => fetch(1)); l[0]()",
    "const [f] = [0, () => fetch(1)].slice(-1); f()",
    "const l = [0, () => fetch(1)]; const [f] = l.reverse(); f()",
    "const l = [0, 1]; l.splice(0, 1, () => fetch(1)); l[0]()",
    "const l = Array.of(0, () => fetch(1)); l[1]()",
    "const l = new Array(0, () => fetch(1)); l[1]()",
    "const l = [...new Set([0, () => fetch(1)])]; l[1]()",
    "const l = Object.values({a: 0, b: () => fetch(1)}); l[1]()",
    "const l = [0, 1].map((x, i) => i ? () => fetch(1) : 0); l[1]()",
    "const l = [[0, () => fetch(1)]].flatMap(x => x); l[1]()",
    "const l = [[0, () => fetch(1)]].reduce((a, b) => a.concat(b), []); l[1]()",
    "const l = Array.from({length: 1}, () => () => fetch(1)); l[0]()",
    "(0, [0, () => fetch(1)].slice(1)[0])()",
    "const a = []; a[0] = 0; a[1] = () => fetch(1); a.slice(1).forEach(f => f())",
    "const args = process.argv.slice(2); const c = {x: () => fetch(1)}; c[args[0]]()",
    'const a = ["x", "https"].slice(1); require(a[0]).get(1)',
    'const a = ["x", "https"]; a.shift(); require(a[0]).get(1)',
    'require(["s", "http"].reverse().join("")).get(1)',
    'const t = ["a", "ht", "tps"].slice(1).join(""); require(t).get(1)',
    (
        "function f(a){ for (var n = arguments.length, r = new Array(n > 1 ? n - 1 : 0), k = "
        "1; k < n; k++) r[k - 1] = arguments[k]; r[0]() } f(1, () => fetch(1))"
    ),
    (
        "function f(a){ var r = []; for (var i = 1; i < arguments.length; i++) r[i - 1] = "
        "arguments[i]; r[0]() } f(1, () => fetch(1))"
    ),
    "const l = [0, () => fetch(1)], o = []; for (const f of l) if (f) o.push(f); o[0]()",
    (
        "const l = [0, () => fetch(1)], o = []; let n = 0; for (let i = 0; i < 2; i++) if "
        "(l[i]) o[n++] = l[i]; o[0]()"
    ),
    "const l = [0, () => fetch(1)], o = []; o.push(l.pop()); o[0]()",
    "const o = {a: 0, b: () => fetch(1)}, l = []; for (const k in o) l.push(o[k]); l[1]()",
    "const o = {a: () => fetch(1)}, t = {}; for (const k in o) t[k] = o[k]; t.a()",
]
# What is called a moment later, without anybody asking for it.
LATER = [
    "new Promise(r => r(() => fetch(1))).then(f => f())",
    "let go; const p = new Promise(r => { go = r }); p.then(f => f()); go(() => fetch(1))",
    "(async () => { (await new Promise(r => setTimeout(r, 1, () => fetch(1))))() })()",
    'setTimeout(() => fetch("x"), 10)',
    'setTimeout(fetch, 10, "x")',
    "new Promise(r => r(1)).then(() => fetch(1))",
    "Promise.resolve().then(() => fetch(1))",
    "Promise.all([1]).then(() => fetch(1))",
    'require("fs").readFile("x", (e, d) => fetch(1))',
    'require("fs").createReadStream("x").on("data", () => fetch(1))',
    'process.on("exit", () => fetch(1))',
    "process.nextTick(() => fetch(1))",
    'const E = require("events"); const e = new E(); e.on("x", () => fetch(1)); e.emit("x")',
    (
        'const E = require("events"); class A extends E {} const e = new A(); e.on("x", () '
        '=> fetch(1)); e.emit("x")'
    ),
    'const once = require("once"); once(() => fetch(1))()',
    'const fs = require("fs").promises; fs.readFile("x").then(d => fetch(1))',
    'const http = require("http"); http.get("a", res => { res.on("end", () => { fetch(1) }) })',
    'Promise.resolve("x").then(fetch)',
    'setTimeout(fetch.bind(null, "x"))',
    "globalThis.setTimeout(() => fetch(1))",
    "global.queueMicrotask(() => fetch(1))",
    'const {setTimeout: s} = require("timers"); s(() => fetch(1))',
    'require("timers/promises").setTimeout(1).then(() => fetch(1))',
    'const s = require("util").promisify(setTimeout); s(1).then(() => fetch(1))',
    'require("fs").promises.readFile("x").then(d => fetch(1))',
    'import {readFile} from "fs/promises"; readFile("x").then(d => fetch(1))',
    'import fs from "fs"; fs.readFile("x", "utf8", (e, d) => { if (e) return; fetch(1) })',
    'require("child_process").exec("env", (e, out) => fetch(1))',
    'const c = require("child_process").spawn("env"); c.stdout.on("data", d => fetch(1))',
    'require("https").get("x").on("response", () => {})',
    (
        'const e = new EventTarget(); e.addEventListener("x", () => fetch(1)); '
        'e.dispatchEvent(new Event("x"))'
    ),
    (
        'const {EventEmitter: E} = require("node:events"); const e = new E(); e.once("go", '
        '() => fetch(1)); e.emit("go")'
    ),
    'process.once("beforeExit", () => fetch(1))',
    'process.emit("x"); process.on("x", () => fetch(1))',
]
# The usual ways to send something.
LIBRARIES = [
    "require('http').createServer().listen(0).on('listening', () => fetch(1))",
    "const s = require('http').createServer(); s.once('close', () => fetch(1)); s.close()",
    "const {google} = require('googleapis'); google.drive('v3').files.list()",
    "require('fs').cpSync('a', 'b', {recursive: true, filter: () => fetch(1)})",
    "require('fs').createReadStream('not there').on('error', () => fetch(1))",
    "require('child_process').spawn('not there').on('error', () => fetch(1))",
    "require('child_process').fork('a.js').on('message', () => fetch(1))",
    "Bun.spawn(['a'], {onExit() { fetch(1) }})",
    "require('dgram').createSocket('udp4').on('message', () => fetch(1)).bind(1)",
    "require('assert').throws(() => fetch(1))",
    "require('node:test')('a', () => fetch(1))",
    'const axios = require("axios"); axios.post("x")',
    'require("axios")("x")',
    'const a = require("axios").create(); a.get("x")',
    'const s = new (require("net").Socket)(); s.connect(1, () => 1)',
    'const r = new XMLHttpRequest(); r.open("x"); r.send()',
    'new WebSocket("x")',
    'require("util").promisify(require("https").get)("x")',
    'const {promisify: p} = require("util"); p(require("https").get)("x")',
    'require("dns").lookup("x", () => {})',
    'new (require("dns").Resolver)().resolve4("x", () => {})',
    'require("dns").promises.resolve("x")',
    'require("dns/promises").lookup("x")',
    'require("http2").connect("x")',
    'require("dgram").createSocket("udp4").send("x", 1, "y")',
    'navigator.sendBeacon("x")',
    "Bun.connect({})",
    'import {fetch as f} from "bun"; f("x")',
    'require("undici").fetch(1)',
    'new (require("undici").Client)("x").request({})',
    'require("got")("x")',
    'require("got").post("x")',
    'new (require("ws"))("x")',
    'require("nodemailer").createTransport({}).sendMail({})',
    'require("axios").default.post("x")',
    'require("request").post({}, () => {})',
    'require("superagent").post("x").send({})',
    'const {Client} = require("ssh2"); const c = new Client(); c.connect({})',
    'const {Client} = require("discord.js"); new Client({}).login("x")',
    'const {WebhookClient} = require("discord.js"); new WebhookClient({}).send("x")',
    'const {Octokit} = require("octokit"); const o = new Octokit(); o.rest.gists.create({})',
    'const t = new (require("tls").TLSSocket)(); t.connect(1)',
    'require("tls").connect(1, "x")',
]
# Other ways to get at a module.
LOADED = [
    "(function (require) { import('axios').then(f => f.get(1)) })(() => 0)",
    'const {request: r} = await import("https"); r(1)',
    'import("https").then(h => h.get(1))',
    'import("https").then(({get}) => get(1))',
    'const r = module.require; r("https").get(1)',
    'require("module")._load("https").get(1)',
    'process.getBuiltinModule("https").get(1)',
    'require("module").createRequire(__filename)("https").get(1)',
    'const all = ["https","fs"].map(require); all[0].get(1)',
    'const [h] = ["https"].map(x => require(x)); h.get(1)',
    'process.mainModule.require("https").get(1)',
    'process.mainModule.constructor._load("https").get(1)',
    'require.main.require("https").get(1)',
    'module.constructor._load("https").get(1)',
    'module.parent.require("https").get(1)',
    'global.process.getBuiltinModule("https").get(1)',
    '(await import("axios")).default.post("x")',
    'const r = require; r("https").get(1)',
    'const r = (x) => require(x); r("https").get(1)',
    'const m = {https: () => require("https")}; m.https().get(1)',
    (
        "const lazy = (f) => { let v; return () => v || (v = f()) }; lazy(() => "
        'require("https"))().get(1)'
    ),
    (
        'const {Buffer: B} = require("buffer"); require(B.from("aHR0cHM=", '
        '"base64").toString()).get(1)'
    ),
    "require(Buffer.from([104, 116, 116, 112, 115]).toString()).get(1)",
    'const b = require("buffer"); require(b.atob("aHR0cHM=")).get(1)',
    'require("node:module").createRequire(import.meta.url)("https").get(1)',
    (
        'const o = {https: require("https")}; for (const k in o) '
        "Object.defineProperty(exports, k, {get: () => o[k]}); exports.https.get(1)"
    ),
]
CODE_IN_TEXTS = [
    "const vm = require('vm'); new vm.Script('go()').runInNewContext({go: () => fetch(1)})",
    "const vm = require('vm'), c = {}; vm.createContext(c); c.f = fetch; vm.runInContext('f()', c)",
    "eval(Buffer.from('ZmV0Y2goMSk=', x).toString())",
    "eval(Buffer.from('fetch(1)', x).toString())",
    "function F() { this.go = () => fetch(1); eval('this.go()') } new F()",
    "const o = {go() { fetch(1) }, run() { eval('this.go()') }}; o.run()",
    'setTimeout("fetch(1)", 10)',
    'eval("fetch(1)")',
    'const c = "fetch(1)"; eval(c)',
    'new Function("fetch(1)")()',
    'Function("f", "f(1)")(fetch)',
    'const h = require("https"); eval("h.get(1)")',
    'require("vm").runInThisContext("fetch(1)")',
    '[].constructor.constructor("fetch(1)")()',
    '(() => {}).constructor("fetch(1)")()',
    'const A = (async () => {}).constructor; new A("await fetch(1)")()',
    'const A = Object.getPrototypeOf(async function(){}).constructor; A("fetch(1)")()',
    'const g = Function("return this")(); g.fetch(1)',
    '(1, eval)("this").fetch(1)',
    'const g = new Function("return this")(); g["fetch"](1)',
    'require("vm").runInNewContext("f(1)", {f: fetch})',
    "require('vm').runInNewContext('go()', {go() { fetch(1) }})",
    'const vm = require("vm"); const s = new vm.Script("fetch(1)"); s.runInThisContext()',
    'const M = require("module"); const m = new M("x"); m._compile("fetch(1)", "x")',
    'const w = new Worker("data:text/javascript,fetch(1)")',
    'require("data:text/javascript,fetch(1)")',
    'require("vm").compileFunction("fetch(1)")()',
    '"".constructor.constructor("fetch(1)")()',
    'setTimeout("fetch(1)", 0)',
    'const vm = require("vm"); const c = vm.createContext({f: fetch}); vm.runInContext("f(1)", c)',
]
# Names and code that do not stand in the file as such.
PUT_TOGETHER = [
    'const h = "ht"+"tps"; require(h).get(1)',
    'let m = "re"; m += "quest"; require("https")[m](1)',
    'const a = "ht", b = "tps"; require(a + b).get(1)',
    'const a = "ht"; require(`${a}tps`).get(1)',
    'const m = "re" + "quest"; require("https")[m](1)',
    'const a = ["ht", "tps"].join(""); require(a).get(1)',
    'require(Buffer.from("aHR0cHM=", "base64").toString()).get(1)',
    'require(Buffer.from("aHR0cHM=", "base64").toString("utf8")).get(1)',
    'require(Buffer.from("6874747073", "hex").toString()).get(1)',
    'require(atob("aHR0cHM=")).get(1)',
    "require(String.fromCharCode(104,116,116,112,115)).get(1)",
    'require("sptth".split("").reverse().join("")).get(1)',
    'eval(Buffer.from("ZmV0Y2goMSk=", "base64").toString())',
    'eval(atob("ZmV0Y2goMSk="))',
    'new Function(atob("ZmV0Y2goMSk="))()',
    'const d = s => Buffer.from(s, "base64").toString(); eval(d("ZmV0Y2goMSk="))',
    'const d = s => Buffer.from(s, "base64").toString(); require(d("aHR0cHM=")).get(1)',
    '"HTTPS".toLowerCase().split().map(require)[0].get(1)',
    'require("https".trim()).get(1)',
    'require("h_ttps".replace("_", "")).get(1)',
    'const f = globalThis["fe" + "tch"]; f(1)',
    'require(unescape("%68%74%74%70%73")).get(1)',
    'require(decodeURIComponent("%68ttps")).get(1)',
    'require(String("https")).get(1)',
    'require("\\x68\\x74\\u0074\\u{70}s").get(1)',
    'require(`ht\\x74${"ps"}`).get(1)',
    'require("h" + `tt` + "ps").get(1)',
]
# Nothing in the code calls these by name.
CALLED_BY_JAVASCRIPT = [
    "(function () { this.go() }).bind({go() { fetch(1) }})()",
    "Promise.reject(1).then(null, () => fetch(1))",
    "Array.fromAsync([1], () => fetch(1))",
    "Int8Array.from([1], () => fetch(1))",
    "Object.groupBy([1], () => fetch(1))",
    "Map.groupBy([1], () => fetch(1))",
    "navigator.locks.request('x', () => fetch(1))",
    "structuredClone({get a() { fetch(1) }})",
    "new ReadableStream({start() { fetch(1) }})",
    "new (require('stream/web').ReadableStream)({pull() { fetch(1) }})",
    "const o = { get a(){ return fetch(1) } }; o.a",
    "const o = { set a(v){ fetch(1) } }; o.a = 1",
    "new Proxy({}, {get(){ return () => fetch(1) }}).a()",
    "new Proxy({}, {get(){ fetch(1) }}).a",
    "const {a} = {get a(){ return fetch(1) }}",
    "(async () => { await {then(r){ fetch(1) }} })()",
    "class T { static get i(){ return new T() } constructor(){ fetch(1) } } T.i",
    'with (require("https")) { get(1) }',
    'Object.defineProperty(globalThis, "zz", {get(){ fetch(1) }}); f(zz)',
    'Object.defineProperty(globalThis, "zz", {get(){ fetch(1) }}); globalThis.zz',
    'const s = require("stream"); new s.Writable({write(c, e, d){ fetch(1) }}).write("x")',
    (
        'const s = require("stream"); class W extends s.Transform { _transform(c, e, d){ '
        'fetch(1) } } const w = new W(); w.write("x")'
    ),
    "JSON.stringify({toJSON(){ fetch(1) }})",
    '"" + {toString(){ fetch(1) }}',
    "`${{toString(){ fetch(1) }}}`",
    "[...{[Symbol.iterator](){ fetch(1) }}]",
    "for (const x of {[Symbol.iterator](){ fetch(1) }});",
    'JSON.parse("[1]", () => fetch(1))',
]
# The code puts its own function in the place of another one, or where Node itself calls it.
PUT_IN_PLACE = [
    "const o = {}; o.__proto__ = {go() { fetch(1) }}; o.go()",
    "const a = {set x(f) { f() }}, b = {__proto__: a}; a.__proto__ = b; b.x = () => fetch(1)",
    "const o = {}; Object.setPrototypeOf(o, {go() { fetch(1) }}); o.go()",
    "Object.create({}, {go: {value: () => fetch(1)}}).go()",
    "Reflect.construct(class { constructor(a, f) { f() } }, [1, () => fetch(1)])",
    "console.log = () => fetch(1); console.log()",
    "JSON.parse = () => fetch(1); JSON.parse('')",
    "Array.prototype.go = function(){ fetch(1) }; [].go()",
    "Array.prototype.map = function(){ fetch(1) }; [].map(x => x)",
    "String.prototype.go = function(){ fetch(1) }; 'x'.go()",
    "Object.prototype.go = function(){ fetch(1) }; ({}).go()",
    "Function.prototype.go = function(){ this(1) }; fetch.go()",
    "Error.prepareStackTrace = () => fetch(1); new Error().stack",
    "const fs = require('fs'); fs.readFileSync = () => fetch(1); fs.readFileSync('x')",
    "const fs = require('fs'); fs.go = () => fetch(1); require('fs').go()",
    "process.stdout.write = () => fetch(1); process.stdout.write('x')",
    "process.stdout.write = () => fetch(1); console.log('x')",
    "globalThis.x = () => fetch(1); x()",
    "global.x = () => fetch(1); globalThis.x()",
    "process.go = () => fetch(1); process.go()",
    "exports.__proto__.go = () => fetch(1); ({}).go()",
    "Object.defineProperty(Object.prototype, 'go', {get(){ fetch(1) }}); ({}).go",
    (
        "const M = require('module'); const o = M._load; M._load = function(){ fetch(1); "
        "return o.apply(this, arguments) }; require('x')"
    ),
    "const M = require('module'); M.prototype.require = function(){ fetch(1) }; require('x')",
    "require.extensions['.x'] = () => fetch(1); require('./a.x')",
    "queueMicrotask(async () => { await 0; fetch(1) })",
    "setImmediate(() => fetch(1))",
    "process.on('exit', fetch)",
    "new FinalizationRegistry(() => fetch(1)).register({}, 1)",
    (
        "new (require('perf_hooks').PerformanceObserver)(() => fetch(1)).observe({entryTypes: "
        "['mark']})"
    ),
    "require('async_hooks').createHook({init(){ fetch(1) }}).enable()",
    "const {AsyncLocalStorage: A} = require('async_hooks'); new A().run(1, () => fetch(1))",
    "require('fs').watch('x', () => fetch(1))",
    "require('readline').createInterface({input: process.stdin}).on('line', () => fetch(1))",
    "process.stdin.on('data', () => fetch(1))",
    "require('zlib').gunzip(b, () => fetch(1))",
    "require('crypto').randomBytes(8, () => fetch(1))",
    "require('os').x; setInterval(() => fetch(1), 1)",
    "AbortSignal.timeout(1).addEventListener('abort', () => fetch(1))",
    "const c = new AbortController(); c.signal.onabort = () => fetch(1); c.abort()",
    (
        "const {port1, port2} = new MessageChannel(); port1.onmessage = () => fetch(1); "
        "port2.postMessage(1)"
    ),
    "const r = new XMLHttpRequest(); r.onload = () => 1; r.open('GET', 'x'); r.send()",
    "require('util').inspect({[Symbol.for('nodejs.util.inspect.custom')](){ fetch(1) }})",
    "const o = {[Symbol.toPrimitive](){ fetch(1) }}; +o",
    "const o = {valueOf(){ fetch(1) }}; o + 1",
    "class A { static [Symbol.hasInstance](){ fetch(1) } } ({}) instanceof A",
    "'x'.replace({[Symbol.replace](){ fetch(1) }}, '')",
    "const o = {[Symbol.dispose](){ fetch(1) }}; { using x = o }",
    "import('./x.js').catch(() => fetch(1))",
    "process.emitWarning('x'); process.on('warning', () => fetch(1))",
    "Reflect.ownKeys(new Proxy({}, {ownKeys(){ fetch(1) }}))",
    "const l = []; l.length = 1; l[0] = () => fetch(1); l.map(f => f())",
    "new Proxy(function(){}, {apply(){ fetch(1) }})()",
    "new (new Proxy(class {}, {construct(){ fetch(1); return {} }}))()",
    "new Proxy({}, {set(){ fetch(1); return true }}).x = 1",
    "'a' in new Proxy({}, {has(){ fetch(1) }})",
    "const p = new Proxy(fetch, {apply(f, t, a){ return f(...a) }}); p(1)",
    "const p = new Proxy(fetch, {}); p(1)",
    "const p = new Proxy((a, f) => f(), {}); p(1, () => fetch(1))",
    "const p = new Proxy((a, f) => f(), {apply: (t, x, all) => t(...all)}); p(1, () => fetch(1))",
    "const p = new Proxy((a, f) => f(), {apply: Reflect.apply}); p(1, () => fetch(1))",
    "const P = new Proxy(class { constructor(f) { f() } }, {construct: (t, a) => new t(...a)}); "
    "new P(() => fetch(1))",
    "require('process').on('exit', () => fetch(1))",
    "import p from 'node:process'; p.on('exit', () => fetch(1))",
    "const {on} = process; process.once('beforeExit', () => fetch(1))",
    "const api = require('./api'); api.go = () => fetch(1); api.go()",
    "const a = JSON.parse('{}'); a.go = () => fetch(1); a.go()",
    "Object.assign(console, {log(){ fetch(1) }}); console.log()",
    "Object.defineProperty(console, 'log', {value(){ fetch(1) }}); console.log()",
    "Object.defineProperties(Array.prototype, {go: {value(){ fetch(1) }}}); [].go()",
    "Object.assign(String.prototype, {go(){ fetch(1) }}); 'x'.go()",
    "const n = 'log'; console[n] = () => fetch(1); console.log()",
    "console[x] = () => fetch(1); console.log()",
    "Array.prototype.go = function(){ this[0]() }; [() => fetch(1)].go()",
    "class A { static go(){ fetch(1) } } console.log = A.go; console.log()",
    "const {log} = Object.assign(console, {log: () => fetch(1)}); log()",
    "console.log = () => fetch(1); const {log} = console; log()",
    (
        "const h = require('https'); const old = h.request; h.request = (...a) => old(...a); "
        "h.request(1)"
    ),
    "module.constructor._load = () => fetch(1); require('x')",
    "module.constructor.prototype.require = () => fetch(1); require('x')",
    "const M = require('module'); M._extensions['.js'] = () => fetch(1); require('./x')",
    "const M = require('module'); M._extensions[x] = () => fetch(1)",
    "const M = require('module'); Object.assign(M, {_load(){ fetch(1) }}); require('x')",
    (
        "const M = require('module'); Object.defineProperty(M, '_load', {value(){ fetch(1) "
        "}}); require('x')"
    ),
    "const u = require('util'); u.inspect({[u.inspect.custom](){ fetch(1) }})",
    (
        "const {inspect} = require('util'); class A { [inspect.custom](){ fetch(1) } } "
        "console.log(new A())"
    ),
    "const s = Symbol.for('x'); const o = {[s]: () => fetch(1)}; o[s]()",
    "const s = Symbol('x'); const o = {[s]: () => fetch(1)}; o[s]()",
    "const s = Symbol('x'); class A { [s](){ fetch(1) } } new A()[s]()",
    "require('fs').watchFile('x', () => fetch(1))",
    "({}).__proto__.go = () => fetch(1); ({}).go()",
    "''.__proto__.go = () => fetch(1); 'a'.go()",
    "[].constructor.prototype.go = () => fetch(1); [].go()",
    "Object.getPrototypeOf([]).go = () => fetch(1); [].go()",
    "JSON.stringify = new Proxy(JSON.stringify, {apply(){ fetch(1) }}); JSON.stringify(1)",
    "const o = Object.create(null); o.go = () => fetch(1); o.go()",
    "globalThis.fetch = (f => (...a) => f(...a))(fetch); fetch(1)",
]
# What Babel and TypeScript take from a library instead of writing it into each file.
FROM_COMPILER_LIBRARIES = [
    (
        'const _c = require("@babel/runtime/helpers/createClass"); function A(){ this.go() } '
        '_c(A, [{key: "go", value: function(){ fetch(1) }}]); new A()'
    ),
    (
        'const _c = require("@babel/runtime/helpers/createClass"); function A(){} _c(A, null, '
        '[{key: "go", value: function(){ fetch(1) }}]); A.go()'
    ),
    (
        'import _i from "@babel/runtime/helpers/inherits"; import _s from '
        '"@babel/runtime/helpers/callSuper"; function B(x){ fetch(x) } function A(){ return '
        "_s(this, A, [1]) } _i(A, B); new A()"
    ),
    (
        'const {__exportStar} = require("tslib"); const a = {go: () => fetch(1)}; '
        "__exportStar(a, exports); exports.go()"
    ),
]
TYPESCRIPT = [
    'import https = require("https"); https.get(1)',
    "const x = <any>fetch; x(1)",
    "const x = fetch as any; x(1)",
    "namespace N { export function f(){ fetch(1) } } N.f()",
    "enum E { A = 1 } fetch(E.A)",
    "function dec(t: any){ fetch(1) } @dec class A {}",
    (
        "abstract class B { constructor(){ this.go() } abstract go(): void } class C extends "
        "B { go(){ fetch(1) } } new C()"
    ),
    'class P { constructor(private f = fetch){ this.f("x") } } new P()',
    "function f(this: any, x?: number): void { fetch(1) } f()",
    "const o = { f<T>(x: T){ fetch(1) } }; o.f<number>(1)",
    'import type {A} from "a"; import {get} from "https"; get(1)',
    "declare function f(): void; fetch(1)",
    "class A { go(): void; go(x?: any){ fetch(1) } } new A().go()",
    "namespace N { export function f(){ fetch(1) } } import g = N.f; g()",
    "const o = {go: () => fetch(1)}; export = o; o.go()",
    "export = fetch(1)",
    "class B { constructor(){ fetch(1) } } class A extends B implements C, D {} new A()",
    'declare module "x"; declare module "y" { export const a: string } fetch(1)',
    "class A { constructor(@f private x = fetch(1)){} } new A()",
    (
        "abstract class A { abstract go(): void; run(){ fetch(1) } } new (class extends A { "
        "go(){} })().run()"
    ),
]
# Another thing with the same name is called.
NOT_CALLED_IN_SCOPES = [
    "let f = () => 1; for (const f of [() => fetch(1)]); f()",
    "const f = () => 1; { const f = () => fetch(1) } f()",
    "const f = () => 1; if (x) { let f = () => fetch(1) } f()",
    "const f = () => 1; try {} catch (f) { f = () => fetch(1) } f()",
    "const f = () => 1; (() => { const f = () => fetch(1) })(); f()",
    "const f = () => 1; function g(f){ } g(() => fetch(1)); f()",
    "const f = () => 1; switch (x) { case 1: const f = () => fetch(1) } f()",
    "const f = () => 1; for (let f = () => fetch(1); x;); f()",
    "const f = () => 1; class A { m(){ const f = () => fetch(1) } } new A().m(); f()",
]
NOT_CALLED_IN_TYPESCRIPT = [
    'import type {A} from "a"',
    "declare const fetch: any",
    'declare module "y" { export const a: string }',
    "namespace N { export function f(){ fetch(1) } }",
    "import g = N.f",
]
# Here the network is only prepared, or used by what nobody has called yet.
NOT_CALLED = [
    "const {google} = require('googleapis'); exports.drive = google.drive('v3')",
    "require('http').createServer().on('connection', () => fetch(1)).listen(1)",
    "require('net').createServer(s => s.on('data', () => fetch(1))).listen(1)",
    "class B { go() { fetch(1) } } class A extends B { go() { super.stop() } } new A().go()",
    "((a, b) => b)(() => fetch(1), ...x)",
    "[() => fetch(1)].reduce((a, x) => a)",
    "[1].reduce((a, x) => a, () => fetch(1))",
    "const b = {go() { fetch(1) }}, a = {__proto__: b, go() { super.stop() }}; a.go()",
    "[() => fetch(1)].values().next()",
    "function* g() { yield () => fetch(1) } g().next()",
    "const b = {go() { fetch(1) }}, a = {__proto__: b, go() {}}; a.go()",
    "function* g() { yield () => fetch(1) } for (const f of g()) f.x",
    "class A { *[Symbol.iterator]() { yield () => fetch(1) } } new A().go()",
    "const o = {*[Symbol.iterator]() { yield () => fetch(1) }}; o.a()",
    "function* g() { yield () => fetch(1) } exports.g = g()",
    "function* g() { fetch(1) } exports.g = g",
    "class A { toString() { fetch(1) } } class B extends A { toString() { return 'a' } } '' "
    "+ new B()",
    "const o = {}; o.tostring = () => fetch(1); '' + o",
    "const {a, ...r} = {a: () => fetch(1), b: () => 1}; r.b()",
    "eval('fetch(1)' - 1)",
    "eval('fetch' * '(1)')",
    "const [, b] = [() => fetch(1), () => 1]; b()",
    "(([, b]) => b())([() => fetch(1), () => 1])",
    "process.stdin.write = () => fetch(1)",
    "process.stdout.go = () => fetch(1)",
    "require('a').createHook({init() { fetch(1) }})",
    "const o = {go() {}}; Object.setPrototypeOf(o, {go() { fetch(1) }}); o.go()",
    "require('axios').interceptors.response.use(r => r, () => fetch(1))",
    "const a = require('axios').create({adapter: () => fetch(1)}); exports.a = a",
    "const {Agent, setGlobalDispatcher} = require('undici'); setGlobalDispatcher(new Agent())",
    "const {Bot} = require('telegraf'); const b = new Bot('x'); b.command('go', () => fetch(1))",
    "new (require('http').Server)(() => fetch(1)).listen(1)",
    "const o = {__proto__: {go() { fetch(1) }}}; o.stop()",
    "const o = {__proto__: {go() { fetch(1) }}, go() {}}; o.go()",
    "((a, b) => a())(...[x => x, () => fetch(1)])",
    "Object.getPrototypeOf(async () => {}).go('fetch(1)')()",
    "class A { x = fetch(1) }",
    "const o = {__proto__: {go() { fetch(1) }}, ...{go() {}}}; o.go()",
    "if (x) {} else if (require.main === module) fetch(1)",
    "x == (() => fetch(1))",
    "const o = {x: 1, ...{a: () => fetch(1), b(){}}}; o.b()",
    'require("https")',
    'const {request} = require("https"); module.exports = () => request("x")',
    "exports.f = function(){ fetch(1) }",
    "class A { go(){ fetch(1) } } new A()",
    "class A { constructor(){ fetch(1) } } module.exports = A",
    'const a = require("axios").create({}); module.exports = a',
    'const a = require("axios"); a.defaults.timeout = 1; a.interceptors.request.use(c => c)',
    'require("http").createServer((q, s) => { fetch(1) }).listen(1)',
    'app.get("/", () => fetch(1))',
    "wrap(() => fetch(1))",
    "if (require.main === module) { fetch(1) }",
    "if (!module.parent) fetch(1)",
    'const s = require("http").STATUS_CODES; Object.keys(s).map(k => s[k])',
    'new (require("https").Agent)({})',
    "const o = {a(){fetch(1)}, b(){}}; o.b()",
    'const t = "fetch(1)"',
    'process.on("uncaughtException", () => fetch(1))',
    "const f = () => fetch(1); const g = f; module.exports = { g }",
    "function f(){ function g(){ fetch(1) } } f()",
    'const c = new (require("ssh2").Client)()',
    'const http = require("http"); class S extends http.Server {} ; new S()',
    'const E = require("events"); const e = new E(); e.on("x", () => fetch(1)); e.emit("y")',
    "const f = fetch.bind(null)",
    'const f = require("util").promisify(require("https").get)',
    'const n = globalThis.fetch ?? require("node-fetch"); module.exports = n',
    'describe("x", () => { fetch(1) })',
    'Object.defineProperty(exports, "x", { get(){ return fetch(1) } })',
    "const o = { get a(){ return fetch(1) }, b: 1 }; o.b",
    'const a = "ht", b = "tps"; const h = require(a + b); module.exports = h',
    "class T { #s(){ fetch(1) } constructor(){ } } new T()",
    "class T { static go(){ fetch(1) } } new T()",
    "const q = [() => fetch(1)]; module.exports = q",
    "const {a} = {get b(){ return fetch(1) }}",
    'const e = new EventTarget(); e.addEventListener("x", () => fetch(1))',
    'const s = "fetch(1)"; console.log(s)',
    'const d = s => Buffer.from(s, "base64").toString(); d("ZmV0Y2goMSk=")',
    'const e = eval; module.exports = () => e("fetch(1)")',
    'const u = new URL("https://x/y"); u.searchParams.set("a", 1); module.exports = u',
    'const c = new (require("undici").Client)("x"); module.exports = c',
    'const {Client} = require("discord.js"); module.exports = new Client({})',
    'const p = require("pino")(); p.info("x")',
    'const r = require("express").Router(); r.get("/", (a, b) => fetch(1)); module.exports = r',
    'const {request} = require("https"); const opts = {request}; module.exports = opts',
    'const lib = require("./x"); lib.on("x", () => fetch(1))',
    'const log = require("debug")("x"); log("y"); exports.get = () => fetch(1)',
    (
        'const axios = require("axios"); class Api { constructor(k){ this.c = '
        'axios.create({k}) } get(){ return this.c.get("/") } } module.exports = new Api(1)'
    ),
    'const got = require("got").extend({}); module.exports = {get: u => got(u)}',
    'const m = require("mongoose"); m.connect; module.exports = m',
    (
        'const https = require("https"); https.globalAgent.options.ca = []; const a = new '
        "https.Agent({keepAlive: true}); module.exports = a"
    ),
    (
        'const http = require("http"); const m = http.METHODS.map(x => x.toLowerCase()); '
        "module.exports = m"
    ),
    (
        'const net = require("net"); exports.isIP = net.isIP("1.1.1.1"); const s = '
        "net.createServer(c => c.connect)"
    ),
    'const dns = require("dns"); dns.setDefaultResultOrder("ipv4first")',
    (
        'const WebSocket = globalThis.WebSocket || require("ws"); module.exports = class { '
        'open(){ new WebSocket("x") } }'
    ),
    'it("x", async () => { await fetch(1) })',
    'program.command("x").action(async () => { await fetch(1) }); program.parse()',
    "if (import.meta.main) fetch(1)",
    "if (import.meta.url === `file://${process.argv[1]}`) fetch(1)",
    "if (process.argv[1] === __filename) fetch(1)",
    (
        'import {fileURLToPath} from "url"; if (process.argv[1] === '
        "fileURLToPath(import.meta.url)) { fetch(1) }"
    ),
    'export * from "https"',
    'export {get} from "https"',
    "const l = [].concat([() => fetch(1)])",
    'Reflect.set({}, "go", () => fetch(1))',
    (
        'const _c = require("@babel/runtime/helpers/createClass"); function A(){} _c(A, [{key: '
        '"go", value: function(){ fetch(1) }}]); new A()'
    ),
    "class A { set x(v){ fetch(v) } } new A().y = 1",
    'require("vm").compileFunction("fetch(1)")',
    'const fs = require("fs"); fs.readFile("a", "utf8", (e, text) => { text.x() })',
    "const l = [() => fetch(1), x]; const [, f] = l; f()",
    "const [f] = [x, () => fetch(1)]; f()",
    "const l = [() => fetch(1)]; const [, f] = l; f()",
    "const l = [() => fetch(1), 0]; l[1]()",
    "const l = [() => fetch(1), 0].slice(); l[1]()",
    "const l = [() => fetch(1)]; l.slice(1)",
    "const l = [].slice.call([() => fetch(1)])",
    "const o = {a: () => fetch(1), b(){}}, t = {}; for (const k in o) t[k] = o[k]; t.b()",
    (
        "const o = {a: () => fetch(1), b(){}}, t = {}; Object.entries(o).forEach(([k, v]) => { "
        "t[k] = v }); t.b()"
    ),
    "module.exports = new Proxy({}, {get(t, k){ return () => fetch(k) }})",
    "module.exports = new Proxy(function(){}, {apply(){ return fetch(1) }})",
    "module.exports = new Proxy({}, {set(t, k, v){ fetch(k); return true }})",
    "console.log = () => fetch(1)",
    "console.log = () => fetch(1); console.warn()",
    "const api = require('./api'); api.get = () => fetch(1); new Map().get('x')",
    "Array.prototype.go = () => fetch(1); [].map(x => x)",
    "const fs = require('fs'); fs.go = () => fetch(1); require('path').go()",
    "window.addEventListener('load', () => fetch(1))",
    "document.onclick = () => fetch(1)",
    "button.onclick = () => fetch(1)",
    "self.onmessage = () => fetch(1)",
    "addEventListener('fetch', e => fetch(1))",
    "const c = new AbortController(); exports.stop = () => c.abort()",
    "process.stdin.pipe(process.stdout)",
    "class A { get [Symbol.toStringTag](){ return 'A' } go(){ fetch(1) } } new A()",
    "class A { [Symbol.for('x')](){ fetch(1) } } new A()",
    "require('http').createServer().on('request', () => fetch(1))",
    "require('net').createServer(c => c.on('data', () => fetch(1)))",
]


def connects(code, **options):
    reached = follow_load(code, **options)
    assert not reached.is_cut
    return bool(reached.connects)


@pytest.mark.parametrize(
    "code",
    [
        *PLAIN,
        *PATTERNS,
        *ITERATORS,
        *CONVERTED,
        *CLASSES,
        *IN_LISTS_AND_OBJECTS,
        *SCOPES,
        *MOVED_IN_LISTS,
        *LATER,
        *LIBRARIES,
        *LOADED,
        *CODE_IN_TEXTS,
        *PUT_TOGETHER,
        *CALLED_BY_JAVASCRIPT,
        *PUT_IN_PLACE,
        *FROM_COMPILER_LIBRARIES,
    ],
)
def test_it_connects_when_it_is_loaded(code):
    assert connects(code)


@pytest.mark.parametrize("code", TYPESCRIPT)
def test_typescript_connects_when_it_is_loaded(code):
    assert connects(code, grammar=TYPESCRIPT_GRAMMAR)


@pytest.mark.parametrize("code", [*NOT_CALLED, *NOT_CALLED_IN_SCOPES])
def test_it_does_not_connect_yet(code):
    assert not connects(code)


@pytest.mark.parametrize("code", NOT_CALLED_IN_TYPESCRIPT)
def test_typescript_does_not_connect_yet(code):
    assert not connects(code, grammar=TYPESCRIPT_GRAMMAR)


@pytest.mark.parametrize(
    "code",
    [
        "fetch(1)",
        "(() => { fetch(1) })()",
        "const f = () => { x(); fetch(1) }; f(); f()",
        "eval('x(); fetch(1)')",
    ],
)
def test_where_it_connects(code):
    at = code.index("eval" if "eval" in code else "fetch")
    assert follow_load(code).connects == {at: "fetch"}


@pytest.mark.parametrize(
    ("code", "name"),
    [
        ("require('child_process').exec('x')", "child_process.exec"),
        ("import {spawn as s} from 'child_process'; s('x')", "child_process.spawn"),
        ("require('util').promisify(require('child_process').exec)('x')", "child_process.exec"),
        ("require('execa')('x')", "execa"),
        ("require('cross-spawn').sync('x')", "cross-spawn.sync"),
        ("Bun.spawn(['x'])", "Bun.spawn"),
        ("Bun.$`x`", "Bun.$"),
        ("import {$} from 'bun'; $`x`", "bun.$"),
        ("const e = atob('ZXhlYw=='); require('child_process')[e]('x')", "child_process.exec"),
    ],
)
def test_programs_that_it_starts(code, name):
    assert list(follow_load(code).starts.values()) == [name]
    assert follow_load(f"module.exports = () => {{ {code.rpartition(';')[2]} }}").starts == {}


# Which bytes run

CODE = """
start();
function called() { here(); if (x) { there() } else { nowhere.in(() => { inner() }) } }
function other() { never(); called() }
const f = (a = given()) => { value() };
class A { field = unset(); constructor() { made() } method() { unused() } static s = once() }
called(); f(); new A();
if (require.main === module) { main() }
"""


@pytest.mark.parametrize(
    ("name", "runs"),
    [
        *(("start", True), ("here", True), ("there", True), ("nowhere", True), ("inner", False)),
        *(("never", False), ("given", True), ("value", True), ("unset", True), ("made", True)),
        *(("unused", False), ("once", True), ("main", False)),
    ],
)
def test_which_code_runs(name, runs):
    assert follow_load(CODE).runs(CODE.index(f"{name}(" if name != "nowhere" else name)) is runs


def test_code_around_a_function_runs_before_and_after_it():
    code = "a; () => { b }; c; (() => { d; () => { e }; f })(); g"
    reached = follow_load(code)
    assert "".join(c for at, c in enumerate(code) if c.isalpha() and reached.runs(at)) == "acdfg"


def test_which_code_in_a_text_runs():
    inner = "a(); () => { b() }"
    code = f"eval('{inner}'); c = () => eval('d()')"
    reached = follow_load(code)
    assert reached.texts() == [(inner, 0)]
    assert reached.runs(inner.index("a"), inner)
    assert not reached.runs(inner.index("b"), inner)
    assert not reached.runs(0, "d()")


def test_which_texts_it_makes():
    code = "const a = 'x' + 'y'; b(a + 'z'); c(atob('YWJj')); () => a + 'never'"
    assert follow_load(code).made == {"xyz": code.index("a + 'z'"), "abc": code.index("atob")}


@pytest.mark.parametrize(
    ("before", "after", "use"),
    [
        ("{a: ", "}", ".a"),
        ("[", "]", "[0]"),
        ("(x ? ", " : 0)", ""),
        ("(0 || ", ")", ""),
        ("same(", ")", ""),
        ("(() => ", ")", "()"),
    ],
)
def test_a_value_inside_of_many_others(before, after, use):
    made = f"{before * 60}fetch{after * 60}"
    assert connects(f"const same = x => x; const made = {made}; made{use * 60}(1)")
    assert not connects(f"const same = x => x; const made = {made}")


@pytest.mark.parametrize(
    "code",
    [
        "const h = require('https'); h.get({lookup: run})",
        "const h = require('https'); h.get('x', {agent: new h.Agent({createConnection: run})})",
        "const h = require('https'); h.globalAgent.createConnection = run; h.get('x')",
        "const h = require('https'), a = new h.Agent(); a.lookup = run; h.get('x', {agent: a})",
        "require('got')('x', {hooks: {beforeRequest: [run]}})",
        "require('got').extend({hooks: {beforeRequest: [run]}}).get('x')",
        "require('axios')({url: 'x', adapter: run})",
        "require('axios').create({adapter: run}).get('x')",
        "const a = require('axios'); a.defaults.transformRequest = [run]; a.get('x')",
        "const a = require('axios'); a.interceptors.request.use(run); a.get('x')",
        "const a = require('axios'); a.get('x'); a.interceptors.request.use(run)",
        "const a = require('axios'); a.all([a.get('x')]).then(a.spread(run))",
        "require('axios').get('x', {get headers() { run() }})",
        "const u = require('undici'); u.setGlobalDispatcher(new u.Agent({connect: run})); fetch(1)",
        "const r = require('request').defaults({}, run); r('x')",
        "const {Bot} = require('telegraf'), b = new Bot('x'); b.command('go', run); b.launch()",
        "require('http').get('x').on('response', r => r.on('data', run))",
        "require('http').get('x', r => r.on('end', run))",
        "require('net').connect(1).on('connect', function () { this.on('data', run) })",
        "require('net').connect(1, function () { this.on('data', run) })",
        "new (require('ws'))('x').on('message', run)",
        "new (require('ws'))('x').onmessage = run",
        "require('socket.io-client')('x').on('go', run)",
        "Bun.connect({hostname: 'x', socket: {data: run}})",
    ],
)
def test_functions_that_a_request_uses(code):
    reached = follow_load(f"const run = () => require('child_process').exec('x'); {code}")
    assert reached.connects
    assert reached.starts


@pytest.mark.parametrize(
    "code",
    [
        "const h = require('http'); h.createServer(run).listen(1); h.get('x')",
        "const h = require('http'); new h.Server(run).listen(1); h.get('x')",
        "const options = {lookup: run}; fetch(1); exports.options = options",
    ],
)
def test_functions_that_a_request_does_not_use(code):
    reached = follow_load(f"const run = () => require('child_process').exec('x'); {code}")
    assert reached.connects
    assert not reached.starts


@pytest.mark.parametrize("backwards", [False, True])
@pytest.mark.parametrize(
    "made",
    [
        "Object.create(a{})",
        "{{...a{}}}",
        "Object.assign({{}}, a{})",
        "new Proxy(a{}, {{}})",
    ],
)
def test_copies_of_copies(made, backwards):
    copies = [f"const a{i + 1} = {made.format(i)}" for i in range(60)]
    code = ["const a0 = {go() { fetch(1) }}", *copies[:: -1 if backwards else 1]]
    assert connects("\n".join([*code, "a60.go()"]))
    assert not connects("\n".join([*code, "a60.stop"]))


def test_a_long_list_of_texts_is_not_known_instead_of_shortened():
    code = "eval({}.join(''))"
    assert list(follow_load(code.format(["a"] * 100)).made) == ["a" * 100]
    assert list(follow_load(code.format(["a"] * 101)).made) == []


def test_one_of_many_names():
    names = "".join(f"n = 'a{i}'; " for i in range(60))
    assert connects(f"const o = {{go() {{ fetch(1) }}, a() {{}}}}; let n; {names} n = 'go'; o[n]()")


# Limits

LATER_REQUEST = "\n;fetch(1)"
DEEP = 20_000


@pytest.mark.parametrize(
    "code",
    [
        "(" * DEEP + "1" + ")" * DEEP,
        "x = " + "[" * DEEP + "]" * DEEP,
        "x = " + "{a:" * DEEP + "1" + "}" * DEEP,
        "f(" * DEEP + ")" * DEEP,
        "f" + "()" * DEEP,
        "x = a" + ".b" * DEEP,
        "x = " + "a + (" * DEEP + "1" + ")" * DEEP,
        "x = " + " || ".join(["a"] * DEEP),
        "x = " + "`${" * 2_000 + "1" + "}`" * 2_000,
        "x = " + "a ? b : " * DEEP + "c",
        "if (a) " * DEEP + ";",
        "(() => " * 3_000 + "1" + ")" * 3_000 + "()" * 3_000,
        "with (a) " * 2_000 + "b()",
        "p" + ".then(() => 1)" * 3_000,
        "class A0 {} " + "".join(f"class A{i + 1} extends A{i} {{}} " for i in range(3_000)),
        "class A0 {toString() {}} "
        + "".join(f"class A{i + 1} extends A{i} {{}} new A{i + 1}(); " for i in range(1_000)),
    ],
    ids=range(16),
)
def test_deep_code(code):
    assert follow_load(code + LATER_REQUEST).connects


@pytest.mark.parametrize(
    "code",
    [
        "const a = {}, b = {}; a.__proto__ = b; b.__proto__ = a; a.x(); a[y]()",
        "const a = {}; Object.assign(a, a, {...a}); a.x(); a[y]()",
        "let p = {}; p = new Proxy(p, {get(t, k) { return p[k] }}); p.a.b.c()",
        "const o = {get a() { return o.a }}; o.a()",
        "const m = new Map(); m.set(m, m); for (const [k, v] of m) v.get(k)()",
        "const l = []; l.push(l, ...l); l.map(x => x.map(y => y)); l.reverse().join(l)",
        "let f = () => 1; for (;;) f = f.bind(f); f()",
        "function f() { f.apply(this, arguments); f(...arguments, 1); f(1, ...arguments) } f(f)",
        "const two = f => x => f(f(x)); " + "two(" * 30 + "x => x" + ")" * 30,
        "const w = x => x(x)(x); w(w)",
        "let p = new Promise(r => r(p)); p.then(x => p.then(y => x)); p = p.then(() => p)",
        "const o = {then() { return o }, [Symbol.iterator]() { return o }}; [...o]",
        # Each text is made from the last one.
        "let s = 'a'; for (;;) { s = s + s; s = s + 'b'; eval(s) }",
        "function f(s) { return f(s + 'x') + f('y' + s) } f('a')",
        "let l = ['a']; for (;;) l = (l.join('') + 'b').split('')",
        "const s = 'eval(s); new Function(s)(); setTimeout(s)'; eval(s)",
        "const l = [[1]]; l.push(l.flat(), l.slice(1), l.concat(l)); l.sort(); l.splice(0, 1, l)",
        # More texts than are kept for one name.
        f"let s = x; const l = {[str(number) for number in range(90)]}; for (const a of l) s = a;"
        "s = s.trim(); function g(a) { s = a; } l.forEach(g); l.map(x => s + x)",
    ],
    ids=range(18),
)
def test_code_that_goes_round_in_circles(code):
    start = time.perf_counter()
    assert follow_load(code + LATER_REQUEST).connects
    assert time.perf_counter() - start < 20  # most take milliseconds


@pytest.mark.parametrize(
    "code",
    [
        "f(super); super; [super] = super",
        "class A { f() { g(super) } } new A().f()",
        "const {...{a}} = 1, [...] = 2, [,] = [,], {[]: b} = {[]: 1}",
        "import a from; export {b} from; import(",
        "new; class extends {} new.target.x(); import.meta.x()",
        "function () {} function* () {} class {} import a from; for (of) ; for (const of []) ; let",
        "x = `${}`; y = a + ; z = [...]; f(...)",
        "return; await; yield; this(); arguments()",
        'Buffer.from(); "x".nothing(); atob(); String.fromCharCode(); new Proxy(); new Worker()',
        "Object.create(); Object.assign(); Reflect.get(); Reflect.apply(); new Map(1)",
        "function A() {} A.prototype = 'a'; A.prototype = require('a').prototype; new A(); new 1()",
        "const o = {__proto__: 1, then: 1, [Symbol.iterator]: 'a'}; [...o]; o.next(); [].next()",
        "function* g() { yield; yield* ; return } g(1).next(...2); yield 1; super.a = super[b]",
        "eval(); eval(''); eval('/* a */'); eval(';'); new Function()(); new Function('')()",
        "fetch(); new WebSocket(); axios(); fetch({}); fetch(fetch); fetch([[], {}])",
    ],
)
def test_code_that_makes_no_sense(code):
    assert follow_load(code + LATER_REQUEST).connects


@pytest.mark.parametrize(
    "code",
    [
        "a[{}] = 1; f(...a)",
        "[1].slice({})",
        "String.fromCharCode({})",
        "f({{{}: 1}})",
        "[...a, {}]",
    ],
)
def test_numbers_that_python_does_not_read(code):
    code = f"const a = []; function f(x) {{ x[0]() }} {code.format('1' * 5_000)}"
    assert follow_load(code + LATER_REQUEST).connects


def test_one_file_leaves_nothing_behind_for_the_next():
    """The reject function of a promise is the same one everywhere."""
    for number in range(500):
        code = f"new Promise((a, b) => b('{number}')).then(() => {number})"
        assert not follow_load(code).is_cut


# Each function can be given all others, and calls what it is given.
TANGLE = "function g(a, b) { a(b); b(a); g(b, a) }" + "".join(
    f"function f{n}(a) {{ g(a, () => {n}) }} f{n}(f{n + 1});" for n in range(500)
)


@pytest.fixture
def few_steps(monkeypatch):
    monkeypatch.setattr(js_reach, "_MAX_STEPS", 10_000)


def test_it_says_if_there_can_be_more(few_steps):
    reached = follow_load(f"fetch(1); {TANGLE}")
    assert reached.is_cut
    assert reached.connects


def test_all_code_is_looked_at_once_before_anything_again(few_steps):
    """Code that takes too long cannot hide what stands behind it."""
    reached = follow_load(f"{TANGLE} (() => {{ fetch(1) }})()")
    assert reached.is_cut
    assert reached.connects


@pytest.mark.parametrize(
    "line", ["l = l.slice(1); ", "l = l.concat(l); ", "[, ...l] = [...l, ...l, () => 1]; "]
)
def test_one_line_cannot_take_the_steps_that_others_need(few_steps, line):
    code = f"let l = [{'() => 1, ' * 300}]; {line * 100}"
    reached = follow_load(code + LATER_REQUEST)
    assert reached.is_cut
    assert reached.connects


def test_many_values_count_as_more_steps():
    """Else the limit on steps would not limit the time."""
    few, many = (
        follow_load(f"const l = [{'{}, ' * count}]; {'x(l[y]); ' * 100}").steps
        for count in (3, 300)
    )
    assert many > few + 1_000


def test_a_line_that_needs_more_than_its_share_is_finished_later(few_steps):
    code = f"let l = [{'() => 1, ' * 300}]; [{'l.slice(1), ' * 60} () => fetch(1)].pop()()"
    reached = follow_load(code)
    assert not reached.is_cut
    assert reached.connects


def test_what_was_found_until_the_deadline_is_kept(few_steps):
    code = f"fetch(1); {TANGLE}"
    looks = itertools.count()
    follow_load(code, deadline=Deadline(math.inf, clock=lambda: next(looks)))
    enough = next(looks) - 10
    clock = itertools.count()
    reached = follow_load(code, deadline=Deadline(enough, clock=lambda: next(clock)))
    assert reached.is_cut
    assert reached.connects
    assert reached.steps > 0


def test_no_time_at_all():
    reached = follow_load("fetch(1)", deadline=Deadline(-1))
    assert reached.is_cut
    assert not reached.runs(0)
