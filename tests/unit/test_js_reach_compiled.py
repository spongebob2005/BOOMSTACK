"""What runs in the output of compilers and bundlers, where calls go through their helpers."""

import pytest

from boomstack.features.js_reach import follow_load
from tests.fixtures.compiled_js import BABEL, ESBUILD, TYPESCRIPT, browserify, webpack

# Two functions that are compiled like this; only the first one sends something.
TS_ASYNC = """
var https = __importStar(require('https'));
function f() { return __awaiter(this, void 0, void 0, function* () { yield https.get('x'); }); }
function g() { return __awaiter(this, void 0, void 0, function* () { yield 1; }); }
"""
TS_ES5 = """
var https = __importStar(require('https'));
function f() { return __awaiter(this, void 0, void 0, function () { var r;
  return __generator(this, function (_a) { switch (_a.label) {
    case 0: return [4, https.get('x')];
    case 1: r = _a.sent(); return [2]; } }); }); }
function g() { return __awaiter(this, void 0, void 0, function () {
  return __generator(this, function (_a) { return [2]; }); }); }
"""
TSLIB = """
const tslib_1 = require('tslib'); const https = tslib_1.__importStar(require('https'));
function f() { return tslib_1.__awaiter(this, void 0, void 0, function* () {
  yield https.get('x'); }); }
function g() { return tslib_1.__awaiter(this, void 0, void 0, function* () { yield 1; }); }
"""
BABEL_ASYNC = """
var h = _interopRequireDefault(require('https'));
function f() { return _f.apply(this, arguments); }
function _f() { _f = _asyncToGenerator(_regeneratorRuntime().mark(function _callee() {
  return _regeneratorRuntime().wrap(function _callee$(_context) {
    while (1) switch (_context.prev = _context.next) {
      case 0: _context.next = 2; return h.default.get('x');
      case 2: return _context.stop(); } }, _callee); })); return _f.apply(this, arguments); }
function g() { return _g.apply(this, arguments); }
function _g() { _g = _asyncToGenerator(_regeneratorRuntime().mark(function _callee2() {
  return _regeneratorRuntime().wrap(function _callee2$(_context) { return 1; }, _callee2); }));
  return _g.apply(this, arguments); }
"""
ESBUILD_ASYNC = """
function f() { return __async(this, null, function* () { yield fetch(1); }); }
function g() { return __async(this, null, function* () { yield 1; }); }
"""


@pytest.mark.parametrize(
    "code",
    [
        TYPESCRIPT + TS_ASYNC,
        TYPESCRIPT + TS_ES5,
        TSLIB,
        BABEL + BABEL_ASYNC,
        ESBUILD + ESBUILD_ASYNC,
    ],
    ids=["typescript", "typescript es5", "tslib", "babel", "esbuild"],
)
def test_async_functions(code):
    assert connects(code + "f();")
    assert not connects(code + "g(); exports.f = f;")


@pytest.mark.parametrize(
    "code",
    [
        TYPESCRIPT + "const https = __importStar(require('https'));",
        BABEL + "var https = _interopRequireWildcard(require('https'));",
        ESBUILD + "var https = __toESM(require('https'));",
        TYPESCRIPT + "const https = __importDefault(require('https')).default;",
        BABEL + "var https = _interopRequireDefault(require('https')).default;",
    ],
    ids=["typescript *", "babel *", "esbuild *", "typescript default", "babel default"],
)
def test_imported_modules(code):
    assert connects(code + "https.request('x');")
    assert not connects(
        code + "new https.Agent(); https.createServer(() => https.request('x')); https.globalAgent;"
    )


TS_CLASSES = """
var B = (function () { function B() { this.NAME(); }
  B.prototype.go = function () {}; B.prototype.no = function () {}; return B; }());
var A = (function (_super) { __extends(A, _super);
  function A() { return _super !== null && _super.apply(this, arguments) || this; }
  A.prototype.go = function () { fetch('x'); }; return A; }(B));
new A();
"""
BABEL_CLASSES = """
var B = _createClass(function B() { this.NAME(); }, [{key: 'no', value: function () {}}]);
var A = function (_B) {
  function A() { _classCallCheck(this, A); return _callSuper(this, A, arguments); }
  _inherits(A, _B);
  return _createClass(A, [{key: 'go', value: function go() { fetch('x') }}]); }(B);
new A();
"""


@pytest.mark.parametrize(
    "code", [TYPESCRIPT + TS_CLASSES, BABEL + BABEL_CLASSES], ids=["typescript", "babel"]
)
def test_classes(code):
    assert connects(code.replace("NAME", "go"))
    assert not connects(code.replace("NAME", "no"))


LIBRARY = (
    "const https = require('https'); exports.f = () => { https.get('x') }; exports.g = () => {};"
)
# As webpack does it for ES modules, where each name is given by a function.
WEBPACK_MODULE = """
__webpack_require__.r(exports);
__webpack_require__.d(exports, { f: () => (f), g: () => (g) });
var https = __webpack_require__('https'); var https_default = __webpack_require__.n(https);
function f() { https_default().get('x') } function g() {}
"""
ESBUILD_MODULES = (
    ESBUILD
    + "var require_a = __commonJS({ 'a.js'(exports, module) { "
    + LIBRARY
    + " } }); var require_b = __commonJS({ 'b.js'(exports, module) { exports.f = () => {}; } });"
    + "var a = __toESM(require_a()); var b = __toESM(require_b()); b.f();"
)


@pytest.mark.parametrize(
    "bundle",
    [
        webpack("b", a=LIBRARY, b="const a = __webpack_require__('a'); a.NAME();"),
        webpack(
            "b",
            a=WEBPACK_MODULE,
            https="module.exports = require('https');",
            b="var _a = __webpack_require__('a'); (0, _a.NAME)();",
        ),
        browserify("b", a=LIBRARY, b="const a = require('./a'); a.NAME();"),
        ESBUILD_MODULES + "a.NAME();",
    ],
    ids=["webpack", "webpack with ES modules", "browserify", "esbuild"],
)
def test_bundled_modules(bundle):
    assert connects(bundle.replace("NAME", "f"))
    assert not connects(bundle.replace("NAME", "g"))


@pytest.mark.parametrize("bundler", [webpack, browserify])
def test_a_bundled_module_that_nothing_loads(bundler):
    assert not connects(bundler("a", a="module.exports = 1;", b="fetch(1);"))
    assert connects(bundler("b", a="module.exports = 1;", b="fetch(1);"))


def test_modules_that_esbuild_starts_when_they_are_needed():
    code = (
        ESBUILD
        + "var init_a = __esm({ 'a.js'() { fetch(1); } }); var init_b = __esm({ 'b.js'() {} });"
    )
    assert connects(code + "init_a();")
    assert not connects(code + "init_b();")


def test_what_esbuild_exports():
    code = (
        ESBUILD
        + "var https = __toESM(require('https')); var src_exports = {};"
        + "__export(src_exports, { f: () => f, g: () => g });"
        + "module.exports = __toCommonJS(src_exports);"
        + "function f() { https.request('x') } function g() {}"
    )
    assert connects(code + "module.exports.f();")
    assert not connects(code + "module.exports.g();")


def test_a_module_for_every_loader():
    code = """(function (global, factory) {
      typeof exports === 'object' && typeof module !== 'undefined'
        ? factory(exports, require('https'))
        : typeof define === 'function' && define.amd ? define(['exports', 'https'], factory)
        : (global = typeof globalThis !== 'undefined' ? globalThis : global || self,
          factory(global.x = {}, global.https));
    })(this, (function (exports, https) { 'use strict'; CODE }));"""
    assert connects(code.replace("CODE", "https.get('x');"))
    assert not connects(code.replace("CODE", "exports.f = () => https.get('x');"))


def connects(code):
    reached = follow_load(code)
    assert not reached.is_cut
    return bool(reached.connects)
