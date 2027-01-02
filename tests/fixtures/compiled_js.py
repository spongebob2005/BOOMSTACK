"""What compilers and bundlers add to the code that they make, a little shortened.

Much of the code on npm went through one of them, so what runs in a file has to be found through
these functions.
"""

TYPESCRIPT = r"""
"use strict";
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k,
  k2) {
  if (k2 === undefined) k2 = k;
  var desc = Object.getOwnPropertyDescriptor(m, k);
  if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
   desc = { enumerable: true, get: function() { return m[k]; } };
  }
  Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
  if (k2 === undefined) k2 = k;
  o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o,
  v) {
  Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
  o["default"] = v;
});
var __importStar = (this && this.__importStar) || (function () {
  var ownKeys = function(o) {
    ownKeys = Object.getOwnPropertyNames || function (o) {
      var ar = [];
      for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) ar[ar.length] = k;
      return ar;
    };
    return ownKeys(o);
  };
  return function (mod) {
    if (mod && mod.__esModule) return mod;
    var result = {};
    if (mod != null) for (var k = ownKeys(mod), i = 0; i < k.length; i++) if (k[i] !==
    "default") __createBinding(result, mod, k[i]);
    __setModuleDefault(result, mod);
    return result;
  };
})();
var __awaiter = (this && this.__awaiter) || function (thisArg, _arguments, P, generator) {
  function adopt(value) { return value instanceof P ? value : new P(function (resolve) {
    resolve(value); }); }
  return new (P || (P = Promise))(function (resolve, reject) {
    function fulfilled(value) { try { step(generator.next(value)); } catch (e) { reject(e);
    } }
    function rejected(value) { try { step(generator["throw"](value)); } catch (e) {
    reject(e); } }
    function step(result) { result.done ? resolve(result.value) :
    adopt(result.value).then(fulfilled, rejected); }
    step((generator = generator.apply(thisArg, _arguments || [])).next());
  });
};
var __generator = (this && this.__generator) || function (thisArg, body) {
  var _ = { label: 0, sent: function() { if (t[0] & 1) throw t[1]; return t[1]; }, trys: [],
    ops: [] }, f, y, t, g = Object.create((typeof Iterator === "function" ? Iterator :
    Object).prototype);
  return g.next = verb(0), g["throw"] = verb(1), g["return"] = verb(2), typeof Symbol ===
    "function" && (g[Symbol.iterator] = function() { return this; }), g;
  function verb(n) { return function (v) { return step([n, v]); }; }
  function step(op) {
    if (f) throw new TypeError("Generator is already executing.");
    while (g && (g = 0, op[0] && (_ = 0)), _) try {
      if (f = 1, y && (t = op[0] & 2 ? y["return"] : op[0] ? y["throw"] || ((t =
      y["return"]) && t.call(y), 0) : y.next) && !(t = t.call(y, op[1])).done) return t;
      if (y = 0, t) op = [op[0] & 2, t.value];
      switch (op[0]) {
        case 0: case 1: t = op; break;
        case 4: _.label++; return { value: op[1], done: false };
        case 5: _.label++; y = op[1]; op = [0]; continue;
        case 7: op = _.ops.pop(); _.trys.pop(); continue;
        default:
          if (!(t = _.trys, t = t.length > 0 && t[t.length - 1]) && (op[0] === 6 || op[0]
          === 2)) { _ = 0; continue; }
          if (op[0] === 3 && (!t || (op[1] > t[0] && op[1] < t[3]))) { _.label = op[1];
          break; }
          if (op[0] === 6 && _.label < t[1]) { _.label = t[1]; t = op; break; }
          if (t && _.label < t[2]) { _.label = t[2]; _.ops.push(op); break; }
          if (t[2]) _.ops.pop();
          _.trys.pop(); continue;
      }
      op = body.call(thisArg, _);
    } catch (e) { op = [6, e]; y = 0; } finally { f = t = 0; }
    if (op[0] & 5) throw op[1]; return { value: op[0] ? op[1] : void 0, done: true };
  }
};
var __importDefault = (this && this.__importDefault) || function (mod) { return (mod &&
  mod.__esModule) ? mod : { "default": mod }; };
var __extends = (this && this.__extends) || (function () {
  var extendStatics = function (d, b) {
    extendStatics = Object.setPrototypeOf || ({ __proto__: [] } instanceof Array && function
    (d, b) { d.__proto__ = b; }) || function (d, b) { for (var p in b) if
    (Object.prototype.hasOwnProperty.call(b, p)) d[p] = b[p]; };
    return extendStatics(d, b);
  };
  return function (d, b) {
    if (typeof b !== "function" && b !== null) throw new TypeError("Class extends value " +
    String(b) + " is not a constructor or null");
    extendStatics(d, b);
    function __() { this.constructor = d; }
    d.prototype = b === null ? Object.create(b) : (__.prototype = b.prototype, new __());
  };
})();
Object.defineProperty(exports, "__esModule", { value: true });
"""

BABEL = r"""
"use strict";
function _typeof(o) { "@babel/helpers - typeof"; return _typeof = "function" == typeof
  Symbol ? function (o) { return typeof o; } : function (o) { return o; }, _typeof(o); }
function _defineProperties(e, r) { for (var t = 0; t < r.length; t++) { var o = r[t];
  o.enumerable = o.enumerable || !1, o.configurable = !0, "value" in o && (o.writable = !0),
    Object.defineProperty(e, _toPropertyKey(o.key), o); } }
function _createClass(e, r, t) { return r && _defineProperties(e.prototype, r), t &&
  _defineProperties(e, t), Object.defineProperty(e, "prototype", { writable: !1 }), e; }
function _toPropertyKey(t) { var i = _toPrimitive(t, "string"); return "symbol" ==
  _typeof(i) ? i : i + ""; }
function _toPrimitive(t, r) { if ("object" != _typeof(t) || !t) return t; var e =
  t[Symbol.toPrimitive]; if (void 0 !== e) { var i = e.call(t, r || "default"); if ("object"
    != _typeof(i)) return i; throw new TypeError("x"); } return ("string" === r ? String :
    Number)(t); }
function _classCallCheck(a, n) { if (!(a instanceof n)) throw new
  TypeError("Cannot call a class as a function"); }
function _callSuper(t, o, e) { return o = _getPrototypeOf(o), _possibleConstructorReturn(t,
  _isNativeReflectConstruct() ? Reflect.construct(o, e || [],
    _getPrototypeOf(t).constructor) : o.apply(t, e)); }
function _possibleConstructorReturn(t, e) { if (e && ("object" == _typeof(e) || "function"
  == typeof e)) return e; if (void 0 !== e) throw new TypeError("x");
    return _assertThisInitialized(t); }
function _assertThisInitialized(e) { if (void 0 === e) throw new ReferenceError("x");
  return e; }
function _isNativeReflectConstruct() { try { var t =
  !Boolean.prototype.valueOf.call(Reflect.construct(Boolean, [], function () {})); } catch
    (t) {} return (_isNativeReflectConstruct = function _isNativeReflectConstruct() {
    return !!t; })(); }
function _getPrototypeOf(t) { return _getPrototypeOf = Object.setPrototypeOf ?
  Object.getPrototypeOf.bind() : function (t) { return t.__proto__ ||
    Object.getPrototypeOf(t); }, _getPrototypeOf(t); }
function _inherits(t, e) { if ("function" != typeof e && null !== e) throw new
  TypeError("x"); t.prototype = Object.create(e && e.prototype, { constructor: { value: t,
    writable: !0, configurable: !0 } }), Object.defineProperty(t, "prototype", { writable:
    !1 }), e && _setPrototypeOf(t, e); }
function _setPrototypeOf(t, e) { return _setPrototypeOf = Object.setPrototypeOf ?
  Object.setPrototypeOf.bind() : function (t, e) { return t.__proto__ = e, t; },
    _setPrototypeOf(t, e); }
function _interopRequireDefault(e) { return e && e.__esModule ? e : { "default": e }; }
function _interopRequireWildcard(e, t) { if ("function" == typeof WeakMap) var r = new
  WeakMap(), n = new WeakMap(); return (_interopRequireWildcard = function
    _interopRequireWildcard(e, t) { if (!t && e && e.__esModule) return e; var o, i, f = {
    __proto__: null, "default": e }; if (null === e || "object" != _typeof(e) && "function"
    != typeof e) return f; if (o = t ? n : r) { if (o.has(e)) return o.get(e); o.set(e, f);
    } for (var _t in e) "default" !== _t && {}.hasOwnProperty.call(e, _t) && ((i = (o =
    Object.defineProperty) && Object.getOwnPropertyDescriptor(e, _t)) && (i.get || i.set) ?
    o(f, _t, i) : f[_t] = e[_t]); return f; })(e, t); }
function asyncGeneratorStep(n, t, e, r, o, a, c) { try { var i = n[a](c), u = i.value; }
  catch (n) { return void e(n); } i.done ? t(u) : Promise.resolve(u).then(r, o); }
function _asyncToGenerator(n) { return function () { var t = this, e = arguments; return new
  Promise(function (r, o) { var a = n.apply(t, e); function _next(n) { asyncGeneratorStep(a,
    r, o, _next, _throw, "next", n); } function _throw(n) { asyncGeneratorStep(a, r, o,
    _next, _throw, "throw", n); } _next(void 0); }); }; }
function _regeneratorRuntime() { "use strict"; _regeneratorRuntime = function () { return e;
  }; var t, e = {}, r = Object.prototype; function wrap(t, e, r, n) { var i = e &&
    e.prototype instanceof Generator ? e : Generator, a = Object.create(i.prototype), c =
    new Context(n || []); return o(a, "_invoke", { value: makeInvokeMethod(t, r, c) }), a; }
    function tryCatch(t, e, r) { try { return { type: "normal", arg: t.call(e, r) }; } catch
    (t) { return { type: "throw", arg: t }; } } e.wrap = wrap; function Generator() {}
    function makeInvokeMethod(e, r, n) { return function (i, a) { var s = tryCatch(e, r, n);
    return s; } } function Context(t) { this.tryEntries = []; } return e.mark = function (t)
    { return t; }, e; }
"""

ESBUILD = r"""
var __create = Object.create;
var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __getProtoOf = Object.getPrototypeOf;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __esm = (fn, res) => function __init() { return fn && (res = (0,
  fn[__getOwnPropNames(fn)[0]])(fn = 0)), res; };
var __commonJS = (cb, mod) => function __require() { return mod || (0,
  cb[__getOwnPropNames(cb)[0]])((mod = { exports: {} }).exports, mod), mod.exports; };
var __export = (target, all) => { for (var name in all) __defProp(target, name, { get:
  all[name], enumerable: true }); };
var __copyProps = (to, from, except, desc) => { if (from && typeof from === "object" ||
  typeof from === "function") { for (let key of __getOwnPropNames(from)) if
    (!__hasOwnProp.call(to, key) && key !== except) __defProp(to, key, { get: () =>
    from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable }); }
    return to; };
var __toESM = (mod, isNodeMode, target) => (target = mod != null ?
  __create(__getProtoOf(mod)) : {}, __copyProps(isNodeMode || !mod || !mod.__esModule ?
    __defProp(target, "default", { value: mod, enumerable: true }) : target, mod));
var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);
var __async = (__this, __arguments, generator) => { return new Promise((resolve, reject) =>
  { var fulfilled = (value) => { try { step(generator.next(value)); } catch (e) { reject(e);
    } }; var rejected = (value) => { try { step(generator.throw(value)); } catch (e) {
    reject(e); } }; var step = (x) => x.done ? resolve(x.value) :
    Promise.resolve(x.value).then(fulfilled, rejected); step((generator =
    generator.apply(__this, __arguments)).next()); }); };
"""

_WEBPACK = r"""
(() => { var __webpack_modules__ = ({ MODULES });
var __webpack_module_cache__ = {};
function __webpack_require__(moduleId) { var cachedModule =
  __webpack_module_cache__[moduleId]; if (cachedModule !== undefined) {
    return cachedModule.exports; } var module = __webpack_module_cache__[moduleId] = {
    exports: {} }; __webpack_modules__[moduleId].call(module.exports, module,
    module.exports, __webpack_require__); return module.exports; }
(() => { __webpack_require__.n = (module) => { var getter = module && module.__esModule ?
  () => (module['default']) : () => (module); __webpack_require__.d(getter, { a: getter });
    return getter; }; })();
(() => { __webpack_require__.d = (exports, definition) => { for(var key in definition) {
  if(__webpack_require__.o(definition, key) && !__webpack_require__.o(exports, key)) {
    Object.defineProperty(exports, key, { enumerable: true, get: definition[key] }); } } };
    })();
(() => { __webpack_require__.o = (obj, prop) => (Object.prototype.hasOwnProperty.call(obj,
  prop)) })();
(() => { __webpack_require__.r = (exports) => { Object.defineProperty(exports, '__esModule',
  { value: true }); }; })();
var __webpack_exports__ = __webpack_require__(FIRST); module.exports = __webpack_exports__;
  })();
"""

_BROWSERIFY = r"""
(function(){function r(e,n,t){function o(i,f){if(!n[i]){if(!e[i]){var c="function"==typeof
  require&&require;if(!f&&c)return c(i,!0);if(u)return u(i,!0);var a=new
    Error("Cannot find module '"+i+"'");throw a.code="MODULE_NOT_FOUND",a}var
    p=n[i]={exports:{}};e[i][0].call(p.exports,function(r){var
    n=e[i][1][r];return o(n||r)},p,p.exports,r,e,n,t)}return n[i].exports}for(var
    u="function"==typeof
    require&&require,i=0;i<t.length;i++)o(t[i]);return o}return r})()({MODULES},{},[FIRST]);
"""


def webpack(first: str, **modules: str) -> str:
    """A bundle that starts with the module ``first``. Each is the body of a function."""
    numbered = ",\n".join(
        f"'{name}': ((module, exports, __webpack_require__) => {{ {code} }})"
        for name, code in modules.items()
    )
    return _WEBPACK.replace("MODULES", numbered).replace("FIRST", repr(first))


def browserify(first: str, **modules: str) -> str:
    """The same by browserify, where each module has a table of those that it loads."""
    names = ",".join(f"'./{name}':'{name}'" for name in modules)
    numbered = ",\n".join(
        f"'{name}':[function(require,module,exports){{ {code} }},{{{names}}}]"
        for name, code in modules.items()
    )
    return _BROWSERIFY.replace("MODULES", numbered).replace("FIRST", repr(first))
