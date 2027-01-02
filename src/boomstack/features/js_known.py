"""What functions that are not in the code do: those of JavaScript, of Node, of Bun and of the usual
libraries.

``js_reach`` asks three things about a call of one: whether it talks to another computer, whether it
starts a program, and whether it calls the functions that it is given. Loading "https" or making a
client for some service does neither of the first two, which is the difference that matters here:
most libraries with a network do that much when they are loaded.

A function is known by the module it comes from and the names that lead to it there. "()" stands for
what a call or "new" gave, so ("net", ("Socket", "()", "connect")) is "new net.Socket().connect".
What needs no module is under "".
"""

from __future__ import annotations

from collections.abc import Mapping, Set

from .schema import NETWORK_MODULES

CALLED = "()"
SOME = "?"  # an attribute with a name that does not show
Names = tuple[str, ...]

# Besides those that a published feature is defined by.
MORE_NETWORK_MODULES = frozenset(
    {"needle", "superagent", "ky", "cross-fetch", "isomorphic-fetch", "node-fetch-native"}
    | {"ofetch", "phin", "bent", "wretch", "gaxios", "unirest", "urllib", "simple-get"}
    | {"follow-redirects", "request-promise", "request-promise-native", "make-fetch-happen"}
    | {"npm-registry-fetch", "socket.io-client", "mqtt", "ssh2", "ssh2-sftp-client"}
    | {"basic-ftp", "ftp", "octokit", "@octokit/core", "@octokit/rest", "@slack/web-api"}
    | {"telegraf", "node-telegram-bot-api", "discord.js", "googleapis"}
)
# What starts programs, for the caller or for others.
STARTING_MODULES = frozenset(
    {"child_process", "execa", "cross-spawn", "cross-spawn-promise", "shelljs", "zx", "cluster"}
    | {"tinyexec", "tinyspawn", "nano-spawn", "npm-run", "spawn-sync", "node-pty", "bun"}
    | {"foreground-child", "sudo-prompt"}
)

# In the modules of Node, only these connect to something. Much else is in them: servers, tables of
# status codes and settings.
_IN_HTTP = frozenset({"request", "get", "ClientRequest"})
_IN_DNS = frozenset(
    {"lookup", "lookupService", "reverse", "resolve", "resolve4", "resolve6", "resolveAny"}
    | {"resolveCaa", "resolveCname", "resolveMx", "resolveNaptr", "resolveNs", "resolvePtr"}
    | {"resolveSoa", "resolveSrv", "resolveTlsa", "resolveTxt"}
)
_CONNECTING: Mapping[str, Set[str]] = {
    **dict.fromkeys(("http", "https"), _IN_HTTP),
    "http2": frozenset({"connect"}),
    **dict.fromkeys(("net", "tls"), frozenset({"connect", "createConnection"})),
    "dgram": frozenset({"send", "connect"}),
    **dict.fromkeys(("dns", "dns/promises"), _IN_DNS),
}
# In libraries for the network it is the other way round: what is called there mostly sends
# something. These only prepare that, or look at what came back.
_PREPARING = frozenset(
    {"extend", "defaults", "use", "eject", "config", "configure", "agent", "jar"}
    | {"cookie", "source", "spread", "all", "mergeOptions", "mergeConfig", "plugin", "set"}
    | {"setDefaults", "getUri", "toFormData", "setGlobalDispatcher", "getGlobalDispatcher"}
    | {"createTransport", "command", "action", "hears", "help", "debug", "on", "once", "off"}
    | {"addListener", "removeListener", "removeAllListeners", "setMaxListeners", "addUrl"}
    | {"options", "then", "catch", "finally", "createServer", "Server"}
)
_HANDING_ON = frozenset({"all", "spread"})  # of these, "axios.spread(f)" gives what calls "f"
_CREATES = "create"  # "axios.create()" gives a client, and with a client it makes something there
# What texts, lists and objects have as well.
_ORDINARY = frozenset(
    {"toString", "valueOf", "hasOwnProperty", "bind", "split", "replace", "trim", "slice", "map"}
    | {"filter", "forEach", "reduce", "some", "every", "find", "includes", "indexOf", "startsWith"}
    | {"endsWith", "match", "test", "join", "push", "concat", "sort", "keys", "values", "entries"}
    | {"toLowerCase", "toUpperCase"}
)
# Classes that connect as soon as an object of them is made.
_CONNECTING_CLASSES = frozenset({"WebSocket", "EventSource"})
_CONNECTING_MODULES = frozenset({"ws"})
# The first call in these gives an object for one of many services.
_GIVING_CLIENTS = frozenset({"googleapis"})
# Classes that need no module, and call the handlers that an object of them has without a user.
_GOING_ON = _CONNECTING_CLASSES | {
    *("XMLHttpRequest", "AbortController", "AbortSignal", "Worker"),
    *("MessageChannel", "MessagePort", "BroadcastChannel"),
}
# What these give matters, unlike that of other functions that need no module.
_FOLLOWED_GLOBALS = _GOING_ON | {"Bun", "navigator", "EventTarget"}
_BUN_CONNECTS = frozenset({"connect", "fetch", "redis", "sql", "s3", "udpSocket"})

_STARTING: Mapping[str, Set[str]] = {
    "child_process": frozenset(
        {"exec", "execSync", "execFile", "execFileSync", "spawn", "spawnSync", "fork", SOME}
    ),
    "cluster": frozenset({"fork"}),
    "shelljs": frozenset({"exec"}),
}
_BUN_STARTS = frozenset({"spawn", "spawnSync", "$", "openInEditor"})

_USING_OPTIONS = frozenset(
    {"ReadableStream", "WritableStream", "TransformStream", "structuredClone"}
)

# Functions that call those they are given, or that run them a moment later.
TIMERS = frozenset(
    {"setTimeout", "setInterval", "setImmediate", "queueMicrotask", "requestIdleCallback"}
)
_CALLING = frozenset(
    {
        ("process", "nextTick"),
        ("Array", "fromAsync"),
        ("Object", "groupBy"),
        ("Map", "groupBy"),
        ("navigator", "locks", "request"),
    }
)
# Methods of lists and texts that do so, and those of promises.
LIST_CALLBACKS = frozenset(
    {"forEach", "map", "filter", "some", "every", "find", "findIndex", "findLast", "flatMap"}
    | {"findLastIndex", "reduce", "reduceRight", "sort", "toSorted", "replace", "replaceAll"}
)
PROMISE_CALLBACKS = frozenset({"then", "catch", "finally"})
CALLBACKS = LIST_CALLBACKS | PROMISE_CALLBACKS
# These only keep a function until something happens that does not have to. "fs.watchFile" is none
# of them: it calls the function at once if there is no such file.
LISTENING = frozenset(
    {"on", "once", "addListener", "prependListener", "prependOnceListener", "addEventListener"}
)
_KEEPING = LISTENING | frozenset(
    {"createServer", "createSecureServer", "createHook", "subscribe"}
    | {"setUncaughtExceptionCaptureCallback", "createContext", "register"}
    | {"inherits", "promisify", "callbackify", "deprecate"}
)
# JavaScript calls these by itself: to make a text of an object, to wait for it or to go through it.
CALLED_BY_ITSELF = frozenset(
    {"toString", "valueOf", "toJSON", "then", "Symbol.toPrimitive", "Symbol.iterator"}
    | {"Symbol.asyncIterator", "Symbol.dispose", "Symbol.asyncDispose", "Symbol.hasInstance"}
    | {"Symbol.match", "Symbol.matchAll", "Symbol.replace", "Symbol.search", "Symbol.split"}
    | {"Symbol.nodejs.util.inspect.custom"}
)
# The functions that a proxy has for being called, and for somebody who looks at what it is or has.
# Those for reading and setting one attribute are followed on their own.
PROXY_CALLS = ("apply", "construct")
PROXY_LOOKS = (
    *("has", "ownKeys", "getOwnPropertyDescriptor", "defineProperty", "deleteProperty"),
    *("getPrototypeOf", "setPrototypeOf", "isExtensible", "preventExtensions"),
)
# What a stream calls as soon as something reads it or writes to it.
STREAM_METHODS = ("read", "write", "writev", "transform", "flush", "final", "construct", "destroy")
# The modules of Node call all other functions that they are given, as in "readFile(name, done)".
_NODE_MODULES = frozenset(
    {"assert", "async_hooks", "child_process", "crypto", "dgram", "dns", "dns/promises", "fs"}
    | {
        "assert/strict",
        "fs/promises",
        "http",
        "http2",
        "https",
        "net",
        "os",
        "perf_hooks",
        "readline",
        "stream",
        "timers",
    }
    | {
        "stream/promises",
        "stream/web",
        "test",
        "timers/promises",
        "tls",
        "util",
        "vm",
        "worker_threads",
        "zlib",
    }
)
# What compilers take from a library instead of adding it to each file. Some of that runs the steps
# that they cut an "async" function into.
_COMPILER_MODULES = (
    "tslib",
    "regenerator-runtime",
    "@swc/helpers",
    "@babel/runtime",
    "@babel/runtime-corejs3",
)
RUNS_STEPS = frozenset({"__awaiter", "__generator", "__asyncGenerator", "wrap", "w"})

_OTHER_MODULES = frozenset({"", "events", "module"})
_DATA = frozenset({("", ("process", "env")), ("worker_threads", ("workerData",))})
# Nothing goes on with what the functions of these give, besides streams and watchers.
_GIVING_DATA = frozenset({"fs", "fs/promises", "os", "crypto", "zlib"})

# What happens by itself to something that reads, connects or runs. An error is among it, as code
# can ask for a file that is not there.
HAPPENING = frozenset(
    {"data", "end", "close", "finish", "response", "connect", "open", "ready", "readable", "line"}
    | {"secureConnect", "exit", "listening", "spawn", "socket", "session", "pipe", "result"}
    | {"message", "error"}
)
# Of these, a handler gets something that goes on, and no data.
HANDING_OVER = frozenset({"connect", "response", "socket", "session", "pipe"})
HAPPENING_TO_SERVERS = frozenset({"listening", "close", "error"})  # and not what others ask it
HAPPENING_TO_PROCESS = frozenset({"exit", "beforeExit", "warning"})
# Node uses these functions to load any other module, and code can put its own in their place.
_LOADING = frozenset(
    {"_load", "_resolveFilename", "_findPath", "_compile", "require", "load", "_extensions"}
)
_SERVERS = ("createServer", "createSecureServer", "Server", "WebSocketServer")


def connects(module: str, names: Names, *, is_new: bool) -> bool:
    """Whether calling this talks to another computer."""
    last = names[-1] if names else ""
    if not module:
        if names[:1] == ("Bun",):
            return last in _BUN_CONNECTS or (len(names) > 2 and names[1] in _BUN_CONNECTS)
        if "XMLHttpRequest" in names:
            return last == "send"
        return (
            (last == "fetch" and len(names) == 1)
            or last == "sendBeacon"
            or (is_new and last in _CONNECTING_CLASSES)
        )
    if (connecting := _CONNECTING.get(module)) is not None:
        return last in connecting or names == (SOME,)
    if module == "bun":
        return connects("", ("Bun", *names), is_new=is_new)
    if not _is_for_network(module):
        return False
    if is_new:
        return last in _CONNECTING_CLASSES or (module in _CONNECTING_MODULES and not names)
    if module in _GIVING_CLIENTS and CALLED not in names:
        return False
    if last == _CREATES:
        return CALLED in names
    return not (last in _PREPARING or last in _ORDINARY or last.startswith("is"))


def starts_program(module: str, names: Names) -> bool:
    last = names[-1] if names else ""
    if not module:
        return names[:1] == ("Bun",) and last in _BUN_STARTS
    if module == "bun":
        return last in _BUN_STARTS
    if (starting := _STARTING.get(module)) is not None:
        return last in starting
    return module in STARTING_MODULES and CALLED not in names


def calls_given(module: str, names: Names) -> bool:
    """Whether it calls the functions that it is given, now or a moment later."""
    last = names[-1] if names else ""
    if last in CALLBACKS:
        return True
    if not module:
        return (len(names) == 1 and (last in TIMERS or last == "FinalizationRegistry")) or (
            names in _CALLING or (len(names) == 2 and last == "from" and names[0].endswith("Array"))
        )
    if is_compiler_helper(module):
        return last in RUNS_STEPS
    if _is_for_network(module) and last in _PREPARING and last not in _HANDING_ON:
        return False
    return last not in _KEEPING and can_be_waited_for(module)


def is_kept_for_requests(module: str, names: Names) -> bool:
    """Whether what this is given is used with the requests that come later."""
    return _is_for_network(module) and not is_server(names)


def uses_options(module: str, names: Names) -> bool:
    """Whether it calls the functions in its options, as in "cpSync(a, b, {filter})"."""
    return module in ("fs", "fs/promises") or (
        module in ("", "stream/web") and names[:1] != () and names[0] in _USING_OPTIONS
    )


def _is_for_network(module: str) -> bool:
    return module in NETWORK_MODULES or module in MORE_NETWORK_MODULES


def is_compiler_helper(module: str) -> bool:
    return module.startswith(_COMPILER_MODULES)


def can_be_waited_for(module: str) -> bool:
    """Whether what is done with it goes on by itself, so that "on" gets what it waits for."""
    return module in _NODE_MODULES or _is_for_network(module) or module in STARTING_MODULES


def goes_on(names: Names) -> bool:
    """The same for a class that needs no module."""
    return names[:1] != () and names[0] in _GOING_ON


def is_called_there(module: str, names: Names, name: str) -> bool:
    """Whether Node itself calls a function that the code stores there as ``name``."""
    if module == "module" or names[:2] == ("module", "constructor"):
        return name in _LOADING or "_extensions" in names
    if module:
        return False
    if name.startswith("on") and goes_on(names):
        return True
    return (
        names[:2] == ("require", "extensions")
        or (names[:1] == ("Error",) and name == "prepareStackTrace")
        or (names in (("process", "stdout"), ("process", "stderr")) and name == "write")
    )


def is_followed(module: str) -> bool:
    """Whether the names of what is in it tell something."""
    return module in _OTHER_MODULES or is_compiler_helper(module) or can_be_waited_for(module)


def is_data(module: str, names: Names) -> bool:
    """Whether this only has values in it that no name tells anything about."""
    return (module, names) in _DATA


def is_result_followed(module: str, names: Names) -> bool:
    """Whether it matters what is done with what a call of this gave."""
    if module in _GIVING_DATA:
        last = names[-1] if names else ""
        return last.startswith(("create", "open", "watch")) or last[:1].isupper()
    return bool(module) or names[:1] != () and names[0] in _FOLLOWED_GLOBALS


def is_server(names: Names) -> bool:
    return any(name in _SERVERS for name in names)
