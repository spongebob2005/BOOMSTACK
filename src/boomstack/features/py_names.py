"""What the modules and functions of Python let code do.

A name covers everything below it: "subprocess" stands for ``subprocess.run`` as well. The longest
name that fits decides, so ``socket.gethostname`` asks about the machine although "socket" is for
the network.

``os`` itself is not listed, as nearly every program loads it; what counts is which of its functions
the code names. The same goes for ``platform``: asking whether it runs on Windows is how code picks
a path, asking for the name of the machine is not.

Three kinds of functions take what they do from a string: those that run it as code, those that load
the module it names, and those that look the name up in an object. Which string they are given
decides what a call means (``py_lookups``), so loading one of them is not reported.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterator, Mapping, Sequence

from .schema import Capability


def _below(module: str, names: str) -> list[str]:
    return [f"{module}.{name}" for name in names.split()]


_PROCESS_FUNCTIONS = (
    "system popen popen2 popen3 popen4 startfile forkpty posix_spawn posix_spawnp "
    "execl execle execlp execlpe execv execve execvp execvpe "
    "spawnl spawnle spawnlp spawnlpe spawnv spawnve spawnvp spawnvpe"
)
# "posix" and "nt" are the modules that os takes its functions from.
_OS_MODULES = ("os", "posix", "nt")

# Functions that run text as code: the positions and the names of the parameters that take it.
CODE_RUNNERS: Mapping[str, tuple[int | str, ...]] = {
    # "compile" only makes a code object, but there are many ways to run one.
    **dict.fromkeys(("builtins.exec", "builtins.eval", "builtins.compile"), (0, "source")),
    **dict.fromkeys(("timeit.timeit", "timeit.repeat", "timeit.Timer"), (0, 1, "stmt", "setup")),
    **dict.fromkeys(("cProfile.run", "cProfile.runctx", "profile.run", "profile.runctx"), (0,)),
    **dict.fromkeys(("pdb.run", "pdb.runeval", "pdb.runctx"), (0,)),
    "typing.ForwardRef": (0, "arg"),  # a type written as text, which is evaluated later
}
# Functions that load the module a string names.
IMPORTERS: Mapping[str, tuple[int | str, ...]] = {
    "builtins.__import__": (0, "name"),
    **dict.fromkeys(
        (
            "importlib.import_module",
            "importlib.__import__",
            "importlib._bootstrap._gcd_import",
            "importlib._bootstrap.__import__",
        ),
        (0, "name"),
    ),
    "pkgutil.resolve_name": (0, "name"),
    **dict.fromkeys(("pydoc.locate", "pydoc.safeimport"), (0, "path")),
    "importlib.metadata.EntryPoint": (1, "value"),
    "pkg_resources.EntryPoint.parse": (0, "src"),
}
# Functions that look up a name in an object: the positions of the object, if it is given, and of
# the name. In a dictionary, a name can also be nothing but a key.
GETTERS: Mapping[str, tuple[int | None, int]] = {
    "builtins.getattr": (0, 1),
    "inspect.getattr_static": (0, 1),
    "operator.attrgetter": (None, 0),
    "operator.methodcaller": (None, 0),
    "string.Formatter.get_field": (None, 0),  # "0.system" is an attribute of the first argument
}
KEY_GETTERS: Mapping[str, tuple[int | None, int]] = {
    "operator.itemgetter": (None, 0),
    "operator.getitem": (0, 1),
}

_NAMES: Mapping[Capability, Sequence[str]] = {
    Capability.PROCESS: [
        *(name for module in _OS_MODULES for name in _below(module, _PROCESS_FUNCTIONS)),
        *("subprocess", "_posixsubprocess", "_winapi.CreateProcess", "pty", "webbrowser"),
        *_below("asyncio", "subprocess create_subprocess_exec create_subprocess_shell"),
        *("distutils.spawn.spawn", "setuptools._distutils.spawn.spawn"),
        *("commands", "popen2"),  # Python 2
        # They call any function of any system library, such as system() in the C library.
        *("ctypes", "_ctypes", "cffi", "_cffi_backend"),
        *("pexpect", "sh", "plumbum", "psutil.Popen"),
        *_below("pip", "main _internal.main _internal.cli.main"),
        *("test.support.script_helper", "uuid._get_command_stdout"),
        # They pass text to a shell, or to a language that can start programs.
        *("pipes.Template", "mailcap.findmatch"),
        *("tkinter.Tcl", "Tkinter.Tcl", "_tkinter.create"),
        *("win32api.WinExec", "win32api.ShellExecute", "win32process.CreateProcess"),
        *("win32com.client", "comtypes.client", "wmi", "invoke.run", "fabric"),
    ],
    Capability.NETWORK: [
        *("socket", "socket.socket", "socket.create_connection", "_socket"),
        *("ssl", "_ssl", "socketserver"),
        *("http.client", "http.server", "urllib.request", "urllib.robotparser", "xmlrpc"),
        *("ftplib", "smtplib", "poplib", "imaplib", "nntplib", "telnetlib"),
        *("httplib", "urllib2", "xmlrpclib", "SocketServer"),  # Python 2
        *_below("urllib", "urlopen urlretrieve URLopener FancyURLopener"),  # Python 2
        *_below("asyncio", "open_connection start_server"),
        *_below("logging.handlers", "SocketHandler DatagramHandler HTTPHandler SMTPHandler"),
        "multiprocessing.connection",
        *("requests", "urllib3", "httpx", "aiohttp", "httplib2", "pycurl", "curl_cffi", "niquests"),
        *("websocket", "websockets", "paramiko", "dns", "tornado.httpclient"),
        *("asyncssh", "pysftp", "aiosmtplib", "yagmail", "requests_toolbelt", "treq", "scapy"),
        *("telebot", "telegram", "discord", "slack_sdk", "boto3", "botocore", "socketio"),
    ],
    Capability.ENVIRONMENT: [
        *(name for module in _OS_MODULES for name in _below(module, "environ environb")),
        *_below("os", "getenv getenvb path.expandvars"),
        *_below("posixpath", "expandvars"),
        *_below("ntpath", "expandvars"),
    ],
    Capability.SYSTEM_INFO: [
        *(name for module in _OS_MODULES for name in _below(module, "uname getlogin")),
        *_below("platform", "node uname platform version release processor"),
        *("getpass.getuser", "uuid.getnode", "pwd"),
        *_below("socket", "gethostname getfqdn gethostbyname gethostbyname_ex"),
    ],
    Capability.FILE_SYSTEM: [
        *_below("os", "open remove unlink rename replace renames rmdir removedirs mkdir makedirs"),
        *_below("os", "listdir scandir walk chmod symlink link truncate"),
        *("shutil", "pathlib", "tempfile", "glob", "fileinput", "io.open", "codecs.open"),
        "builtins.open",
    ],
    Capability.CRYPTO: [
        *("zlib", "gzip", "bz2", "lzma", "zipfile", "tarfile", "compression", "zstandard"),
        *("cryptography", "Crypto", "Cryptodome", "nacl", "pyaes", "pyDes", "rsa"),
    ],
    Capability.DYNAMIC_CODE: [
        *CODE_RUNNERS,
        "builtins.execfile",  # Python 2
        *_below("types", "FunctionType LambdaType CodeType"),
        *_below("marshal", "load loads"),
        # A pickle names the functions to call, also os.system.
        *(
            name
            for module in ("pickle", "_pickle", "cPickle", "dill", "cloudpickle")
            for name in _below(module, "load loads Unpickler")
        ),
        *("shelve.open", "joblib.load", "jsonpickle.decode", "pandas.read_pickle"),
        *_below("yaml", "unsafe_load unsafe_load_all UnsafeLoader"),
        # They run a file, whatever its name says it is.
        *("runpy", "zipimport", "distutils.core.run_setup", "setuptools.sandbox.run_setup"),
        *_below("importlib.util", "spec_from_file_location spec_from_loader"),
        *_below("importlib.machinery", "SourceFileLoader SourcelessFileLoader ExtensionFileLoader"),
        "importlib._bootstrap_external",
        *_below("importlib.abc.Loader", "load_module exec_module"),
        "pydoc.importfile",
        *_below("imp", "load_source load_compiled load_dynamic load_module"),
        *_below("code", "interact InteractiveInterpreter InteractiveConsole"),
        *("trace.Trace", "bdb.Bdb", "pdb.Pdb", "idlelib"),
        *_below("doctest", "testfile run_docstring_examples DocTestRunner DocTestParser"),
        *_below("doctest", "debug_script debug_src"),
        *_below("logging.config", "fileConfig listen"),  # their settings can hold expressions
        *("_testcapi", "_interpreters", "_xxsubinterpreters", "concurrent.interpreters"),
        # They make Python run the files that it runs at the start, from another folder.
        *_below("site", "addsitedir addpackage execsitecustomize execusercustomize"),
        *("pytransform", "sourcedefender"),  # they decrypt the code of a package and run it
    ],
    Capability.DYNAMIC_NAME: [
        *IMPORTERS,
        *GETTERS,
        # Everything these modules have, by name. Reading one key of it is not reported.
        *(f"{module}.__dict__" for module in (*_OS_MODULES, "builtins")),
        # From here, code gets at any class or object of the program without naming it.
        *("builtins.object.__subclasses__", "builtins.type.__subclasses__"),
        *_below("gc", "get_objects get_referrers get_referents"),
        "sys.breakpointhook",
        # They decide what an import gives.
        *("sys.meta_path", "sys.path_hooks"),
    ],
}
CAPABILITIES: Mapping[str, Capability] = {
    name: capability for capability, names in _NAMES.items() for name in names
}
# Methods that do the same in the object they belong to.
KEY_METHODS = frozenset({"get", "pop", "setdefault", "__getitem__"})
ATTRIBUTE_METHODS = frozenset({"__getattribute__", "__getattr__"})
# The other way round: they give a value to a name that is a string. The last two arguments are the
# name and the value.
SETTERS = frozenset({"builtins.setattr", "operator.setitem"})
SETTER_METHODS = frozenset({"__setattr__", "__setitem__", "setdefault"})
# Methods that give values to many names at once.
UPDATE_METHODS = frozenset({"update", "__ior__"})
# Functions that make a string out of others. They do no harm, but can hide a name.
STRING_MAKERS = frozenset(
    [
        *_below("base64", "b64decode standard_b64decode urlsafe_b64decode decodebytes"),
        *_below("base64", "decodestring b32decode b16decode b85decode a85decode"),
        *_below("binascii", "unhexlify a2b_hex a2b_base64"),
        *("zlib.decompress", "gzip.decompress", "bz2.decompress", "lzma.decompress"),
        *("codecs.decode", "textwrap.dedent", "ast.parse", "codeop.compile_command"),
        *_below("builtins", "chr unichr str bytes bytearray reversed map list tuple compile"),
        *_below("builtins", "bytes.fromhex bytearray.fromhex"),
    ]
)
# Functions that give back what they are given, or something in it.
VIEWS = frozenset(
    {
        *_below("builtins", "vars dict list tuple set iter next reversed sorted filter min max"),
        "inspect.getmembers",
    }
)
# The names above and every module on the way to one, such as "os" and "os.path". What else a
# variable may stand for makes no difference.
KNOWN = frozenset(
    ".".join(parts[: length + 1])
    for parts in (
        name.split(".")
        for name in (
            *CAPABILITIES,
            *KEY_GETTERS,
            *STRING_MAKERS,
            *VIEWS,
            *SETTERS,
            *("builtins.globals", "builtins.locals", "sys.modules"),
        )
    )
    for length in range(len(parts))
)
# Naming one of these is ordinary, for example as the type of a parameter.
ONLY_IF_CALLED = frozenset(
    {
        "builtins.open",
        *_below("types", "FunctionType LambdaType CodeType"),
        *_below("doctest", "DocTestRunner DocTestParser"),
        *("typing.ForwardRef", "importlib.metadata.EntryPoint"),
    }
)
# Their names stand for them everywhere, without an import.
BUILTINS: Mapping[str, str] = {
    name.removeprefix("builtins."): name for name in KNOWN if name.startswith("builtins.")
} | {"__builtins__": "builtins", "__builtin__": "builtins"}
# Modules of which only some functions are listed. Loading one is not reported, so a file that
# uses one without loading it, because it takes all names from another file, must not go unseen.
# Left out are some that are also common names for a variable.
UNREPORTED_MODULES = frozenset(name for name in KNOWN - CAPABILITIES.keys() if "." not in name) - {
    "code",
    "invoke",
    "profile",
    "site",
    "test",
    "trace",
    "types",
}
MAX_PARTS = max(name.count(".") + 1 for name in KNOWN)
# What ``from requests import *`` brings in, besides the names that are listed or tell on their own.
_OF_REQUESTS = ("get", "post", "put", "patch", "delete", "head", "options", "request")
COMMON_PARTS: Mapping[str, Sequence[str]] = {
    "subprocess": ("run", "call"),
    "requests": (*_OF_REQUESTS, "Session", "session"),
    "httpx": (*_OF_REQUESTS, "stream", "Client", "AsyncClient"),
}
# What code can take from a module for the network or for programs without reaching anybody: errors,
# constants, helpers and classes for values. Nothing that opens a connection or starts a program is
# here, nor anything that can give one that does.
_VALUES = (
    "error timeout gaierror herror has_ipv6 inet_aton inet_ntoa inet_pton inet_ntop "
    "htons htonl ntohs ntohl AddressFamily SocketKind "
    "SSLContext SSLObject MemoryBIO TLSVersion VerifyMode VerifyFlags Purpose "
    "create_default_context match_hostname get_default_verify_paths "
    "Request PreparedRequest Response BaseAdapter HTTPResponse BaseHTTPResponse "
    "HTTPMessage HTTPHeaderDict RequestField Timeout ClientTimeout Retry "
    "exceptions codes responses parse_url make_headers disable_warnings util "
    "getproxies proxy_bypass parse_http_list "
    "SSHConfig PKey RSAKey ECDSAKey Ed25519Key AutoAddPolicy "
    "PIPE STDOUT DEVNULL TimeoutExpired CompletedProcess list2cmdline STARTUPINFO "
    "Structure Union POINTER byref sizeof addressof create_string_buffer "
    "__version__ __doc__ __name__ __file__ __module__"
)
# Of these, the ones that only take a text apart or put one together. What they give is not from
# the network, although a library for the network has them.
TEXT_HELPERS = frozenset(
    {"url2pathname", "pathname2url", "quote", "unquote", "urlencode", "urlparse", "urljoin"}
    | {"urlsplit", "compat_shell_split"}
)
_REACHES_NOBODY = frozenset(_VALUES.split()) | TEXT_HELPERS
_REACHES_NOBODY_RE = re.compile(
    r"\w+(?:Error|Exception|Warning)|c_[a-z0-9_]+"
    # AF_INET is a constant, and SMTP_SSL a class for connections.
    r"|(?!(?:SMTP|FTP|IMAP4|POP3|NNTP)_)[A-Z][A-Z0-9]*+_[A-Z0-9_]+",
    re.ASCII,
)
_MAX_NORMALISED = 1000

# Modules that others load and so have as an attribute: ``shutil.os`` is os. Names that are common
# for other things, such as "platform", are left out.
_REACHED_THROUGH_OTHERS = frozenset(
    {"os", "posix", "nt", "subprocess", "_posixsubprocess", "ctypes", "socket", "urllib"}
    | {"sys", "importlib", "builtins", "base64", "zlib", "marshal", "runpy", "pickle", "cPickle"}
)
# Folders in which packages keep copies of others: ``pip._vendor.requests`` is requests.
_VENDOR_FOLDERS = frozenset({"_vendor", "vendor", "vendored", "_vendored", "extern", "packages"})
# Only at one of these does a dotted name have more than one spelling.
LEADS_ELSEWHERE = _REACHED_THROUGH_OTHERS | _VENDOR_FOLDERS

# Hardly anything but these functions is called this, so they count on any object. They show
# where a module comes from another file of the package under a new name.
TELLING: Mapping[str, str] = {
    **{name: f"os.{name}" for name in _PROCESS_FUNCTIONS.split() if name != "system"},
    **{name: f"os.{name}" for name in ("getenv", "getenvb", "environb", "getlogin")},
    **{
        name: "subprocess"
        for name in ("Popen", "check_call", "check_output", "getoutput", "getstatusoutput")
    },
    **dict.fromkeys(
        (
            "create_subprocess_exec",
            "create_subprocess_shell",
            "subprocess_exec",
            "subprocess_shell",
        ),
        "asyncio.subprocess",
    ),
    **dict.fromkeys(("urlopen", "urlretrieve"), "urllib.request"),
    **dict.fromkeys(("create_connection", "create_datagram_endpoint"), "socket"),
    **{name: f"importlib.abc.Loader.{name}" for name in ("load_module", "exec_module")},
    "exec_": "builtins.exec",
    "__import__": "builtins.__import__",
    "import_module": "importlib.import_module",
    "import_string": "importlib.import_module",
    "resolve_name": "pkgutil.resolve_name",
    "get_field": "string.Formatter.get_field",
    "_gcd_import": "importlib._bootstrap._gcd_import",
    # The start of a file that PyArmor has encrypted.
    **dict.fromkeys(("__pyarmor__", "pyarmor_runtime", "__armor_enter__"), "pytransform"),
}

_HARMLESS = {*VIEWS, *STRING_MAKERS}
# A word that code normally just writes. Put together from pieces or decoded, it is being hidden.
TELLING_WORDS = frozenset(
    word.lower()
    for name in KNOWN
    for word in name.split(".")
    if len(word) > 1
    and word not in ("main", "run", "site", "string", "Template")
    and f"builtins.{word}" not in _HARMLESS
)


def plain_name(written: str) -> str:
    """The name Python takes an identifier for, whatever alphabet or font its letters are from."""
    if written.isascii():
        return written
    # Reordering accents takes quadratic time, minutes for a name of a megabyte, so a long name is
    # done in pieces. The result can only differ where a piece ends between a letter and its accent.
    pieces = range(0, len(written), _MAX_NORMALISED)
    return "".join(
        unicodedata.normalize("NFKC", written[at : at + _MAX_NORMALISED]) for at in pieces
    )


def known_name(parts: Sequence[str]) -> str | None:
    """The longest name in ``CAPABILITIES`` that covers the dotted name."""
    for length in range(min(len(parts), MAX_PARTS), 0, -1):
        name = ".".join(parts[:length])
        if name in CAPABILITIES:
            return name
    return None


def spellings(parts: Sequence[str]) -> Iterator[list[str]]:
    """First the name as given, then what it leads to, each cut to the length that matters."""
    yield list(parts[:MAX_PARTS])
    if LEADS_ELSEWHERE.isdisjoint(parts):
        return
    for at in range(1, len(parts)):
        if parts[at] in _REACHED_THROUGH_OTHERS or parts[at - 1] in _VENDOR_FOLDERS:
            yield list(parts[at : at + MAX_PARTS])


def reaches_nobody(name: str) -> bool:
    """Whether a part of a module is only an error, a constant or a value."""
    return name in _REACHES_NOBODY or _REACHES_NOBODY_RE.fullmatch(name) is not None


def members(module: str) -> Iterator[str]:
    """What ``from module import *`` can bring in of the known names, always in the same order."""
    prefix = f"{module}."
    for name in dict.fromkeys([*CAPABILITIES, *sorted(KNOWN)]):
        member = name.removeprefix(prefix)
        if member != name and "." not in member and not member.startswith("_"):
            yield member
