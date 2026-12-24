"""What the modules and functions of Python let code do.

A name covers everything below it: "subprocess" stands for ``subprocess.run`` as well. The longest
name that fits decides, so ``socket.gethostname`` asks about the machine although "socket" is for
the network.

``os`` itself is not listed, as nearly every program loads it; what counts is which of its functions
the code names. The same goes for ``platform``: asking whether it runs on Windows is how code picks
a path, asking for the name of the machine is not.
"""

from __future__ import annotations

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
}
CAPABILITIES: Mapping[str, Capability] = {
    name: capability for capability, names in _NAMES.items() for name in names
}
# The names above and every module on the way to one, such as "os" and "os.path". What else a
# variable may stand for makes no difference.
KNOWN = frozenset(
    ".".join(parts[: length + 1])
    for parts in (name.split(".") for name in CAPABILITIES)
    for length in range(len(parts))
)
# Modules of which only some functions are listed. Loading one is not reported, so a file that
# uses one without loading it, because it takes all names from another file, must not go unseen.
UNREPORTED_MODULES = frozenset(name for name in KNOWN - CAPABILITIES.keys() if "." not in name)
MAX_PARTS = max(name.count(".") + 1 for name in KNOWN)
_MAX_NORMALISED = 1000

# Modules that others load and so have as an attribute: ``shutil.os`` is os. Names that are common
# for other things, such as "platform", are left out.
_REACHED_THROUGH_OTHERS = frozenset(
    {"os", "posix", "nt", "subprocess", "_posixsubprocess", "ctypes", "socket", "urllib"}
)
# Folders in which packages keep copies of others: ``pip._vendor.requests`` is requests.
_VENDOR_FOLDERS = frozenset({"_vendor", "vendor", "vendored", "_vendored", "extern", "packages"})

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
}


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
    for at in range(1, len(parts)):
        if parts[at] in _REACHED_THROUGH_OTHERS or parts[at - 1] in _VENDOR_FOLDERS:
            yield list(parts[at : at + MAX_PARTS])


def members(module: str) -> Iterator[str]:
    """What ``from module import *`` can bring in of the known names, always in the same order."""
    prefix = f"{module}."
    for name in dict.fromkeys([*CAPABILITIES, *sorted(KNOWN)]):
        if name.startswith(prefix) and "." not in name[len(prefix) :]:
            yield name[len(prefix) :]
