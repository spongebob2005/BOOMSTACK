"""The feature schema, and the observations features are built from.

Feature keys follow the 22 behaviour features of MalPacDetector (Wang et al., "MalPacDetector: An
LLM-Based Malicious NPM Package Detector", IEEE TIFS 20, 2025, Table III) verbatim, including the
original spelling of ``containSuspicousString``, so results can be compared with the paper. The
definitions are re-implemented here from the paper's descriptions. Keys BoomStack adds are listed
separately.

The schema is a draft: it is frozen only when a trained model depends on it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum

FEATURE_SCHEMA_ID = "npm-features-v1"
EXTRACTOR_VERSION = "0.1.0"

MALPACDETECTOR_KEYS: tuple[str, ...] = (
    "hasInstallScript",
    "useFileSystem",
    "useFileSystemInScript",
    "containSuspicousString",
    "includeIP",
    "includeDomain",
    "includeDomainInScript",
    "useNetwork",
    "useNetworkInScript",
    "useProcess",
    "useProcessInScript",
    "useProcessEnv",
    "useProcessEnvInScript",
    "useOperatingSystem",
    "useEval",
    "includeObfuscatedCode",
    "includeBase64String",
    "includeBase64StringInScript",
    "includeByteString",
    "useBase64Conversion",
    "useBase64ConversionInScript",
    "useBuffer",
    "useEncryptAndEncode",
)

BOOMSTACK_KEYS: tuple[str, ...] = (
    "hasImplicitInstallScript",  # root binding.gyp: npm runs node-gyp rebuild at install time
    "scriptRemoteExec",  # an install hook downloads and runs code
    "scriptInlineNode",  # an install hook runs inline code (node -e)
    "scriptReadsSecrets",  # an install hook reads tokens or dumps the environment
    "useDynamicFunction",  # new Function(...) or vm.runIn*(...)
)

FEATURE_KEYS: tuple[str, ...] = MALPACDETECTOR_KEYS + BOOMSTACK_KEYS

# includeDomain is numeric in the paper (a domain-type code). Without a domain reputation list,
# every domain found is "other".
DOMAIN_OTHER = 3


class Capability(StrEnum):
    """What a piece of code can do or tries to hide, whatever language it is written in.

    Extractors translate their language into these; plugins judge only these. ``child_process``
    in JavaScript and ``subprocess`` in Python are both PROCESS.
    """

    PROCESS = "process"  # start other programs
    NETWORK = "network"
    FILE_SYSTEM = "file_system"
    ENVIRONMENT = "environment"  # read environment variables
    SYSTEM_INFO = "system_info"  # ask what machine and user it runs as
    CRYPTO = "crypto"  # encryption or compression
    DYNAMIC_CODE = "dynamic_code"  # run a string as code
    DYNAMIC_NAME = "dynamic_name"  # load or look up something by a name put together at run time
    IP_LITERAL = "ip_literal"  # name a public address
    SENSITIVE_PATH = "sensitive_path"  # name a credential or shell start-up file
    STARTUP_FILE = "startup_file"  # name a file that Python runs whenever it starts
    MANGLED_NAMES = "mangled_names"  # names only an obfuscator produces
    ESCAPED_TEXT = "escaped_text"  # text hidden as byte escapes
    ENCODED_PAYLOAD = "encoded_payload"  # a block of encoded text or code
    REMOTE_CODE = "remote_code"  # run what was just downloaded
    REMOTE_COMMAND = "remote_command"  # hold a shell command that does that
    RECEIVED_CODE = "received_code"  # run a part of some data, such as an answer
    CAPTURE_ADDRESS = "capture_address"  # name a place that collects whatever is sent to it
    REMOTE_SHELL = "remote_shell"  # let another computer use a shell
    HIDDEN_COMMAND = "hidden_command"  # start a command so that nobody sees it
    CREDENTIALS = "credentials"  # name a place where logins or keys are kept, or what prints them
    SECRET_VARIABLE = "secret_variable"  # noqa: S105  # name one that holds a token or a password
    ALL_VARIABLES = "all_variables"  # gather all environment variables, whatever they hold
    PUBLISH = "publish"  # upload a package or a repository
    AUTOSTART = "autostart"  # name a place whose contents a shell, the system or a tool runs
    AGENT_SETTINGS = "agent_settings"  # name what tells an AI assistant what to do


@dataclass(frozen=True, slots=True)
class Observation:
    """One thing seen in one place. Features and plugin findings are both built from these.

    ``kind`` says what was seen in the terms of the language, which the feature definitions need.
    ``capability`` says what it means, which is all a plugin that judges code looks at.
    """

    kind: str  # see the KIND_* constants
    path: str  # archive path, e.g. "package/install.js"
    line: int  # 1-based; 0 when unknown
    excerpt: str  # untrusted source text, rendered as text only
    in_script: bool = False  # it runs when the package is installed, directly or through others
    detail: str = ""  # module name, hook name or matched pattern
    at_start: bool = field(default=False, kw_only=True)  # it runs whenever Python starts
    # It runs when the file is loaded. Only known for Python; if false, it is in a function that
    # nothing seems to call by then.
    at_import: bool = field(default=False, kw_only=True)
    # The same, but only what that code plainly calls. ``at_import`` also covers every function it
    # names and every method that shares a name with one it uses: nearly all of a large library.
    called_at_import: bool = field(default=False, kw_only=True)
    # It is in the index's entry for the version. ``path`` then says where in that, and not a file.
    from_index: bool = field(default=False, kw_only=True)
    # None if it only feeds a feature, or is an install step. It has no default because an
    # observation built without it would silently be ignored by the plugins that judge code.
    capability: Capability | None = field(kw_only=True)

    @property
    def location(self) -> str:
        return f"{self.path}:{self.line}" if self.line else self.path


# In any language
KIND_CAPTURE_ADDRESS = "text.capture_address"  # detail = the service
KIND_REMOTE_SHELL = "text.remote_shell"
KIND_HIDDEN_COMMAND = "text.hidden_command"
# detail = what the place belongs to, e.g. "AWS"
KIND_CREDENTIALS = "text.credentials"
KIND_AUTOSTART = "text.autostart"
KIND_AGENT_SETTINGS = "text.agent_settings"
KIND_SECRET_VARIABLE = "text.secret_variable"  # noqa: S105  # detail = its name
KIND_ALL_VARIABLES = "text.all_variables"  # detail = what they are given to

# JavaScript observations
KIND_MODULE = "js.module"  # detail = normalised module name
KIND_ENV = "js.process_env"
KIND_OS_CALL = "js.os_call"
KIND_EVAL = "js.eval"
KIND_DYNAMIC_FUNCTION = "js.dynamic_function"
KIND_BUFFER = "js.buffer"
KIND_MANGLED = "js.mangled_identifier"
KIND_BYTE_STRING = "js.byte_string"
KIND_BASE64_STRING = "js.base64_string"
KIND_BASE64_LITERAL = "js.base64_literal"  # the string 'base64', as in Buffer.from(x, 'base64')
KIND_IP = "js.ip_literal"
KIND_URL = "js.url"
KIND_SENSITIVE_PATH = "js.sensitive_path"
KIND_DYNAMIC_NAME = "js.dynamic_name"  # loads a file or module; detail = what loads it
KIND_REMOTE_COMMAND = "js.remote_command"  # runs a command that downloads something and runs it
KIND_RECEIVED_CODE = "js.received_code"  # detail = what runs it
KIND_SOCKET_SHELL = "js.socket_shell"  # what comes from elsewhere goes to a program
KIND_NETWORK_CALL = "js.network_call"  # without loading a module; detail = e.g. "fetch"

# What package.json asks for; detail = the name of the dependency
KIND_DEPENDENCY_ADDRESS = "npm.dependency_address"  # any place on the web
KIND_DEPENDENCY_REPOSITORY = "npm.dependency_repository"

# Python observations
KIND_PY_IMPORT = "py.import"  # detail = the known name it covers, e.g. "subprocess"
KIND_PY_NAME = "py.name"  # a use; detail as above, e.g. "os.system"
KIND_PY_IP = "py.ip_literal"
KIND_PY_SENSITIVE_PATH = "py.sensitive_path"
KIND_PY_STARTUP_NAME = "py.startup_name"  # detail = the name of the file, e.g. "demo.pth"
KIND_PY_DYNAMIC_CODE = "py.dynamic_code"  # detail = what runs it, e.g. "builtins.exec"
KIND_PY_DYNAMIC_NAME = "py.dynamic_name"  # detail = e.g. "builtins.getattr"
KIND_PY_HIDDEN_NAME = "py.hidden_name"  # detail = the name behind it
KIND_PY_ESCAPED_TEXT = "py.escaped_text"
KIND_PY_PAYLOAD = "py.encoded_payload"  # detail = the encoding and what is in it
# The detail if readable text is changed by the program and then run. Attackers do that to keep a
# scanner from recognising it, and template engines do it with what they generate.
CHANGED_AND_RUN = "changed and run"
KIND_PY_REMOTE_CODE = "py.remote_code"  # detail = what runs it
KIND_PY_REMOTE_COMMAND = "py.remote_command"
KIND_PY_FETCH_COMMAND = "py.fetch_command"  # a shell command that uses the network
KIND_PY_PUBLISH_COMMAND = "py.publish_command"  # one that uploads a package or a repository
KIND_PY_AT_START = "py.at_start"  # makes Python run code whenever it starts; detail = how
KIND_PY_BUILD_DOWNLOAD = "py.build_download"  # detail = what the build fetches, with the address
KIND_PY_COMPILED = "py.compiled"  # Python runs it; detail = what is odd about its source
KIND_PY_COMPILED_COPY = "py.compiled_copy"  # Python ignores it, or makes it again
KIND_PY_UNREAD_CODE = "py.unread_code"  # detail = the file it is in
KIND_PY_ARCHIVED_CODE = "py.archived_code"  # modules can be loaded from detail, an archive
KIND_PY_REPLACES = "py.replaces"  # detail = what it takes the place of, e.g. "the command pip"
KIND_PY_LOADED_BY = "py.loaded_by"  # detail = the program that loads it without being told to
KIND_PY_HIDDEN_FILE = "py.hidden_file"  # its name hides it on some systems
KIND_PY_OTHER_BUILD = "py.other_build"  # detail = the tool that runs files of its own kind
KIND_PY_REPOSITORY = "py.repository"  # settings of git and others, which can name commands

# What the text of an install script itself shows; detail = hook name. If one of these has a
# capability, it is for plugins that connect it with what other code does.
KIND_HOOK = "script.hook"
KIND_SCRIPT_NETWORK = "script.network"
KIND_SCRIPT_REMOTE_EXEC = "script.remote_exec"
KIND_SCRIPT_INLINE = "script.inline_eval"
KIND_SCRIPT_ENCODED = "script.encoded"
KIND_SCRIPT_SENSITIVE_PATH = "script.sensitive_path"
KIND_SCRIPT_SECRETS = "script.secrets"
KIND_SCRIPT_IP = "script.ip_literal"
KIND_SCRIPT_URL = "script.url"
KIND_SCRIPT_RUNS_JS = "script.runs_js"  # path = the JS file run
KIND_SCRIPT_RUNS_PYTHON = "script.runs_python"  # path = the file run; detail = what runs it
KIND_SCRIPT_RUNS_FILE = "script.runs_file"  # path = a shell or other script file run
KIND_SCRIPT_RUNS_NATIVE = "script.runs_native"  # detail = an extension module of the package
KIND_SCRIPT_RUNS_UNREADABLE = "script.runs_unreadable"  # detail = what was not read or followed
KIND_SCRIPT_RUNS_EXTERNAL = "script.runs_external"  # detail = what runs, as the script says it
KIND_IMPLICIT_GYP = "script.implicit_node_gyp"

# Node modules, by what loading one lets the code do.
NETWORK_MODULES = frozenset(
    {
        "http",
        "https",
        "http2",
        "net",
        "tls",
        "dgram",
        "dns",
        "nodemailer",
        "axios",
        "request",
        "node-fetch",
        "got",
        "undici",
        "ws",
    }
)
PROCESS_MODULES = frozenset({"child_process"})
FILE_SYSTEM_MODULES = frozenset({"fs", "fs/promises", "path", "promise-fs"})
CRYPTO_MODULES = frozenset({"crypto", "zlib"})
BASE64_MODULES = frozenset({"base64-js"})
