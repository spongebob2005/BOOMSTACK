"""Places that thieves look into and that malware changes, in whatever language they are named.

- where passwords, tokens and keys are kept, and programs that give them out;
- files that a shell, the system or a tool runs without being asked;
- files that tell AI assistants what to do.

A name says what code may be after, not that it reads or changes anything: the tools that belong to
these places name them as well. A path counts whether it is written with "/" or with "\\", and
whatever stands in front of it, as that is usually a folder that only shows at run time.

The lists hold what is well known. They can be made longer at any time, and never prove that code
which names none of it is harmless.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping

from .schema import KIND_AGENT_SETTINGS, KIND_AUTOSTART, KIND_CREDENTIALS, Capability

PLACE_CAPABILITIES = {
    KIND_CREDENTIALS: Capability.CREDENTIALS,
    KIND_AUTOSTART: Capability.AUTOSTART,
    KIND_AGENT_SETTINGS: Capability.AGENT_SETTINGS,
}

_ANY = ""
_SHELL = "the start-up file of a shell"
_HISTORY = "the history of commands"
_BROWSER = "a browser"
_WALLET = "a crypto wallet"
_METADATA = "the metadata service of a cloud"
_KEYCHAIN = "the keychain of the system"

# Names that begin with a dot: what may follow, in lower case, with the kind and what it is.
_AFTER_END = r"(?![\w-])"
_HIDDEN_NAMES: Mapping[str, tuple[tuple[str, str, str], ...]] = {
    # Logins and keys
    ".ssh": ((_ANY, KIND_CREDENTIALS, "SSH"),),
    ".aws": ((_ANY, KIND_CREDENTIALS, "AWS"),),
    ".azure": ((_ANY, KIND_CREDENTIALS, "Azure"),),
    ".kube": ((_ANY, KIND_CREDENTIALS, "Kubernetes"),),
    ".gnupg": ((_ANY, KIND_CREDENTIALS, "GnuPG"),),
    ".password-store": ((_ANY, KIND_CREDENTIALS, "pass"),),
    ".docker": ((r"/config\.json", KIND_CREDENTIALS, "Docker"),),
    ".dockercfg": ((_ANY, KIND_CREDENTIALS, "Docker"),),
    ".npmrc": ((_ANY, KIND_CREDENTIALS, "npm"),),
    ".pypirc": ((_ANY, KIND_CREDENTIALS, "PyPI"),),
    ".netrc": ((_ANY, KIND_CREDENTIALS, "netrc"),),
    ".git-credentials": ((_ANY, KIND_CREDENTIALS, "Git"),),
    ".cargo": ((r"/credentials", KIND_CREDENTIALS, "Cargo"),),
    ".gem": ((r"/credentials", KIND_CREDENTIALS, "RubyGems"),),
    ".m2": ((r"/settings(?:-security)?\.xml", KIND_CREDENTIALS, "Maven"),),
    ".gradle": ((r"/gradle\.properties", KIND_CREDENTIALS, "Gradle"),),
    ".composer": ((r"/auth\.json", KIND_CREDENTIALS, "Composer"),),
    ".terraform.d": ((r"/credentials", KIND_CREDENTIALS, "Terraform"),),
    ".terraformrc": ((_ANY, KIND_CREDENTIALS, "Terraform"),),
    ".vault-token": ((_ANY, KIND_CREDENTIALS, "Vault"),),
    ".pgpass": ((_ANY, KIND_CREDENTIALS, "PostgreSQL"),),
    ".my.cnf": ((_ANY, KIND_CREDENTIALS, "MySQL"),),
    ".mylogin.cnf": ((_ANY, KIND_CREDENTIALS, "MySQL"),),
    ".databrickscfg": ((_ANY, KIND_CREDENTIALS, "Databricks"),),
    ".boto": ((_ANY, KIND_CREDENTIALS, "Google Cloud"),),
    ".s3cfg": ((_ANY, KIND_CREDENTIALS, "S3"),),
    ".oci": ((r"/config", KIND_CREDENTIALS, "Oracle Cloud"),),
    ".cache": ((r"/huggingface/(?:stored_)?tokens?", KIND_CREDENTIALS, "Hugging Face"),),
    ".mozilla": ((r"/firefox", KIND_CREDENTIALS, _BROWSER),),
    ".bitcoin": ((_ANY, KIND_CREDENTIALS, _WALLET),),
    ".electrum": ((_ANY, KIND_CREDENTIALS, _WALLET),),
    ".ethereum": ((_ANY, KIND_CREDENTIALS, _WALLET),),
    ".bash_history": ((_ANY, KIND_CREDENTIALS, _HISTORY),),
    ".zsh_history": ((_ANY, KIND_CREDENTIALS, _HISTORY),),
    ".python_history": ((_ANY, KIND_CREDENTIALS, _HISTORY),),
    ".node_repl_history": ((_ANY, KIND_CREDENTIALS, _HISTORY),),
    ".psql_history": ((_ANY, KIND_CREDENTIALS, _HISTORY),),
    ".mysql_history": ((_ANY, KIND_CREDENTIALS, _HISTORY),),
    # What runs by itself
    **dict.fromkeys(
        (".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".bash_aliases"),
        ((_ANY, KIND_AUTOSTART, _SHELL),),
    ),
    **dict.fromkeys(
        (".zshrc", ".zshenv", ".zprofile", ".zlogin", ".cshrc", ".tcshrc", ".kshrc", ".xprofile"),
        ((_ANY, KIND_AUTOSTART, _SHELL),),
    ),
    ".git": ((r"/hooks", KIND_AUTOSTART, "hooks of Git"),),
    # What AI assistants follow
    ".claude": (
        (r"/\.?credentials", KIND_CREDENTIALS, "Claude"),
        (_ANY, KIND_AGENT_SETTINGS, "Claude"),
    ),
    ".claude.json": ((_ANY, KIND_AGENT_SETTINGS, "Claude"),),
    ".codex": (
        (r"/auth\.json", KIND_CREDENTIALS, "Codex"),
        (_ANY, KIND_AGENT_SETTINGS, "Codex"),
    ),
    ".gemini": (
        (r"/oauth_creds", KIND_CREDENTIALS, "Gemini"),
        (_ANY, KIND_AGENT_SETTINGS, "Gemini"),
    ),
    ".cursor": ((r"/", KIND_AGENT_SETTINGS, "Cursor"),),  # alone, a class in a style sheet
    ".cursorrules": ((_ANY, KIND_AGENT_SETTINGS, "Cursor"),),
    ".windsurf": ((r"/", KIND_AGENT_SETTINGS, "Windsurf"),),
    ".windsurfrules": ((_ANY, KIND_AGENT_SETTINGS, "Windsurf"),),
    ".codeium": ((_ANY, KIND_AGENT_SETTINGS, "Windsurf"),),
    ".clinerules": ((_ANY, KIND_AGENT_SETTINGS, "Cline"),),
    ".roo": ((_ANY, KIND_AGENT_SETTINGS, "Roo Code"),),
    ".kiro": ((_ANY, KIND_AGENT_SETTINGS, "Kiro"),),
    ".amazonq": ((_ANY, KIND_AGENT_SETTINGS, "Amazon Q"),),
    ".aider.conf.yml": ((_ANY, KIND_AGENT_SETTINGS, "Aider"),),
    ".mcp.json": ((_ANY, KIND_AGENT_SETTINGS, "MCP servers"),),
    ".github": (
        (r"/copilot-instructions\.md", KIND_AGENT_SETTINGS, "GitHub Copilot"),
        (r"/workflows", KIND_AUTOSTART, "workflows of GitHub"),
    ),
    ".vscode": (
        (r"/mcp\.json", KIND_AGENT_SETTINGS, "MCP servers"),
        (r"/tasks\.json", KIND_AUTOSTART, "tasks of VS Code"),
    ),
    ".config": (
        (r"/gh(?:/hosts\.yml|/?\Z)", KIND_CREDENTIALS, "GitHub"),
        (r"/hub" + _AFTER_END, KIND_CREDENTIALS, "GitHub"),
        (r"/glab-cli", KIND_CREDENTIALS, "GitLab"),
        (r"/gcloud", KIND_CREDENTIALS, "Google Cloud"),
        (r"/git/credentials", KIND_CREDENTIALS, "Git"),
        (r"/doctl", KIND_CREDENTIALS, "DigitalOcean"),
        (r"/solana", KIND_CREDENTIALS, _WALLET),
        (r"/fish/(?:config\.fish|conf\.d)", KIND_AUTOSTART, _SHELL),
        (r"/autostart", KIND_AUTOSTART, "programs that start with the desktop"),
        (r"/systemd/user", KIND_AUTOSTART, "services of the system"),
    ),
}
_FOLLOWED = {
    name: tuple((re.compile(rest), kind, what) for rest, kind, what in rules)
    for name, rules in _HIDDEN_NAMES.items()
}
_HIDDEN_NAME_RE = re.compile(r"\.[a-z][\w.-]*+", re.ASCII)
_MAX_REST = 40  # characters after the name that say which part of the folder it is
# A folder that has to be in front of this one, as the word alone is also a class of style sheets.
_PROFILE = ".profile"

# Everything else, in lower case and with "/" in paths.
_WORDS: Mapping[str, tuple[str, str]] = {
    **dict.fromkeys(("id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"), (KIND_CREDENTIALS, "SSH")),
    "_netrc": (KIND_CREDENTIALS, "netrc"),
    "/etc/shadow": (KIND_CREDENTIALS, "the passwords of the system"),
    "/proc/self/environ": (KIND_CREDENTIALS, "variables of a running program"),
    "gcloud/credentials.db": (KIND_CREDENTIALS, "Google Cloud"),
    "gcloud/access_tokens.db": (KIND_CREDENTIALS, "Google Cloud"),
    "gcloud/legacy_credentials": (KIND_CREDENTIALS, "Google Cloud"),
    "application_default_credentials.json": (KIND_CREDENTIALS, "Google Cloud"),
    "kubernetes.io/serviceaccount": (KIND_CREDENTIALS, "Kubernetes"),
    "github cli/hosts.yml": (KIND_CREDENTIALS, "GitHub"),
    **dict.fromkeys(
        ("login data", "logins.json", "key3.db", "key4.db", "cookies.sqlite", "signons.sqlite"),
        (KIND_CREDENTIALS, _BROWSER),
    ),
    **dict.fromkeys(
        ("chrome/user data", "brave-browser/user data", "edge/user data", "firefox/profiles"),
        (KIND_CREDENTIALS, _BROWSER),
    ),
    **dict.fromkeys(
        ("wallet.dat", "exodus.wallet", "local extension settings", "atomic/local storage"),
        (KIND_CREDENTIALS, _WALLET),
    ),
    "discord/local storage": (KIND_CREDENTIALS, "Discord"),
    "telegram desktop/tdata": (KIND_CREDENTIALS, "Telegram"),
    **dict.fromkeys(
        ("library/keychains", "login.keychain", "microsoft/credentials", "microsoft/protect"),
        (KIND_CREDENTIALS, _KEYCHAIN),
    ),
    "consolehost_history": (KIND_CREDENTIALS, _HISTORY),
    # An address of a cloud that gives its machines their keys
    **dict.fromkeys(
        ("169.254.169.254", "169.254.170.2", "metadata.google.internal", "fd00:ec2::254"),
        (KIND_CREDENTIALS, _METADATA),
    ),
    # Commands that print a secret
    "gh auth token": (KIND_CREDENTIALS, "GitHub"),
    "gcloud auth print-": (KIND_CREDENTIALS, "Google Cloud"),
    "gcloud auth application-default print": (KIND_CREDENTIALS, "Google Cloud"),
    "aws configure get": (KIND_CREDENTIALS, "AWS"),
    "aws configure export-credentials": (KIND_CREDENTIALS, "AWS"),
    "git credential fill": (KIND_CREDENTIALS, "Git"),
    "kubectl get secret": (KIND_CREDENTIALS, "Kubernetes"),
    **dict.fromkeys(
        ("find-generic-password", "find-internet-password", "dump-keychain"),
        (KIND_CREDENTIALS, _KEYCHAIN),
    ),
    "secret-tool lookup": (KIND_CREDENTIALS, _KEYCHAIN),
    "secret-tool search": (KIND_CREDENTIALS, _KEYCHAIN),
    # Programs that search a disk for secrets
    "trufflehog": (KIND_CREDENTIALS, "a search for secrets"),
    # What runs by itself
    **dict.fromkeys(("/etc/profile", "profile.ps1"), (KIND_AUTOSTART, _SHELL)),
    **dict.fromkeys(
        ("library/launchagents", "library/launchdaemons", "/etc/systemd/system", "/etc/rc.local"),
        (KIND_AUTOSTART, "services of the system"),
    ),
    **dict.fromkeys(
        ("/etc/cron", "/var/spool/cron", "crontab -", "schtasks /create", "schtasks.exe /create"),
        (KIND_AUTOSTART, "planned tasks"),
    ),
    "register-scheduledtask": (KIND_AUTOSTART, "planned tasks"),
    **dict.fromkeys(
        ("currentversion/run", "start menu/programs/startup"),
        (KIND_AUTOSTART, "programs that start with Windows"),
    ),
    # What AI assistants follow, and how to start one that asks for no permission
    "claude.md": (KIND_AGENT_SETTINGS, "Claude"),
    "claude_desktop_config.json": (KIND_AGENT_SETTINGS, "Claude"),
    "agents.md": (KIND_AGENT_SETTINGS, "AI assistants"),
    "gemini.md": (KIND_AGENT_SETTINGS, "Gemini"),
    "mcp_config.json": (KIND_AGENT_SETTINGS, "MCP servers"),
    "cline_mcp_settings.json": (KIND_AGENT_SETTINGS, "Cline"),
    "--dangerously-skip-permissions": (KIND_AGENT_SETTINGS, "Claude without its safety checks"),
    "--dangerously-bypass-approvals": (KIND_AGENT_SETTINGS, "Codex without its safety checks"),
    "gemini --yolo": (KIND_AGENT_SETTINGS, "Gemini without its safety checks"),
    "--trust-all-tools": (KIND_AGENT_SETTINGS, "Amazon Q without its safety checks"),
}
# Without a check in front of the words, which would keep Python from skipping to the characters
# that one of them can start with.
_WORDS_RE = re.compile("|".join(map(re.escape, sorted(_WORDS, key=len, reverse=True))))
_OPEN_ENDS = ("-", "/")  # words that go on
_PUBLIC_KEY = ".pub"
_SLASHES_RE = re.compile(r"/{2,}")

# Variables that hold a secret of a service that many people use, and which service that is.
SECRET_VARIABLES: Mapping[str, str] = {
    name: service
    for service, names in {
        "npm": "NPM_TOKEN NPM_AUTH_TOKEN NODE_AUTH_TOKEN",
        "PyPI": "PYPI_TOKEN PYPI_API_TOKEN PYPI_PASSWORD TWINE_PASSWORD UV_PUBLISH_TOKEN",
        "GitHub": "GITHUB_TOKEN GH_TOKEN GITHUB_PAT GITHUB_API_TOKEN GITHUB_ACCESS_TOKEN "
        "GH_ENTERPRISE_TOKEN ACTIONS_RUNTIME_TOKEN ACTIONS_ID_TOKEN_REQUEST_TOKEN",
        "GitLab": "GITLAB_TOKEN GL_TOKEN CI_JOB_TOKEN GITLAB_ACCESS_TOKEN",
        "Bitbucket": "BITBUCKET_TOKEN BB_TOKEN",
        "AWS": "AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN",
        "Google Cloud": "GOOGLE_APPLICATION_CREDENTIALS",
        "Azure": "AZURE_CLIENT_SECRET ARM_CLIENT_SECRET AZURE_STORAGE_KEY",
        "Docker": "DOCKER_PASSWORD DOCKER_AUTH_CONFIG DOCKERHUB_TOKEN DOCKER_TOKEN",
        "OpenAI": "OPENAI_API_KEY",
        "Anthropic": "ANTHROPIC_API_KEY ANTHROPIC_AUTH_TOKEN",
        "Gemini": "GEMINI_API_KEY",
        "Hugging Face": "HF_TOKEN HUGGING_FACE_HUB_TOKEN",
        "Slack": "SLACK_TOKEN SLACK_BOT_TOKEN SLACK_API_TOKEN",
        "Discord": "DISCORD_TOKEN DISCORD_BOT_TOKEN",
        "Telegram": "TELEGRAM_BOT_TOKEN",
        "Stripe": "STRIPE_SECRET_KEY STRIPE_API_KEY",
        "Vault": "VAULT_TOKEN",
        "Cloudflare": "CLOUDFLARE_API_TOKEN CLOUDFLARE_API_KEY CF_API_TOKEN",
        "Heroku": "HEROKU_API_KEY",
        "DigitalOcean": "DIGITALOCEAN_ACCESS_TOKEN DIGITALOCEAN_TOKEN",
        "Vercel": "VERCEL_TOKEN",
        "Netlify": "NETLIFY_AUTH_TOKEN",
        "CircleCI": "CIRCLE_TOKEN",
        "Sentry": "SENTRY_AUTH_TOKEN",
    }.items()
    for name in names.split()
}


def known_places(text: str) -> Iterator[tuple[str, str]]:
    """(kind, what it belongs to) for each place that ``text`` names, each once."""
    text = text.lower()
    if "\\" in text:
        text = text.replace("\\", "/")
    if "//" in text:
        text = _SLASHES_RE.sub("/", text)
    found: dict[tuple[str, str], None] = {}
    for match in _HIDDEN_NAME_RE.finditer(text):
        at, end = match.span()
        if at and (text[at - 1].isalnum() or text[at - 1] in "_.$-)]"):
            continue  # "file.aws" is something else, and so is "a.docker"
        name = match.group().rstrip(".")
        if name == _PROFILE and text[at - 1 : at] == "/":
            found[KIND_AUTOSTART, _SHELL] = None
        for rest, kind, what in _FOLLOWED.get(name, ()):
            if rest.match(text, end, end + _MAX_REST):
                found[kind, what] = None
                break
    for match in _WORDS_RE.finditer(text):
        word, (at, end) = match.group(), match.span()
        if at and _joins(text[at - 1]) and _joins(word[0]):
            continue
        if end < len(text) and _joins(text[end]) and not word.endswith(_OPEN_ENDS):
            continue
        if not text.startswith(_PUBLIC_KEY, end):
            found[_WORDS[word]] = None
    yield from found


def _joins(character: str) -> bool:
    return character.isalnum() or character in "_-"
