"""Where secrets are kept, what runs by itself and what AI assistants follow, as names in a text."""

import time

import pytest

from boomstack.features.known_places import SECRET_VARIABLES, known_places
from boomstack.features.schema import (
    KIND_AGENT_SETTINGS,
    KIND_AUTOSTART,
    KIND_CREDENTIALS,
)

CREDENTIALS, AUTOSTART, AGENT = KIND_CREDENTIALS, KIND_AUTOSTART, KIND_AGENT_SETTINGS


@pytest.mark.parametrize(
    ("text", "kind", "what"),
    [
        ("~/.ssh", CREDENTIALS, "SSH"),
        ("/home/u/.ssh/id_ed25519", CREDENTIALS, "SSH"),
        ("C:\\Users\\u\\.aws\\credentials", CREDENTIALS, "AWS"),
        ("C:\\\\Users\\\\u\\\\.docker\\\\config.json", CREDENTIALS, "Docker"),
        ("$HOME/.kube/config", CREDENTIALS, "Kubernetes"),
        (".NPMRC", CREDENTIALS, "npm"),
        ("It is in ~/.npmrc.", CREDENTIALS, "npm"),
        ("gcloud auth print-access-token", CREDENTIALS, "Google Cloud"),
        ("~/.config/gh/hosts.yml", CREDENTIALS, "GitHub"),
        ("~/.config/gh", CREDENTIALS, "GitHub"),
        ("~/.config/gcloud/credentials.db", CREDENTIALS, "Google Cloud"),
        ("~/.claude/.credentials.json", CREDENTIALS, "Claude"),
        ("~/.codex/auth.json", CREDENTIALS, "Codex"),
        ("/proc/self/environ", CREDENTIALS, "variables of a running program"),
        ("Google/Chrome/User Data/Default/Login Data", CREDENTIALS, "a browser"),
        ("Library/Keychains/login.keychain-db", CREDENTIALS, "the keychain of the system"),
        ("http://169.254.169.254/latest", CREDENTIALS, "the metadata service of a cloud"),
        ("echo $(gh auth token)", CREDENTIALS, "GitHub"),
        ("~/.bashrc", AUTOSTART, "the start-up file of a shell"),
        ("~/.profile", AUTOSTART, "the start-up file of a shell"),
        ("~/Library/LaunchAgents/x.plist", AUTOSTART, "services of the system"),
        ("(crontab -l; echo x) | crontab -", AUTOSTART, "planned tasks"),
        ("Software\\Microsoft\\Windows\\CurrentVersion\\Run", AUTOSTART, "Windows"),
        (".git/hooks/pre-commit", AUTOSTART, "hooks of Git"),
        (".github/workflows/x.yml", AUTOSTART, "workflows of GitHub"),
        (".vscode/tasks.json", AUTOSTART, "tasks of VS Code"),
        ("~/.claude/settings.json", AGENT, "Claude"),
        ("CLAUDE.md", AGENT, "Claude"),
        (".cursor/rules/x.mdc", AGENT, "Cursor"),
        (".mcp.json", AGENT, "MCP servers"),
        (".github/copilot-instructions.md", AGENT, "GitHub Copilot"),
        ("claude --dangerously-skip-permissions -p x", AGENT, "without its safety checks"),
    ],
)
def test_a_place_is_recognised(text, kind, what):
    ((found, belongs_to),) = [place for place in known_places(text) if place[0] == kind]
    assert found == kind
    assert what in belongs_to


@pytest.mark.parametrize(
    "text",
    [
        "",
        ".",
        "...",
        ".js",
        "files.aws",  # the end of another name
        "s3.aws/x",
        "x.docker/config.json",
        ".sshx",
        ".awsome",
        ".profile",  # also a class in a style sheet
        ".cursor",
        ".docker/daemon.json",
        ".config/other",
        ".config/github",
        "id_rsa.pub",
        "valid_rsa",
        "myclaude.md",
        "agents.mdx",
        "wallet.data",
        "/etc/profiles",
        "https://example.org/login?data=1",
        "crontab",
        "gh auth login",
    ],
)
def test_other_names_are_not(text):
    assert list(known_places(text)) == []


def test_the_logins_of_an_assistant_are_not_its_settings():
    assert list(known_places("~/.claude/.credentials.json")) == [(CREDENTIALS, "Claude")]


def test_a_text_can_name_several_places_and_each_counts_once():
    text = "~/.aws/credentials ~/.aws/config ~/.npmrc ~/.bashrc"
    assert list(known_places(text)) == [
        (CREDENTIALS, "AWS"),
        (CREDENTIALS, "npm"),
        (AUTOSTART, "the start-up file of a shell"),
    ]


@pytest.mark.parametrize(
    "text",
    [
        "." * 1_000_000,
        ".a" * 500_000,
        ".config/" * 125_000,
        "//" * 500_000,
        "\\" * 1_000_000,
        ".aws " * 200_000,
        "login data" * 100_000,
        "gcloud auth application-default " * 30_000,
    ],
    ids=["dots", "names", "folders", "slashes", "backslashes", "found", "words", "beginnings"],
)
def test_a_long_text_is_searched_quickly(text):
    started = time.perf_counter()
    list(known_places(text))
    assert time.perf_counter() - started < 3


def test_every_variable_with_a_secret_is_written_as_variables_are():
    assert all(name.isupper() and name.replace("_", "").isalnum() for name in SECRET_VARIABLES)
