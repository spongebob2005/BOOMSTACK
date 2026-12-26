"""What a text shows that hardly any harmless package holds, in whatever language it is found."""

from __future__ import annotations

from collections.abc import Iterator

from .patterns import capture_addresses, hides_command, opens_remote_shell
from .schema import KIND_CAPTURE_ADDRESS, KIND_HIDDEN_COMMAND, KIND_REMOTE_SHELL, Capability

SIGN_CAPABILITIES = {
    KIND_CAPTURE_ADDRESS: Capability.CAPTURE_ADDRESS,
    KIND_REMOTE_SHELL: Capability.REMOTE_SHELL,
    KIND_HIDDEN_COMMAND: Capability.HIDDEN_COMMAND,
}


def attack_signs(text: str) -> Iterator[tuple[str, str]]:
    """(kind, detail) for each sign."""
    for name in capture_addresses(text):
        yield KIND_CAPTURE_ADDRESS, name
    if opens_remote_shell(text):
        yield KIND_REMOTE_SHELL, ""
    if hides_command(text):
        yield KIND_HIDDEN_COMMAND, ""
