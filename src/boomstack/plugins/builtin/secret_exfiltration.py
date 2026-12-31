"""Findings for code that has a secret at hand and a way to send it out.

Reading a token is ordinary for the tools it belongs to, and so is using the network. A thief needs
both, so this plugin only reports the two together. "Together" means in one file, or anywhere in the
code that runs by itself, at the installation or whenever Python starts. For a whole package it
would say little, because a large tool has both somewhere.

Python code that does it as soon as it is imported is reported with a signal of its own. That is how
many thieves work, but a library that logs in to a service can look the same.

Code that names what a shell, the system or an AI assistant follows later is reported in the same
way: that is how malware stays, and how it gets an assistant to do its work.

All of this is about what code names. Whether it reads the secret, and sends that and nothing else,
only shows when it runs. Every severity here is a placeholder set before any evaluation.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping, Set
from typing import NamedTuple

from ...features.known_places import SECRET_VARIABLES
from ...features.schema import (
    KIND_PY_FETCH_COMMAND,
    KIND_PY_IMPORT,
    Capability,
    Observation,
)
from ...models import Evidence, PluginFinding, Severity
from ..base import AnalysisContext, evidence_of, make_finding

# The strongest first, as only one is shown.
_SENDS = (
    Capability.CAPTURE_ADDRESS,
    Capability.REMOTE_CODE,
    Capability.RECEIVED_CODE,
    Capability.NETWORK,
    Capability.PUBLISH,
)


class _Runs(NamedTuple):
    """When a part of the code runs."""

    includes: Callable[[Observation], bool]
    text: str = ""  # for the explanation
    in_script: bool = False
    at_start: bool = False

    @property
    def by_itself(self) -> bool:
        return self.in_script or self.at_start


_AT_INSTALL = _Runs(lambda o: o.in_script, " It runs at install time.", in_script=True)
_AT_START = _Runs(lambda o: o.at_start, " It runs whenever Python starts.", at_start=True)
_AT_IMPORT = _Runs(lambda o: o.called_at_import)
_WHEN_USED = _Runs(lambda o: not _is_script(o))


class _Signal(NamedTuple):
    id: str
    capability: Capability
    severity: Severity
    own_severity: Severity  # in code that runs by itself
    what: str


_SIGNALS = (
    _Signal(
        "secrets.credentials",
        Capability.CREDENTIALS,
        Severity.LOW,
        Severity.HIGH,
        "names a place where logins or keys are kept",
    ),
    # Programs hand the variables on to others that they start, or look through them for settings.
    _Signal(
        "secrets.all_variables",
        Capability.ALL_VARIABLES,
        Severity.LOW,
        Severity.HIGH,
        "gathers all environment variables, which often hold tokens",
    ),
    # Installers use a token of GitHub so that their download is not refused.
    _Signal(
        "secrets.token_variable",
        Capability.SECRET_VARIABLE,
        Severity.INFO,
        Severity.MEDIUM,
        "reads a variable that holds a token or a password",
    ),
    _Signal(
        "persist.autostart",
        Capability.AUTOSTART,
        Severity.LOW,
        Severity.HIGH,
        "names something that a shell, the system or a tool runs without being asked",
    ),
    _Signal(
        "persist.agent_settings",
        Capability.AGENT_SETTINGS,
        Severity.LOW,
        Severity.HIGH,
        "names what tells an AI assistant what to do",
    ),
)
_WANTED = frozenset({*_SENDS, *(signal.capability for signal in _SIGNALS)})
# What is reported if the network is only used by another file that runs by itself as well. Many
# installers have a token, and the rest is not about secrets.
_IN_ANY_FILE = (Capability.CREDENTIALS, Capability.ALL_VARIABLES)

# A tool has the login of its own service, and often those of GitHub or npm besides. Large tools in
# a single file have more, so this alone is no reason for a warning in ordinary code.
_MIN_SERVICES = 3
# What works with any language model has a key for each of them.
_AS_ONE = dict.fromkeys(("OpenAI", "Anthropic", "Gemini", "Hugging Face"), "AI services")

_SEVERAL = "secrets.several_services"
_SPREAD = "secrets.spread"
_IMPORTED = "secrets.at_import"
_OF_SECRETS = frozenset({"secrets.credentials", "secrets.all_variables", _SEVERAL})
_MAX_EVIDENCE = 6
_MAX_NAMED = 6


class _Seen:
    """What some code can do: the first observation of each thing that it names."""

    def __init__(self, path: str = "", base: _Seen | None = None) -> None:
        self.path = path
        self._found = {c: dict(named) for c, named in base._found.items()} if base else {}
        self.prepares: Observation | None = None  # to use the network, for all that is known

    def add(self, observation: Observation) -> None:
        name = observation.detail
        if observation.capability is Capability.SECRET_VARIABLE:
            name = SECRET_VARIABLES.get(name, "")  # one that is not known
        self._found.setdefault(observation.capability, {}).setdefault(name, observation)

    def of(self, capability: Capability) -> dict[str, Observation]:
        return self._found.get(capability, {})

    def sends(self) -> Observation | None:
        return next((o for c in _SENDS for o in self.of(c).values()), None)

    def services(self) -> dict[str, Observation]:
        """Whose logins and tokens it names."""
        named = {**self.of(Capability.SECRET_VARIABLE), **self.of(Capability.CREDENTIALS)}
        return {_AS_ONE.get(name, name): o for name, o in named.items() if name}

    def secrets(self) -> dict[str, Observation]:
        """What a thief wants. A single token does not count, as most tools have one."""
        found = {**self.of(Capability.CREDENTIALS), **self.of(Capability.ALL_VARIABLES)}
        services = self.services()
        return {**found, **services} if found or len(services) >= _MIN_SERVICES else {}


class SecretExfiltrationPlugin:
    id = "secret-exfiltration"
    version = "0.1.0"
    mandatory = True
    ecosystems = frozenset({"npm", "pypi"})
    summary = "Secrets: logins, tokens and start-up files in code that also uses the network"

    def analyse(self, context: AnalysisContext) -> Iterable[PluginFinding]:
        observations = [o for o in context.extraction.observations if o.capability in _WANTED]
        # Where code starts programs, a text with a command is one that it can run.
        starts_programs = {
            (o.path, runs)
            for o in context.extraction.observations
            if o.capability is Capability.PROCESS and o.kind != KIND_PY_IMPORT
            for runs in (_AT_INSTALL, _AT_START, _AT_IMPORT)
            if runs.includes(o)
        }
        reported: set[tuple[str, str]] = set()
        for runs in (_AT_INSTALL, _AT_START, _AT_IMPORT, _WHEN_USED):
            chosen = [
                o
                for o in observations
                if runs.includes(o) and (runs.by_itself or o.capability is not Capability.PUBLISH)
            ]
            can_run = {path for path, when in starts_programs if when is runs}
            files = _by_file(chosen, runs, can_run)
            if runs is _AT_IMPORT:
                yield from self._at_import(files, reported)
            else:
                yield from self._findings(files, runs, reported)

    def _at_import(
        self, files: Iterable[_Seen], reported: Set[tuple[str, str]]
    ) -> Iterator[PluginFinding]:
        runs_by_itself = {path for signal_id, path in reported if signal_id in _OF_SECRETS}
        matched = [
            seen
            for seen in _with_most(files, _Seen.secrets)
            if seen.sends() and seen.path not in runs_by_itself
        ]
        if not matched:
            return
        does = [
            f"{signal.what}{_names(signal, matched)}"
            for signal in _SIGNALS
            if signal.capability in _IN_ANY_FILE
            and any(seen.of(signal.capability) for seen in matched)
        ]
        services = matched[0].services()
        does = does or [f"names the tokens of {len(services)} services ({_some(services)})"]
        yield make_finding(
            self,
            _IMPORTED,
            Severity.MEDIUM,
            1.0,
            _evidence(_shown(seen.secrets(), seen) for seen in matched),
            f"As soon as it is imported, the code {' and '.join(does)}, and can use the network.",
        )

    def _findings(
        self, files: list[_Seen], runs: _Runs, reported: set[tuple[str, str]]
    ) -> Iterator[PluginFinding]:
        """``reported`` holds the signal and path of what was found before, and is added to."""
        sending = [seen for seen in files if seen.sends()]
        connected = next(filter(None, (seen.sends() or seen.prepares for seen in files)), None)

        def new(signal_id: str, matched: list[_Seen]) -> list[_Seen]:
            if not runs.by_itself:
                matched = [seen for seen in matched if (signal_id, seen.path) not in reported]
            reported.update((signal_id, seen.path) for seen in matched)
            return matched

        def finding(
            signal_id: str,
            severity: Severity,
            shown: Iterable[Iterable[Observation]],
            explanation: str,
        ) -> PluginFinding:
            return make_finding(
                self,
                signal_id,
                severity,
                1.0,
                _evidence(shown),
                explanation + runs.text,
                in_script=runs.in_script,
                at_start=runs.at_start,
            )

        for signal in _SIGNALS:
            matched = _with_most(sending, lambda seen, s=signal: seen.of(s.capability))
            if matched := new(signal.id, matched):
                yield finding(
                    signal.id,
                    signal.own_severity if runs.by_itself else signal.severity,
                    (_shown(seen.of(signal.capability), seen) for seen in matched),
                    f"The code {signal.what}{_names(signal, matched)}, and can use the network.",
                )
            elif runs.by_itself and signal.capability in _IN_ANY_FILE:
                named = _with_most(files, lambda seen, s=signal: seen.of(s.capability))
                if named and connected:
                    yield finding(
                        _SPREAD,
                        Severity.MEDIUM,
                        (_shown(named[0].of(signal.capability), None), [connected]),
                        f"The code {signal.what}{_names(signal, named)}, and other code that runs "
                        "with it can use the network.",
                    )
        several = [
            seen
            for seen in _with_most(sending, _Seen.services)
            if len(seen.services()) >= _MIN_SERVICES
        ]
        if several := new(_SEVERAL, several):
            services = several[0].services()
            yield finding(
                _SEVERAL,
                Severity.HIGH if runs.by_itself else Severity.MEDIUM,
                (_shown(seen.services(), seen) for seen in several),
                f"One file names the logins or tokens of {len(services)} services "
                f"({_some(services)}) and can use the network.",
            )


def _by_file(
    observations: Iterable[Observation], runs: _Runs, starts_programs: Set[str]
) -> list[_Seen]:
    """What each file can do, together with the text of the install scripts.

    A script can hand on what it has read to any program that it starts, and send what one prints.
    """
    script, files, code = _Seen(), {}, []
    for observation in observations:
        if _is_script(observation):
            script.add(observation)
        else:
            code.append(observation)
    for observation in code:
        path = observation.path
        if path not in files:
            files[path] = _Seen(path, script)
        # For code that somebody has to call, it is not known what it will do.
        is_idle = observation.capability in _SENDS and (
            observation.kind == KIND_PY_IMPORT
            or (observation.kind == KIND_PY_FETCH_COMMAND and path not in starts_programs)
        )
        if is_idle and runs is not _WHEN_USED:
            files[path].prepares = files[path].prepares or observation
        else:
            files[path].add(observation)
    return [script, *files.values()]


def _is_script(observation: Observation) -> bool:
    return observation.kind.startswith("script.")


def _with_most(
    files: Iterable[_Seen], what: Callable[[_Seen], Mapping[str, Observation]]
) -> list[_Seen]:
    """Those that have some, the ones with the most different ones first."""
    return sorted((seen for seen in files if what(seen)), key=lambda seen: -len(what(seen)))


def _shown(named: Mapping[str, Observation], seen: _Seen | None) -> list[Observation]:
    """The network last, and always among those that are shown."""
    sends = seen.sends() if seen else None
    return [*list(named.values())[: _MAX_EVIDENCE - 1], *([sends] if sends else [])]


def _names(signal: _Signal, files: Iterable[_Seen]) -> str:
    if signal.capability is Capability.ALL_VARIABLES:
        return ""  # the detail says what is done with them
    names = dict.fromkeys(name for f in files for name in f.of(signal.capability) if name)
    return f" ({_some(names)})" if names else ""


def _some(names: Iterable[str]) -> str:
    names = list(names)
    more = f" and {len(names) - _MAX_NAMED} more" if len(names) > _MAX_NAMED else ""
    return ", ".join(names[:_MAX_NAMED]) + more


def _evidence(groups: Iterable[Iterable[Observation]]) -> list[Evidence]:
    evidence = dict.fromkeys(evidence_of(o) for group in groups for o in group)
    return list(evidence)[:_MAX_EVIDENCE]
