"""The package gate's commands, ``scan``, ``install`` and ``plugin``, and ``dashboard``."""

import functools
import os
import re
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Literal

import click

from . import audit, share
from .acquisition.acquire import look_up
from .acquisition.fetch import FetchError
from .acquisition.pipeline import LocalFileError
from .asked import Asked, AskedBun, AskedNpm, AskedPip
from .config import Config, ConfigError, load_config
from .deadline import Deadline
from .ecosystems.errors import PackageNotFound, RegistryError, SpecError, VersionNotFound
from .ecosystems.npm.spec import PackageSpec
from .ecosystems.npm.spec import parse_spec as parse_package_spec
from .ecosystems.pypi.environment import PythonNotUsable, find_environment
from .ecosystems.pypi.spec import parse_spec
from .installers.bun import find_bun
from .installers.bun_install import BunInstaller
from .installers.bun_plan import plan_install as plan_bun_install
from .installers.conflicts import find_conflicts
from .installers.gate import Installer, InstallError, gate
from .installers.node_project import require_project
from .installers.npm import find_npm
from .installers.npm_install import NpmInstaller
from .installers.npm_plan import plan_install as plan_npm_install
from .installers.pip_check import find_package_folders
from .installers.pip_install import PipInstaller, read_installed_packages
from .installers.pip_plan import plan_install
from .installers.plan import InstallPlan
from .models import Mode, PackageManager
from .plugins import store
from .plugins.base import Plugin
from .plugins.external import ExternalPlugin
from .plugins.registry import builtin_plugins
from .policy.engine import Policy, PolicyError, detect_mode, load_policy
from .report import (
    EXIT_ALLOWED,
    EXIT_INSTALL_FAILED,
    EXIT_INTERNAL_ERROR,
    EXIT_USAGE_ERROR,
    as_install_report,
    build_report,
    conflict_lines,
    dump_report,
    render_text,
    terminal_safe,
)
from .scan import classify_target, default_fetcher, run_scan
from .tree import PackageScan, scan_plan
from .tree_report import FILES_OF_ANOTHER_PACKAGE, build_tree_report

# Errors the person running the command must fix; all exit with the usage-error code.
_USAGE_ERRORS = (
    SpecError,
    PackageNotFound,
    VersionNotFound,
    LocalFileError,
    ConfigError,
    PolicyError,
    PythonNotUsable,
    store.PluginStoreError,
)

_YES = ("y", "yes")
_SEND_EVERY_S = 5
_WARN_SUMMARY_REASONS = 4
_NO_LOCAL_FILES = (
    "install takes a registry package such as {}; use `boomstack scan{}` for a local file"
)


def _audit_error(
    log_path: Path,
    command: str,
    manager: PackageManager,
    target: str,
    mode,
    code: int,
    error: BaseException,
) -> None:
    try:
        audit.append(audit.error_event(command, manager, target, mode, code, error), log_path)
    except (OSError, RuntimeError) as exc:
        reason = exc.strerror if isinstance(exc, OSError) and exc.strerror else type(exc).__name__
        click.echo(f"boomstack: warning: could not write the audit event: {reason}", err=True)


def _fail(code: int, message: str) -> None:
    click.echo(f"boomstack: {terminal_safe(message)}", err=True)
    raise SystemExit(code)


@dataclass(slots=True)
class _Progress:
    """How far a run has come, for a message about what Ctrl+C can have left behind."""

    may_have_installed: bool = False


@contextmanager
def _failures_recorded(
    log_path: Path, command: str, manager: PackageManager, target: str, mode: Mode
) -> Iterator[_Progress]:
    """End the run with an audit event and a message for whatever prevents a report."""
    progress = _Progress()

    def fail(code: int, error: BaseException, message: str) -> None:
        _audit_error(log_path, command, manager, target, mode, code, error)
        _fail(code, message)

    try:
        yield progress
    except KeyboardInterrupt as exc:
        # Not an Exception, so without this branch a cancelled run would leave no audit event.
        incomplete = "the install may be incomplete"
        left = incomplete if progress.may_have_installed else "nothing was installed"
        fail(EXIT_INTERNAL_ERROR, exc, f"interrupted; {left}")
    except InstallError as exc:
        fail(EXIT_USAGE_ERROR if exc.kind == "usage" else EXIT_INSTALL_FAILED, exc, str(exc))
    except _USAGE_ERRORS as exc:
        fail(EXIT_USAGE_ERROR, exc, str(exc))
    except Exception as exc:  # noqa: BLE001 - any other failure is a bug, reported as such
        fail(EXIT_INTERNAL_ERROR, exc, f"internal error: {type(exc).__name__}: {exc}")


def _report_options(command):
    """Options shared by every command that produces a report."""

    @click.option(
        "--json", "as_json", is_flag=True, help="Print the report/v1 JSON instead of text."
    )
    @click.option(
        "--json-out",
        type=click.Path(dir_okay=False, path_type=Path),
        help="Also write the report/v1 JSON to this file.",
    )
    @click.option("--ci", "ci_flag", is_flag=True, help="CI mode: a Warn is decided by the policy.")
    @click.option(
        "--no-color",
        is_flag=True,
        help="Plain text output (also when NO_COLOR is set or output is not a terminal).",
    )
    @click.option(
        "--policy",
        "policy_path",
        type=click.Path(dir_okay=False, path_type=Path),
        help="Policy file to use instead of the built-in one.",
    )
    @click.option(
        "--config",
        "config_path",
        type=click.Path(dir_okay=False, path_type=Path),
        help="Configuration file that overrides the built-in defaults.",
    )
    @functools.wraps(command)
    def wrapper(*args, **kwargs):
        return command(*args, **kwargs)

    return wrapper


def _record_and_emit(
    report,
    log_path: Path,
    as_json: bool,
    json_out: Path | None,
    no_color: bool,
    *,
    command: str,
    target: str,
    mode,
) -> None:
    """Write the audit event, then the report, then exit with the code the event records."""
    install = report["install"]
    installed = install is not None and install["attempted"]
    out = None
    if json_out is not None:
        # Opened before the audit event is written: a --json-out that cannot be created ends the
        # run with a usage error, and the event must record that code, not the decision's.
        try:
            out = json_out.open("w", encoding="utf-8")
        except OSError as exc:
            message = f"cannot write {json_out}: {exc.strerror}"
            if not installed:
                manager = report["package_manager"]
                _audit_error(log_path, command, manager, target, mode, EXIT_USAGE_ERROR, exc)
                _fail(EXIT_USAGE_ERROR, message)
            # Something was installed, so the exit code must keep saying what the install did.
            click.echo(f"boomstack: warning: {terminal_safe(message)}", err=True)

    # Written before any output, so the report shows whether the event was written.
    problem = audit.record(report, log_path)
    if problem is not None:
        click.echo(f"boomstack: warning: {terminal_safe(problem)}", err=True)
        if installed and report["exit_code"] == EXIT_ALLOWED:
            # Something was installed and no audit trail of it exists, so the run does not
            # report success. The install itself is not undone.
            report["exit_code"] = EXIT_INTERNAL_ERROR

    text = dump_report(report)
    if out is not None:
        try:
            with out:
                out.write(text)
        except OSError as exc:
            # The event is already written with this run's exit code, so that code stands. A
            # partial file is removed rather than left for a later step to read as a report.
            json_out.unlink(missing_ok=True)
            message = f"cannot write {json_out}: {exc.strerror}; the file was removed"
            click.echo(f"boomstack: warning: {terminal_safe(message)}", err=True)
    if as_json:
        sys.stdout.write(text)
    else:
        # click.echo also drops the styles when stdout is not a terminal.
        color = not no_color and not os.environ.get("NO_COLOR")
        click.echo(render_text(report, color=color), nl=False)
    raise SystemExit(report["exit_code"])


@click.command()
@click.argument("target")
@click.option(
    "--pm",
    "package_manager",
    type=click.Choice(["npm", "bun", "pip"]),
    default="npm",
    show_default=True,
    help="The package manager that would install the package.",
)
@click.option(
    "--python",
    "python_path",
    metavar="PATH",
    help="With --pm pip: check the file for this Python or virtual environment, not for the "
    "Python that runs BoomStack.",
)
@_report_options
def scan(
    target,
    package_manager,
    python_path,
    as_json,
    json_out,
    ci_flag,
    no_color,
    policy_path,
    config_path,
):
    """Scan a package without installing it.

    TARGET is a package on npm (name[@version|@tag]) or a local .tgz, also with --pm bun. With
    --pm pip it is a project on PyPI (name[==version]) or a local wheel or source distribution.

    Exit codes: 0 allow, 1 internal error, 2 usage error, 3 warn (not confirmed),
    4 block.
    """
    log_path = audit.default_log_path()
    mode = detect_mode(ci_flag, os.environ)
    with _failures_recorded(log_path, "scan", package_manager, target, mode):
        config = load_config(config_path)
        policy = load_policy(policy_path)
        plugins = _added_plugins(config)
        python = None
        if python_path is not None:
            if package_manager != "pip":
                raise PythonNotUsable("--python needs --pm pip")
            if classify_target(target, package_manager).kind == "local":
                raise PythonNotUsable(
                    "--python chooses a file on PyPI; a local file is already one"
                )
            python = find_environment(python_path, os.environ).target
        run = run_scan(
            target,
            config,
            policy,
            mode,
            package_manager=package_manager,
            python=python,
            added_plugins=plugins,
        )
        report = build_report(run, config, policy)

    _record_and_emit(
        report, log_path, as_json, json_out, no_color, command="scan", target=target, mode=mode
    )


@click.group()
def install():
    """Scan a package, then install it only if the policy allows it."""
    pass


def _say(text: str) -> None:
    """For whoever waits. Never on stdout, which holds only the report."""
    click.echo(text, err=True)


def _interactive() -> bool:
    return sys.stdin.isatty() and sys.stderr.isatty()


def _agrees(question: str) -> bool:
    try:
        answer = click.prompt(question, default="", show_default=False, err=True)
    except click.Abort:
        return False
    return answer.strip().lower() in _YES


def _warn_summary(report) -> str:
    """Every package with a Warn, and why. Whoever says yes says it to all of them."""
    s = terminal_safe
    warned = [
        found for found in report["dependencies"] or () if found["decision"]["action"] == "warn"
    ]
    package, by = report["package"], report["decision"]["decided_by"]
    # There is no ``package`` if it was installed before. Then the Warn is about a dependency.
    is_own = by is None or (package is not None and by["name"] == package["name"])
    if is_own and report["decision"]["rule_id"] != FILES_OF_ANOTHER_PACKAGE:
        warned.insert(0, {**package, "risk": report["risk"], "decision": report["decision"]})
    lines = [f"WARN: {line}" for line in conflict_lines(report["conflicts"] or ())]
    if len(lines) > _WARN_SUMMARY_REASONS:
        rest = len(lines) - _WARN_SUMMARY_REASONS
        lines[_WARN_SUMMARY_REASONS:] = [f"WARN: {rest} more like these (see the report)"]
    for found in warned:
        risk = found["risk"]
        lines.append(
            f"WARN: {s(found['name'])}@{s(found['version'])}, "
            f"risk {risk['score']:.2f} (band {risk['band']}), "
            f"rule {s(found['decision']['rule_id'])}"
        )
        reasons = [f"incomplete: {reason}" for reason in risk["incomplete_reasons"]]
        lines += [
            f"  - {s(reason)}" for reason in [*reasons, *risk["reasons"]][:_WARN_SUMMARY_REASONS]
        ]
    return "\n".join(lines)


def _confirm_warn(
    report, installer: Installer, mode: str, execute: bool, yes_warn: bool
) -> bool | None:
    """The answer to a Warn: None when nobody needs to answer, else whether to install."""
    if report["decision"]["action"] != "warn" or not execute:
        return None
    if installer.obstacle:
        # The gate refuses this package whatever the answer, so nobody is asked.
        return None
    if mode == "ci":
        # The policy decides a Warn in CI; one left as a Warn there is never confirmed.
        return False
    if yes_warn:
        return True
    if not _interactive():
        return False
    click.echo(_warn_summary(report), err=True)
    return _agrees("Install anyway? [y/N]")


def _pass_gate(report, installer: Installer, mode: Mode, execute: bool, yes_warn: bool) -> None:
    """Install, or not, and turn the report of the scan into the report of the install."""
    confirmed = _confirm_warn(report, installer, mode, execute, yes_warn)
    outcome = gate(report["decision"]["action"], confirmed, installer, execute=execute)
    as_install_report(report, outcome)


def _install_options(what_execute_does: str):
    """Options shared by the installs of every package manager."""

    def add(command):
        command = click.option(
            "--yes-warn",
            is_flag=True,
            help="Accept a Warn without asking (developer mode only; in CI the policy decides).",
        )(command)
        return click.option(
            "--execute",
            is_flag=True,
            help=f"{what_execute_does} Without it, only show what would be installed.",
        )(command)

    return add


_SCANNED_FILES_ONLY = _install_options(
    "Install after an Allow (or a confirmed Warn), only the files that were scanned and with "
    "install scripts disabled."
)


@install.command("npm")
@click.argument("package")
@_SCANNED_FILES_ONLY
@_report_options
def install_npm(package, **options):
    """Scan an npm package and all it needs, then install them if the policy allows it.

    PACKAGE is name, name@version or name@tag. It is installed into the project in this folder.
    npm works out which packages are needed; each of them is scanned, and the strictest decision
    is the one for all. Settings in an .npmrc are not used.

    Exit codes: 0 allowed (and, with --execute, installed), 1 internal error, 2 usage error,
    3 warn not confirmed, 4 block, 5 install failed or integrity alarm.
    """
    _install_into_project(package, "npm", **options)


@install.command("bun")
@click.argument("package")
@_SCANNED_FILES_ONLY
@_report_options
def install_bun(package, **options):
    """Scan an npm package and all it needs, then let Bun install them if the policy allows it.

    PACKAGE is name, name@version or name@tag. It is installed into the project in this folder.
    Bun works out which packages are needed; each of them is scanned, and the strictest decision
    is the one for all. Settings in a bunfig.toml, .npmrc or .env are not used.

    Exit codes: 0 allowed (and, with --execute, installed), 1 internal error, 2 usage error,
    3 warn not confirmed, 4 block, 5 install failed or integrity alarm.
    """
    _install_into_project(package, "bun", **options)


def _install_into_project(
    package: str,
    manager: Literal["npm", "bun"],
    *,
    execute: bool,
    yes_warn: bool,
    as_json: bool,
    json_out: Path | None,
    ci_flag: bool,
    no_color: bool,
    policy_path: Path | None,
    config_path: Path | None,
) -> None:
    log_path = audit.default_log_path()
    project = Path.cwd()
    mode = detect_mode(ci_flag, os.environ)
    with _failures_recorded(log_path, "install", manager, package, mode) as progress:
        started = time.perf_counter()
        config = load_config(config_path)
        policy = load_policy(policy_path)
        plugins = _added_plugins(config)
        if classify_target(package, manager).kind == "local":
            option = "" if manager == "npm" else f" --pm {manager}"
            raise InstallError(_NO_LOCAL_FILES.format("express@5.2.1", option), "usage")
        spec = parse_package_spec(package)
        timeout_s = config.limits.npm_install_timeout_s
        plan = _plan_for_project(manager, spec, project, config, timeout_s)
        asked = (AskedNpm if manager == "npm" else AskedBun)(spec, config.registry)
        scans = _scan_with_progress(asked, plan.install, config, policy, mode, plugins)
        report = build_tree_report(
            asked,
            plan.install,
            scans,
            config,
            policy,
            mode,
            duration_ms=int((time.perf_counter() - started) * 1000),
            replaced=plan.replaced,
            conflicts=None,  # every package has a folder of its own
        )
        make = NpmInstaller if manager == "npm" else BunInstaller
        installer = make(plan, scans, spec, project, config.registry, timeout_s, os.environ, _say)
        progress.may_have_installed = execute
        _pass_gate(report, installer, mode, execute, yes_warn)

    _record_and_emit(
        report,
        log_path,
        as_json,
        json_out,
        no_color,
        command="install",
        target=package,
        mode=mode,
    )


def _plan_for_project(
    manager: Literal["npm", "bun"],
    spec: PackageSpec,
    project: Path,
    config: Config,
    timeout_s: int,
):
    """What ``manager`` would install into ``project``: an ``NpmPlan`` or a ``BunPlan``."""
    require_project(project)
    if manager == "npm":
        name, find, plan, settings = "npm", find_npm, plan_npm_install, (".npmrc",)
    else:
        name, find, plan, settings = "Bun", find_bun, plan_bun_install, ("bunfig.toml", ".npmrc")
    program = find(project, os.environ)
    if unused := [file for file in settings if (project / file).exists()]:
        which = f"The {' and the '.join(unused)} of this project {_are(unused)} not used"
        _say(f"{which}: everything comes from {config.registry}.")
    _say(f"Asking {name} what {spec} needs ...")
    try:
        return plan(
            spec,
            project,
            program,
            registry=config.registry,
            environ=os.environ,
            timeout_s=timeout_s,
        )
    except InstallError as exc:
        if exc.kind == "usage":
            raise
        # Every version has its own words for a package that does not exist. The registry tells a
        # mistyped name, which the person can correct, from everything else that can go wrong.
        fetcher = default_fetcher(config, manager, Deadline(config.limits.scan_timeout_s))
        try:
            look_up(spec, config, fetcher)
        except (PackageNotFound, VersionNotFound):
            raise
        except (FetchError, RegistryError):
            pass
        raise


def _are(names: list[str]) -> str:
    return "is" if len(names) == 1 else "are"


@install.command("pip")
@click.argument("package")
@click.option(
    "--python",
    "python_path",
    metavar="PATH",
    help="Install into this Python or virtual environment, not into the active one.",
)
@_install_options("Install after an Allow (or a confirmed Warn), only the files that were scanned.")
@_report_options
def install_pip(
    package,
    python_path,
    execute,
    yes_warn,
    as_json,
    json_out,
    ci_flag,
    no_color,
    policy_path,
    config_path,
):
    """Scan a PyPI project and all it needs, then install them if the policy allows it.

    PACKAGE is name or name==version. It is installed into the active virtual environment, or the
    Python that --python names. pip works out which packages are needed; each of them is scanned,
    and the strictest decision is the one for all. Only wheels are installed.

    Exit codes: 0 allowed (and, with --execute, installed), 1 internal error, 2 usage error,
    3 warn not confirmed, 4 block, 5 install failed or integrity alarm.
    """
    log_path = audit.default_log_path()
    mode = detect_mode(ci_flag, os.environ)
    with _failures_recorded(log_path, "install", "pip", package, mode) as progress:
        started = time.perf_counter()
        config = load_config(config_path)
        policy = load_policy(policy_path)
        plugins = _added_plugins(config)
        if classify_target(package, "pip").kind == "local":
            raise InstallError(_NO_LOCAL_FILES.format("requests==2.34.2", " --pm pip"), "usage")
        spec = parse_spec(package)
        python = find_environment(python_path, os.environ)
        # Checked before the scan, so a Python that cannot be installed into fails fast.
        folders = find_package_folders(python, os.environ, to_install=execute)
        before = read_installed_packages(folders, python)
        timeout_s = config.limits.pip_timeout_s
        _say(f"Asking pip what {spec} needs ...")
        plan = plan_install(spec, python, environ=os.environ, timeout_s=timeout_s)
        asked = AskedPip(spec, python.target)
        scans = _scan_with_progress(asked, plan, config, policy, mode, plugins)
        planned = {package.name for package in plan.packages}
        conflicts = find_conflicts(
            [(scan.package, scan.files) for scan in scans],
            functools.partial(folders.owners, besides=planned),
        )
        report = build_tree_report(
            asked,
            plan,
            scans,
            config,
            policy,
            mode,
            duration_ms=int((time.perf_counter() - started) * 1000),
            replaced={package: before.get(package.name, ()) for package in plan.packages},
            conflicts=conflicts,
        )
        installer = PipInstaller(plan, scans, python, folders, before, timeout_s, os.environ, _say)
        progress.may_have_installed = execute
        _pass_gate(report, installer, mode, execute, yes_warn)

    _record_and_emit(
        report,
        log_path,
        as_json,
        json_out,
        no_color,
        command="install",
        target=package,
        mode=mode,
    )


def _scan_with_progress(
    asked: Asked,
    plan: InstallPlan,
    config: Config,
    policy: Policy,
    mode: Mode,
    plugins: tuple[ExternalPlugin, ...],
) -> tuple[PackageScan, ...]:
    count = len(plan.packages)
    if not count:
        return ()
    # The bar is only drawn on a terminal; elsewhere the label is printed once. It says nothing
    # about the time left, as one large package can take longer than all others together.
    label = f"Scanning {count} {'package' if count == 1 else 'packages'} ..."
    with click.progressbar(
        length=count, label=label, file=sys.stderr, show_pos=True, show_eta=False
    ) as bar:
        return scan_plan(
            asked,
            plan,
            config,
            policy,
            mode,
            done=lambda package: bar.update(1),
            added_plugins=plugins,
        )


def _added_plugins(config: Config) -> tuple[ExternalPlugin, ...]:
    return store.load_added(store.default_folder(), timeout_s=config.limits.plugin_timeout_s)


@click.group()
def dashboard():
    """Send this machine's audit events to a dashboard server."""


@dashboard.command("send")
@click.option("--server", required=True, metavar="URL", help="The address of the dashboard.")
@click.option("--follow", is_flag=True, help="Go on sending new events until Ctrl+C.")
def dashboard_send(server, follow):
    """Send the audit events that the server does not have yet.

    Sent are decisions, kinds of findings, names of packages, AI services and apps. Prompts,
    answers, matched values and paths on this machine are not. The key of this machine is read from
    the environment variable BOOMSTACK_DASHBOARD_KEY; whoever runs the server makes it.

    Exit codes: 0 sent, 1 the server cannot be reached, 2 the address or the key is wrong.
    """
    key = os.environ.get("BOOMSTACK_DASHBOARD_KEY", "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{20,200}", key):
        _fail(EXIT_USAGE_ERROR, "set BOOMSTACK_DASHBOARD_KEY to the key of this machine")
    try:
        server = share.server_url(server)
    except ValueError as exc:
        _fail(EXIT_USAGE_ERROR, str(exc))
    log_path = audit.default_log_path()
    away = False
    try:
        while True:
            try:
                sent = share.send_new(log_path, log_path.with_name("sent.json"), server, key)
            except share.ServerRefused as exc:
                _fail(EXIT_USAGE_ERROR, str(exc))
            except share.ServerAway as exc:
                if not follow:
                    _fail(EXIT_INTERNAL_ERROR, str(exc))
                if not away:
                    click.echo(f"{exc}; trying again every {_SEND_EVERY_S} seconds", err=True)
                away = True
            else:
                away = False
                if sent.events or sent.refused or not follow:
                    more = f", {sent.refused} it could not read" if sent.refused else ""
                    what = "event" if sent.events == 1 else "events"
                    click.echo(f"Sent {sent.events} {what}{more}.")
            if not follow:
                return
            time.sleep(_SEND_EVERY_S)
    except KeyboardInterrupt:
        click.echo("Stopped.", err=True)


@click.group()
def plugin():
    """Manage the plugins: the checks that every scan runs."""
    pass


@contextmanager
def _store_errors() -> Iterator[None]:
    try:
        yield
    except store.PluginStoreError as exc:
        _fail(EXIT_USAGE_ERROR, str(exc))


@plugin.command("add")
@click.argument("file", type=click.Path(path_type=Path))
@click.option(
    "--mandatory/--optional",
    default=None,
    help="Whether a scan is incomplete if the plugin fails or does not cover the package. Without "
    "either, a plugin that is replaced stays what it was, and a new one is optional.",
)
@click.option("--yes", is_flag=True, help="Add it without asking.")
def plugin_add(file, mandatory, yes):
    """Add the plugin in FILE to every scan that you run from now on.

    A copy of FILE is kept, so a later change to it has no effect until it is added again. One with
    the same id is replaced. The plugin is not run now, but it runs in every scan, with your
    rights: only add code that you have read.

    Exit codes: 0 added, 2 not added.
    """
    s = terminal_safe
    with _store_errors():
        folder = store.default_folder()
        new = store.read_plugin(
            file, mandatory=bool(mandatory), timeout_s=load_config().limits.plugin_timeout_s
        )
        old = store.find(new.id, folder)
        # An option that was left out must not switch off a check that scans rely on.
        if old is not None and mandatory is None:
            new = replace(new, mandatory=old.mandatory)
        click.echo(f"{s(new.id)} {s(new.version)}: {s(new.summary)}")
        click.echo(f"  checks:  {', '.join(sorted(new.ecosystems))} packages")
        click.echo(f"  kind:    {_kind(new)}")
        click.echo(f"  sha256:  {new.sha256}")
        if old is not None:
            version = s(old.version) if old.version else "a copy that can no longer be used"
            click.echo(f"  replaces: {version}, {_kind(old)}")
        click.echo(
            "It will run in every scan. It gets a process of its own and a time limit, but that is "
            "no sandbox:\nit can read your files and use the network. Only add code that you have "
            "read.",
            err=True,
        )
        if not yes and not _interactive():
            _fail(EXIT_USAGE_ERROR, "nobody to ask; add --yes if you have read the file")
        if not yes and not _agrees("Add it? [y/N]"):
            _fail(EXIT_USAGE_ERROR, "the plugin was not added")
        store.add(new, folder)
    click.echo(f"Added {s(new.id)}. `boomstack plugin remove {s(new.id)}` takes it out again.")


def _kind(item: Plugin | store.Added) -> str:
    return "mandatory" if item.mandatory else "optional"


@plugin.command("remove")
@click.argument("plugin_id", metavar="ID")
def plugin_remove(plugin_id):
    """Take out a plugin that was added. The built-in ones always run."""
    with _store_errors():
        store.remove(plugin_id, store.default_folder())
    click.echo(f"Removed {terminal_safe(plugin_id)}.")


@plugin.command("list")
def plugin_list():
    """List the plugins every scan runs."""
    with _store_errors():
        added = _added_plugins(load_config())
        for origin, plugins in (("built-in", builtin_plugins()), ("added", added)):
            for item in plugins:
                click.echo(
                    f"{item.id:<18} {item.version:<8} {origin:<9} {_kind(item):<10} "
                    f"{terminal_safe(item.summary)}"
                )
    click.echo(
        "A mandatory plugin that fails makes the scan incomplete; an optional one is "
        "reported and skipped."
    )
