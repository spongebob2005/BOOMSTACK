"""Command-line entry point for BoomStack.

Commands:
  boomstack scan <spec | ./file.tgz> [--json] [--json-out FILE] [--ci]
  boomstack install npm <spec> [--execute] [--yes-warn] [--json] [--json-out FILE] [--ci]
  boomstack install pip <name>     (PyPI metadata only; pip installs are not gated)
  boomstack ai audit <logfile>     (not implemented yet)
  boomstack plugin list            (built-in plugins; adding plugins is not supported yet)
"""

import functools
import os
import sys
from pathlib import Path

import click

from . import __version__, audit, installer
from .acquisition.acquire import LocalFileError
from .acquisition.fetch import FetchError, NotFound, RequestsFetcher
from .config import ConfigError, load_config
from .ecosystems import pypi
from .ecosystems.npm.registry import PackageNotFound, VersionNotFound
from .ecosystems.npm.spec import SpecError
from .plugins.registry import builtin_plugins
from .policy.engine import PolicyError, detect_mode, load_policy
from .report import (
    EXIT_ALLOWED,
    EXIT_INSTALL_FAILED,
    EXIT_INTERNAL_ERROR,
    EXIT_USAGE_ERROR,
    as_install_report,
    build_report,
    dump_report,
    render_text,
    terminal_safe,
)
from .scan import classify_target, run_scan

# Errors the person running the command must fix; all exit with the usage-error code.
_USAGE_ERRORS = (
    SpecError,
    PackageNotFound,
    VersionNotFound,
    LocalFileError,
    ConfigError,
    PolicyError,
)

PLUGINS_NOT_BUILT_YET = "third-party plugins are not supported in this version"
_YES = ("y", "yes")
_WARN_SUMMARY_FINDINGS = 3


@click.group()
@click.version_option(version=__version__, prog_name="boomstack")
def main():
    """BOOM STACK: a pre-install security gate for npm packages."""
    pass


def _audit_error(
    log_path: Path, command: str, target: str, mode, code: int, error: BaseException
) -> None:
    try:
        audit.append(audit.error_event(command, target, mode, code, error), log_path)
    except (OSError, RuntimeError) as exc:
        reason = exc.strerror if isinstance(exc, OSError) and exc.strerror else type(exc).__name__
        click.echo(f"boomstack: warning: could not write the audit event: {reason}", err=True)


def _fail(code: int, message: str) -> None:
    click.echo(f"boomstack: {terminal_safe(message)}", err=True)
    raise SystemExit(code)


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
                _audit_error(log_path, command, target, mode, EXIT_USAGE_ERROR, exc)
                _fail(EXIT_USAGE_ERROR, message)
            # npm has already run, so the exit code must keep saying what the install did.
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


@main.command()
@click.argument("target")
@_report_options
def scan(target, as_json, json_out, ci_flag, no_color, policy_path, config_path):
    """Scan an npm package (name[@version|@tag]) or a local .tgz without installing it.

    Exit codes: 0 allow, 1 internal error, 2 usage error, 3 warn (not confirmed),
    4 block.
    """
    log_path = audit.default_log_path()
    mode = None
    try:
        mode = detect_mode(ci_flag, os.environ)
        config = load_config(config_path)
        policy = load_policy(policy_path)
        run = run_scan(target, config, policy, mode)
        report = build_report(run, config, policy)
    except KeyboardInterrupt as exc:
        # KeyboardInterrupt is not an Exception, so without this branch a cancelled scan would
        # leave no audit event.
        _audit_error(log_path, "scan", target, mode, EXIT_INTERNAL_ERROR, exc)
        _fail(EXIT_INTERNAL_ERROR, "interrupted; nothing was installed")
    except _USAGE_ERRORS as exc:
        _audit_error(log_path, "scan", target, mode, EXIT_USAGE_ERROR, exc)
        _fail(EXIT_USAGE_ERROR, str(exc))
    except Exception as exc:  # noqa: BLE001 - any other failure is a bug, reported as such
        _audit_error(log_path, "scan", target, mode, EXIT_INTERNAL_ERROR, exc)
        _fail(EXIT_INTERNAL_ERROR, f"internal error: {type(exc).__name__}: {exc}")

    _record_and_emit(
        report, log_path, as_json, json_out, no_color, command="scan", target=target, mode=mode
    )


@main.group()
def install():
    """Scan a package, then install it only if the policy allows it."""
    pass


def _interactive() -> bool:
    return sys.stdin.isatty() and sys.stderr.isatty()


def _warn_summary(report) -> str:
    s = terminal_safe
    package = report["package"] or {}
    risk = report["risk"]
    lines = [
        f"WARN: {s(str(package.get('name')))}@{s(str(package.get('version')))}, "
        f"risk {risk['score']:.2f} (band {risk['band']}), "
        f"rule {s(report['decision']['rule_id'])}",
    ]
    for finding in report["findings"][:_WARN_SUMMARY_FINDINGS]:
        location = finding["evidence"][0]["location"] if finding["evidence"] else ""
        severity = (finding["severity"] or "info").upper()
        lines.append(f"  {severity:<8} {s(finding['signal_id'] or '')}  {s(location)}")
    return "\n".join(lines)


def _confirm_warn(report, mode: str, execute: bool, yes_warn: bool) -> bool | None:
    """The answer to a Warn: None when nobody needs to answer, else whether to install."""
    if report["decision"]["action"] != "warn" or not execute:
        return None
    if not installer.installable(report["package"]):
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
    try:
        answer = click.prompt("Install anyway? [y/N]", default="", show_default=False, err=True)
    except click.Abort:
        return False
    return answer.strip().lower() in _YES


@install.command("npm")
@click.argument("package")
@click.option(
    "--execute",
    is_flag=True,
    help="Install after an Allow (or a confirmed Warn), with install scripts disabled. "
    "Without it, only show what would be installed.",
)
@click.option(
    "--yes-warn",
    is_flag=True,
    help="Accept a Warn without asking (developer mode only; in CI the policy decides).",
)
@_report_options
def install_npm(
    package, execute, yes_warn, as_json, json_out, ci_flag, no_color, policy_path, config_path
):
    """Scan an npm package, then install that exact version if the policy allows it.

    Exit codes: 0 allowed (and, with --execute, installed), 1 internal error, 2 usage error,
    3 warn not confirmed, 4 block, 5 install failed or integrity alarm.
    """
    log_path = audit.default_log_path()
    project = Path.cwd()
    mode = None
    try:
        mode = detect_mode(ci_flag, os.environ)
        config = load_config(config_path)
        policy = load_policy(policy_path)
        if classify_target(package).kind == "local":
            raise installer.InstallError(
                "install takes a registry package such as express@5.2.1; use "
                "`boomstack scan` for a local file",
                "usage",
            )
        npm = None
        if execute:
            # Checked before the scan, so a missing project or npm fails fast.
            installer.require_project(project)
            npm = installer.find_npm(project, os.environ)
        run = run_scan(package, config, policy, mode)
        report = build_report(run, config, policy)
        confirmed = _confirm_warn(report, mode, execute, yes_warn)
        outcome = installer.gate(
            report["decision"]["action"],
            confirmed,
            report["package"],
            execute=execute,
            registry=config.registry,
            project=project,
            timeout_s=config.limits.npm_install_timeout_s,
            npm=npm,
            environ=os.environ,
        )
        as_install_report(report, outcome)
    except KeyboardInterrupt as exc:
        # npm may have been stopped half way, so the interruption is recorded like any failure.
        _audit_error(log_path, "install", package, mode, EXIT_INTERNAL_ERROR, exc)
        _fail(EXIT_INTERNAL_ERROR, "interrupted; the install may be incomplete")
    except installer.InstallError as exc:
        code = EXIT_USAGE_ERROR if exc.kind == "usage" else EXIT_INSTALL_FAILED
        _audit_error(log_path, "install", package, mode, code, exc)
        _fail(code, str(exc))
    except _USAGE_ERRORS as exc:
        _audit_error(log_path, "install", package, mode, EXIT_USAGE_ERROR, exc)
        _fail(EXIT_USAGE_ERROR, str(exc))
    except Exception as exc:  # noqa: BLE001 - any other failure is a bug, reported as such
        _audit_error(log_path, "install", package, mode, EXIT_INTERNAL_ERROR, exc)
        _fail(EXIT_INTERNAL_ERROR, f"internal error: {type(exc).__name__}: {exc}")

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


@install.command("pip")
@click.argument("package")
def install_pip(package):
    """Show a PyPI project's metadata. pip installs are not gated yet: nothing is installed."""
    try:
        pypi.normalise(package)  # refuse a bad name before any network set-up
        limits = load_config().limits
        fetcher = RequestsFetcher(
            pypi.PYPI,
            connect_timeout_s=limits.connect_timeout_s,
            read_timeout_s=limits.read_timeout_s,
        )
        meta = pypi.fetch_metadata(package, fetcher)
    except pypi.PypiNameError as exc:
        _fail(EXIT_USAGE_ERROR, str(exc))
    except NotFound:
        _fail(EXIT_USAGE_ERROR, f"PyPI has no project named {package!r}")
    except FetchError as exc:
        _fail(EXIT_INTERNAL_ERROR, f"could not fetch the PyPI metadata: {exc}")

    s = terminal_safe
    rows = (
        ("latest version", meta["latest_version"]),
        ("summary", meta["summary"]),
        ("author", meta["author"]),
        ("releases", meta["releases"]),
        ("dependencies", meta["dependencies"]),
        ("home page", meta["home_page"]),
    )
    click.echo(f"BOOM STACK install pip: {s(meta['name'])} (PyPI metadata only)")
    for label, value in rows:
        click.echo(f"  {label:<15}: {s(str(value)) if value is not None else '-'}")
    click.echo(
        "pip installs are not gated in this version: installing a Python package can run its "
        "build code, and BoomStack has no analyser for Python packages yet. Nothing was installed."
    )


@main.group()
def ai():
    """Shadow AI detection commands."""
    pass


@ai.command("audit")
@click.argument("logfile", type=click.Path(exists=True))
def ai_audit(logfile):
    """Scan a proxy/DNS/API log for unapproved AI endpoints (not implemented yet)."""
    click.echo(f"[boomstack] ai audit is not implemented yet; would scan: {logfile}")


@main.group()
def plugin():
    """Manage risk-scorer plugins."""
    pass


@plugin.command("add")
@click.argument("name")
def plugin_add(name):
    """Add a third-party plugin (not available yet)."""
    click.echo(f"boomstack: cannot add {terminal_safe(name)!r}: {PLUGINS_NOT_BUILT_YET}", err=True)
    raise SystemExit(EXIT_USAGE_ERROR)


@plugin.command("list")
def plugin_list():
    """List the plugins every scan runs."""
    for item in builtin_plugins():
        kind = "mandatory" if item.mandatory else "optional"
        click.echo(f"{item.id:<18} {item.version:<8} {kind:<10} {item.summary}")
    click.echo(
        "A mandatory plugin that fails makes the scan incomplete; an optional one is "
        "reported and skipped."
    )


if __name__ == "__main__":
    main()
