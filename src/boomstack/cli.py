"""Command-line entry point for BoomStack.

Commands:
  boomstack scan <spec | ./file.tgz> [--json] [--json-out FILE] [--ci]
  boomstack install npm <package>
  boomstack install pip <package>
  boomstack ai audit <logfile>     (not implemented yet)
  boomstack plugin add / list      (not implemented yet)
"""

import os
import sys
from pathlib import Path

import click

from . import __version__, audit, interceptor
from .acquisition.acquire import LocalFileError
from .config import ConfigError, load_config
from .ecosystems.npm.registry import PackageNotFound, VersionNotFound
from .ecosystems.npm.spec import SpecError
from .policy.engine import PolicyError, detect_mode, load_policy
from .report import (
    EXIT_INTERNAL_ERROR,
    EXIT_USAGE_ERROR,
    build_report,
    dump_report,
    render_text,
    terminal_safe,
)
from .scan import run_scan

# Errors the person running the scan must fix; all exit with the usage-error code.
_USAGE_ERRORS = (
    SpecError,
    PackageNotFound,
    VersionNotFound,
    LocalFileError,
    ConfigError,
    PolicyError,
)

PLUGINS_NOT_BUILT_YET = "The plugin system is not available in this version yet."


@click.group()
@click.version_option(version=__version__, prog_name="boomstack")
def main():
    """BOOM STACK: a pre-install security gate for npm packages."""
    pass


def _audit_error(log_path: Path, target: str, mode, code: int, error: BaseException) -> None:
    try:
        audit.append(audit.error_event("scan", target, mode, code, error), log_path)
    except (OSError, RuntimeError) as exc:
        reason = exc.strerror if isinstance(exc, OSError) and exc.strerror else type(exc).__name__
        click.echo(f"boomstack: warning: could not write the audit event: {reason}", err=True)


def _fail(code: int, message: str) -> None:
    click.echo(f"boomstack: {terminal_safe(message)}", err=True)
    raise SystemExit(code)


@main.command()
@click.argument("target")
@click.option("--json", "as_json", is_flag=True, help="Print the report/v1 JSON instead of text.")
@click.option(
    "--json-out",
    type=click.Path(dir_okay=False, path_type=Path),
    help="Also write the report/v1 JSON to this file.",
)
@click.option("--ci", "ci_flag", is_flag=True, help="CI mode: a Warn is decided by the policy.")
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
def scan(target, as_json, json_out, ci_flag, policy_path, config_path):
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
    except _USAGE_ERRORS as exc:
        _audit_error(log_path, target, mode, EXIT_USAGE_ERROR, exc)
        _fail(EXIT_USAGE_ERROR, str(exc))
    except Exception as exc:  # noqa: BLE001 - any other failure is a bug, reported as such
        _audit_error(log_path, target, mode, EXIT_INTERNAL_ERROR, exc)
        _fail(EXIT_INTERNAL_ERROR, f"internal error: {type(exc).__name__}: {exc}")

    # Written before any output, so the report shows whether the event was written. The event
    # records the scan's decision; failing to save the optional --json-out copy afterwards does
    # not change that decision.
    problem = audit.record_scan(report, log_path)
    if problem is not None:
        click.echo(f"boomstack: warning: {terminal_safe(problem)}", err=True)

    text = dump_report(report)
    if json_out is not None:
        try:
            json_out.write_text(text, encoding="utf-8")
        except OSError as exc:
            _fail(EXIT_USAGE_ERROR, f"cannot write {json_out}: {exc.strerror}")
    if as_json:
        sys.stdout.write(text)
    else:
        click.echo(render_text(report), nl=False)
    raise SystemExit(report["exit_code"])


@main.group()
def install():
    """Intercept and (eventually) score a package install."""
    pass


@install.command("npm")
@click.argument("package")
@click.option("--execute", is_flag=True, default=False,
              help="Actually run `npm install` after interception. Default is dry-run.")
def install_npm(package, execute):
    """Intercept `npm install <package>`."""
    raise SystemExit(interceptor.intercept_npm(package, execute))


@install.command("pip")
@click.argument("package")
@click.option("--execute", is_flag=True, default=False,
              help="Actually run `pip install` after interception. Default is dry-run.")
def install_pip(package, execute):
    """Intercept `pip install <package>`."""
    raise SystemExit(interceptor.intercept_pip(package, execute))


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
    click.echo(f"[boomstack] would add plugin '{name}'")
    click.echo(PLUGINS_NOT_BUILT_YET)


@plugin.command("list")
def plugin_list():
    click.echo("[boomstack] no plugins registered yet.")
    click.echo(PLUGINS_NOT_BUILT_YET)


if __name__ == "__main__":
    main()
