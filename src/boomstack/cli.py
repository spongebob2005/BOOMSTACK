"""Command-line entry point for BoomStack.

Commands:
  boomstack scan <spec | ./file> [--pm npm|pip] [--python PATH] [--json] [--json-out FILE] [--ci]
  boomstack install npm <spec> [--execute] [--yes-warn] [--json] [--json-out FILE] [--ci]
  boomstack install pip <name>     (PyPI metadata only; pip installs are not gated)
  boomstack ai audit <logfile>     (not implemented yet)
  boomstack plugin list            (built-in plugins; adding plugins is not supported yet)
"""

import sys

import click

from . import __version__
from .commands import install, plugin, scan


@click.group()
@click.version_option(version=__version__, prog_name="boomstack")
def main():
    """BOOM STACK: a pre-install security gate for packages."""
    # A report quotes package text, which can hold any character, while the output may have a
    # small character set (cp1252 for a pipe on Windows). What it lacks is shown as an escape;
    # by default it would be an error, and a traceback would replace the verdict and exit code.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")


main.add_command(scan)
main.add_command(install)
main.add_command(plugin)


@main.group()
def ai():
    """Shadow AI detection commands."""
    pass


@ai.command("audit")
@click.argument("logfile", type=click.Path(exists=True))
def ai_audit(logfile):
    """Scan a proxy/DNS/API log for unapproved AI endpoints (not implemented yet)."""
    click.echo(f"[boomstack] ai audit is not implemented yet; would scan: {logfile}")


if __name__ == "__main__":
    main()
