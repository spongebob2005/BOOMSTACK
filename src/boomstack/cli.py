"""Command-line entry point for BoomStack.

Commands:
  boomstack scan <spec | ./file> [--pm npm|bun|pip] [--python PATH] [--json] [--json-out FILE]
                                 [--ci]
  boomstack install npm <spec> [--execute] [--yes-warn] [--json] [--json-out FILE] [--ci]
  boomstack install bun <spec> [the options of install npm]
  boomstack install pip <spec> [--python PATH] [the options of install npm]
  boomstack ai serve [--port N] [--policy FILE]      (local gateway that guards AI calls)
  boomstack ai check <request.json | -> [--service ID] [--json]
  boomstack ai audit <logfile> [--json]              (AI services in a network log)
  boomstack plugin list
  boomstack plugin add <file.py> [--mandatory] [--yes]     (a check of your own, for every scan)
  boomstack plugin remove <id>
  boomstack dashboard send --server URL [--follow]   (this machine's audit events)
"""

import sys

import click

from . import __version__
from .commands import dashboard, install, plugin, scan
from .shadow_ai.commands import ai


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
main.add_command(ai)
main.add_command(dashboard)


if __name__ == "__main__":
    main()
