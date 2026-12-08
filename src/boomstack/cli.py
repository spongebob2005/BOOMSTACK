"""Command-line entry point for BoomStack.

Commands:
  boomstack install npm <package>
  boomstack install pip <package>
  boomstack ai audit <logfile>     (not implemented yet)
  boomstack plugin add / list      (not implemented yet)
"""

import click

from . import __version__, interceptor

PLUGINS_NOT_BUILT_YET = "The plugin system is not available in this version yet."


@click.group()
@click.version_option(version=__version__, prog_name="boomstack")
def main():
    """BOOM STACK: a pre-install security gate for npm packages."""
    pass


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
