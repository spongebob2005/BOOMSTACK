"""
cli.py
------
Step 1 of the build order: CLI skeleton.

Commands wired up (per the approved build plan):
  boomstack install npm <package>
  boomstack install pip <package>
  boomstack ai audit <logfile>     -> stub, built in a later step
  boomstack plugin add / list      -> stub, built once the scorer exists
"""

import click

from . import interceptor

PLUGINS_NOT_BUILT_YET = (
    "Plugin system isn't wired up yet \u2014 that's Step 5 (generalize into the "
    "plugin interface), which comes after the first hard-coded scorer (Step 3)."
)


@click.group()
@click.version_option(version="0.1.0", prog_name="boomstack")
def main():
    """BOOM STACK \u2014 a unified pre-execution risk gate for packages and AI API calls."""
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
    """Scan a proxy/DNS/API log for unapproved AI endpoints. (Step 4 \u2014 not built yet.)"""
    click.echo(f"[boomstack] ai audit is a stub for now \u2014 would scan: {logfile}")
    click.echo("[boomstack] this ships in Step 4 (Shadow AI log analysis)")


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
