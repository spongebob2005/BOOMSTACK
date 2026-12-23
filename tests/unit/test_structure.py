"""The package gate and the Shadow AI audit are separate: the gate never loads the audit."""

import ast
from pathlib import Path

import boomstack

ROOT = Path(boomstack.__file__).parent
AUDIT = "shadow_ai"
# The root command is where the two meet.
SHARED = {ROOT / "cli.py"}


def imported_modules(path: Path) -> set[str]:
    """Absolute names of what a module imports, wherever in the file the import is."""
    package = ["boomstack", *path.relative_to(ROOT).parent.parts]
    names = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            names |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            base = package[: len(package) - node.level + 1] if node.level else []
            module = ".".join([*base, *([node.module] if node.module else [])])
            names |= {f"{module}.{alias.name}" for alias in node.names}
    return names


def test_the_package_gate_does_not_import_the_ai_audit():
    gate = [p for p in ROOT.rglob("*.py") if p.relative_to(ROOT).parts[0] != AUDIT]
    assert len(gate) > len(SHARED)
    offenders = [
        str(path.relative_to(ROOT))
        for path in gate
        if path not in SHARED
        and any(f"{name}.".startswith(f"boomstack.{AUDIT}.") for name in imported_modules(path))
    ]
    assert offenders == []


def test_relative_and_absolute_imports_are_recognised(tmp_path, monkeypatch):
    monkeypatch.setitem(globals(), "ROOT", tmp_path)
    module = tmp_path / "plugins" / "x.py"
    module.parent.mkdir()
    module.write_text(
        "from ..shadow_ai import logs\nfrom .. import shadow_ai\n"
        "def f():\n    import boomstack.shadow_ai.policy\n",
        encoding="utf-8",
    )
    assert imported_modules(module) == {
        "boomstack.shadow_ai.logs",
        "boomstack.shadow_ai",
        "boomstack.shadow_ai.policy",
    }
