"""Architecture guard: the open-source core must not depend on enterprise code or report-only libraries."""

from __future__ import annotations

import ast
from pathlib import Path

import pqdisco

PKG = Path(pqdisco.__file__).resolve().parent
FORBIDDEN = ("pqdisco_enterprise", "api", "fastapi", "uvicorn", "starlette", "jinja2", "weasyprint", "playwright")
# Retired from core in 2.0 (moved to the enterprise plugin); must not come back as core modules.
RETIRED = ("poam", "export_poam", "drift", "export_latice", "export_pki", "export_pdf")


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            names.add(node.module)
            if node.module == "pqdisco":
                names.update(f"pqdisco.{a.name}" for a in node.names)
    return names


def _core_sources() -> list[Path]:
    return [p for p in PKG.rglob("*.py") if "_data" not in p.parts]


def test_core_has_no_forbidden_imports():
    offenders = []
    for path in _core_sources():
        for mod in _imports(path):
            root = mod.split(".")[0]
            if root in FORBIDDEN:
                offenders.append(f"{path.relative_to(PKG)}: {mod}")
    assert not offenders, "core imports enterprise/report-only modules:\n" + "\n".join(offenders)


def test_core_does_not_import_retired_modules():
    offenders = []
    for path in _core_sources():
        for mod in _imports(path):
            if mod.startswith("pqdisco.") and mod.split(".")[1] in RETIRED:
                offenders.append(f"{path.relative_to(PKG)}: {mod}")
    assert not offenders, "\n".join(offenders)
    for name in RETIRED:
        assert not (PKG / f"{name}.py").exists(), f"pqdisco/{name}.py belongs to the enterprise plugin"


def test_bundled_collectors_do_not_import_enterprise():
    offenders = []
    for path in (PKG / "_data").rglob("*.py"):
        for mod in _imports(path):
            if mod.split(".")[0] in ("pqdisco_enterprise", "api"):
                offenders.append(f"{path.relative_to(PKG)}: {mod}")
    assert not offenders, "\n".join(offenders)
