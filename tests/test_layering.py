"""Architectural layering enforcement tests (backend-structure.md §5.3 + Ruff TID251)."""

from __future__ import annotations

import ast
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
APP_DIR = REPO_ROOT / "app"

GLOBAL_BANNED_IMPORTS: frozenset[str] = frozenset(
    {
        "torch",
        "supabase",
        "argon2",
        "jwt",
        "grainvision_core",
    }
)

LAYER_FORBIDDEN_IMPORTS: dict[str, frozenset[str]] = {
    "routers": frozenset(
        {
            "sqlalchemy",
            "alembic",
            "app.db",
            "app.repositories",
            "app.models",
            "app.storage",
            "app.core_adapter",
            "grainvision_core",
        }
    ),
    "services": frozenset(
        {
            "fastapi",
            "starlette",
            "app.routers",
        }
    ),
    "db": frozenset(
        {
            "fastapi",
            "starlette",
            "app.routers",
            "app.services",
        }
    ),
    "schemas": frozenset(
        {
            "fastapi",
            "sqlalchemy",
            "alembic",
            "app.db",
            "app.routers",
            "app.services",
        }
    ),
}


def _extract_imported_modules(source: str) -> list[str]:
    tree = ast.parse(source)
    modules: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                modules.append(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            modules.append(node.module)
    return modules


def _matches_prefix(module: str, banned: str) -> bool:
    return module == banned or module.startswith(f"{banned}.")


def check_source_layering(layer: str | None, source: str, file_label: str) -> list[str]:
    """Return a list of layering violation messages for a Python source string."""
    violations: list[str] = []
    imported = _extract_imported_modules(source)
    for mod in imported:
        for banned in GLOBAL_BANNED_IMPORTS:
            if _matches_prefix(mod, banned):
                violations.append(f"{file_label}: globally forbidden import '{mod}'")
        if layer and layer in LAYER_FORBIDDEN_IMPORTS:
            for banned in LAYER_FORBIDDEN_IMPORTS[layer]:
                if _matches_prefix(mod, banned):
                    violations.append(
                        f"{file_label}: layer '{layer}' must not import "
                        f"'{mod}' (banned: '{banned}')"
                    )
    return violations


def _detect_layer(py_file: Path) -> str | None:
    rel_parts = py_file.relative_to(APP_DIR).parts
    if len(rel_parts) >= 2:
        return rel_parts[0]
    return None


def test_app_obeys_layering_rules() -> None:
    violations: list[str] = []
    for py_file in sorted(APP_DIR.rglob("*.py")):
        layer = _detect_layer(py_file)
        source = py_file.read_text(encoding="utf-8")
        violations.extend(check_source_layering(layer, source, str(py_file.relative_to(REPO_ROOT))))

    assert violations == [], "Layering violations found:\n" + "\n".join(violations)


def test_deliberate_forbidden_import_is_detected(tmp_path: Path) -> None:
    """Prove that both the AST layering checker and Ruff TID251 catch forbidden imports."""
    bad_router = "import sqlalchemy\nfrom app.db.engine import create_db_engine\n"
    router_violations = check_source_layering("routers", bad_router, "synthetic_router.py")
    assert any("sqlalchemy" in v for v in router_violations)
    assert any("app.db" in v for v in router_violations)

    bad_service = "from fastapi import HTTPException\n"
    service_violations = check_source_layering("services", bad_service, "synthetic_service.py")
    assert any("fastapi" in v for v in service_violations)

    bad_torch = tmp_path / "bad_torch_import.py"
    bad_torch.write_text("import torch\n", encoding="utf-8")
    ruff_bin = Path(sys.executable).parent / "ruff"
    result = subprocess.run(
        [str(ruff_bin), "check", "--config", str(REPO_ROOT / "pyproject.toml"), str(bad_torch)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode != 0
    assert "TID251" in result.stdout
