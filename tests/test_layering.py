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
        "cv2",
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
    "domain": frozenset(
        {
            "sqlalchemy",
            "alembic",
            "fastapi",
            "starlette",
            "pydantic",
            "httpx",
            "jwt",
            "app.db",
            "app.routers",
            "app.services",
            "app.schemas",
            "app.security",
            "app.repositories",
            "app.models",
            "app.storage",
            "app.config",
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
    "storage": frozenset(
        {
            "fastapi",
            "starlette",
            "sqlalchemy",
            "alembic",
            "app.routers",
            "app.services",
            "app.db",
            "app.repositories",
            "app.models",
            "app.schemas",
            "app.config",
        }
    ),
}


def _package_parts_for_file(file_label: str, layer: str | None) -> list[str]:
    """Derive the Python package parts for relative-import resolution."""
    normalized = file_label.replace("\\", "/").lstrip("./")
    path = Path(normalized)
    parts = list(path.parts)
    if parts and parts[0] == "app":
        if parts[-1] == "__init__.py":
            return parts[:-1]
        return parts[:-1]
    if layer:
        return ["app", layer]
    return ["app"]


def _extract_imported_modules(
    source: str,
    package_parts: list[str] | None = None,
) -> list[str]:
    """Extract imported module targets, resolving relative imports and qualified members."""
    tree = ast.parse(source)
    pkg = list(package_parts) if package_parts is not None else ["app"]
    modules: list[str] = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                modules.append(alias.name)
        elif isinstance(node, ast.ImportFrom):
            level = node.level or 0
            if level > 0:
                ascend = level - 1
                if ascend == 0:
                    base_parts = list(pkg)
                elif ascend < len(pkg):
                    base_parts = list(pkg[:-ascend])
                else:
                    base_parts = []
            else:
                base_parts = []

            if node.module:
                module_parts = base_parts + node.module.split(".")
                base_mod = ".".join(module_parts)
                modules.append(base_mod)
                for alias in node.names:
                    if alias.name != "*":
                        modules.append(f"{base_mod}.{alias.name}")
            else:
                if base_parts:
                    modules.append(".".join(base_parts))
                for alias in node.names:
                    if alias.name != "*":
                        modules.append(".".join(base_parts + [alias.name]))

    return modules


def _matches_prefix(module: str, banned: str) -> bool:
    return module == banned or module.startswith(f"{banned}.")


def check_source_layering(layer: str | None, source: str, file_label: str) -> list[str]:
    """Return a list of layering violation messages for a Python source string."""
    violations: list[str] = []
    package_parts = _package_parts_for_file(file_label, layer)
    imported = _extract_imported_modules(source, package_parts=package_parts)
    for mod in imported:
        for banned in GLOBAL_BANNED_IMPORTS:
            if _matches_prefix(mod, banned):
                if banned == "grainvision_core" and file_label in {
                    "app/core_adapter/grainvision_qc.py",
                    "app/core_adapter/grainvision_results.py",
                    "app/core_adapter/runtime.py",
                    "app/core_adapter/sync_json.py",
                }:
                    continue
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
    router_violations = check_source_layering("routers", bad_router, "app/routers/synthetic.py")
    assert any("sqlalchemy" in v for v in router_violations)
    assert any("app.db" in v for v in router_violations)

    bad_service = "from fastapi import HTTPException\n"
    service_violations = check_source_layering("services", bad_service, "app/services/synthetic.py")
    assert any("fastapi" in v for v in service_violations)

    bad_storage = "from app.config import Settings\nimport sqlalchemy\n"
    storage_violations = check_source_layering("storage", bad_storage, "app/storage/synthetic.py")
    assert any("app.config" in v for v in storage_violations)
    assert any("sqlalchemy" in v for v in storage_violations)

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


def test_relative_and_member_import_bypasses_are_detected() -> None:
    """Detect relative imports (levels 1-3), `from app import db`, and aliased imports (GV-A02)."""
    # Level 2 relative import from app/routers/x.py -> app.db.engine
    rel_level2 = check_source_layering(
        "routers",
        "from ..db import engine\n",
        "app/routers/x.py",
    )
    assert any("app.db" in v for v in rel_level2)

    # Level 3 relative import from app/routers/v1/x.py -> app.db.engine
    rel_level3 = check_source_layering(
        "routers",
        "from ...db import engine\n",
        "app/routers/v1/x.py",
    )
    assert any("app.db" in v for v in rel_level3)

    # Level 3 relative import without module name -> app.db
    rel_level3_bare = check_source_layering(
        "routers",
        "from ... import db\n",
        "app/routers/v1/x.py",
    )
    assert any("app.db" in v for v in rel_level3_bare)

    # `from app import db` member import
    from_app_db = check_source_layering(
        "routers",
        "from app import db\n",
        "app/routers/v1/x.py",
    )
    assert any("app.db" in v for v in from_app_db)

    # Aliased imports
    aliased = check_source_layering(
        "routers",
        "import sqlalchemy as sa\nimport app.db as database\nfrom app import db as db_mod\n",
        "app/routers/v1/x.py",
    )
    assert any("sqlalchemy" in v for v in aliased)
    assert sum("app.db" in v for v in aliased) >= 2


def test_relative_import_parent_resolution_levels_1_2_3() -> None:
    """Verify exact parent package resolution for levels 1, 2, and 3."""
    pkg = _package_parts_for_file("app/routers/v1/x.py", "routers")
    assert pkg == ["app", "routers", "v1"]

    level1 = _extract_imported_modules("from . import db\n", package_parts=pkg)
    assert "app.routers.v1.db" in level1
    assert "app.db" not in level1

    level2 = _extract_imported_modules("from .. import helpers\n", package_parts=pkg)
    assert "app.routers.helpers" in level2

    level3 = _extract_imported_modules("from ... import db\n", package_parts=pkg)
    assert "app.db" in level3


def test_allowed_sibling_and_layer_imports_pass() -> None:
    """Allowed router imports (schemas, services, errors, same-package sibling) pass."""
    good_router = (
        "from app.errors import AppError\n"
        "from app.schemas.health import HealthResponse\n"
        "from app.services.health import check_health\n"
        "from ...schemas import health as health_schema\n"
        "from ...services import health as health_service\n"
        "from . import health\n"
    )
    violations = check_source_layering("routers", good_router, "app/routers/v1/x.py")
    assert violations == []
