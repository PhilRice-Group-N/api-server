"""Database reachability and Alembic revision inspection for /v1/health."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import Engine, text
from sqlalchemy.exc import SQLAlchemyError

_REPO_ROOT = Path(__file__).resolve().parents[2]
_DEFAULT_ALEMBIC_INI = _REPO_ROOT / "alembic.ini"


@dataclass(frozen=True)
class DatabaseHealthStatus:
    """Result of checking database connectivity and Alembic revision state."""

    reachable: bool
    current_revision: str | None
    head_revision: str | None
    up_to_date: bool


def get_alembic_head_revision(alembic_ini_path: Path | None = None) -> str | None:
    """Read the head revision ID from the local Alembic script directory."""
    ini_path = alembic_ini_path or _DEFAULT_ALEMBIC_INI
    if not ini_path.exists():
        return None
    cfg = Config(str(ini_path))
    script_location = cfg.get_main_option("script_location")
    if script_location and not Path(script_location).is_absolute():
        cfg.set_main_option("script_location", str((ini_path.parent / script_location).resolve()))
    script_dir = ScriptDirectory.from_config(cfg)
    return script_dir.get_current_head()


def check_database_health(
    engine: Engine,
    *,
    alembic_ini_path: Path | None = None,
) -> DatabaseHealthStatus:
    """Check DB connectivity and compare current Alembic revision against script head."""
    head_revision = get_alembic_head_revision(alembic_ini_path)
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
            version_schema = "public" if engine.dialect.name == "postgresql" else None
            migration_ctx = MigrationContext.configure(
                conn, opts={"version_table_schema": version_schema}
            )
            current_revision = migration_ctx.get_current_revision()
    except (SQLAlchemyError, OSError):
        return DatabaseHealthStatus(
            reachable=False,
            current_revision=None,
            head_revision=head_revision,
            up_to_date=False,
        )

    up_to_date = head_revision is not None and current_revision == head_revision
    return DatabaseHealthStatus(
        reachable=True,
        current_revision=current_revision,
        head_revision=head_revision,
        up_to_date=up_to_date,
    )
