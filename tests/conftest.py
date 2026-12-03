"""Shared pytest fixtures parametrizing database tests over SQLite and PostgreSQL."""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path

import pytest
from alembic.config import Config
from sqlalchemy import text

from alembic import command
from app.db.engine import create_db_engine, is_sqlite_url

REPO_ROOT = Path(__file__).resolve().parents[1]
ALEMBIC_INI = REPO_ROOT / "alembic.ini"
DEFAULT_TEST_POSTGRES_URL = (
    "postgresql+psycopg://gv_dev:gv_dev_local_only_not_for_prod@127.0.0.1:55432/grainvision_dev"
)


def make_alembic_config(database_url: str) -> Config:
    """Create an Alembic Config targeting the given database URL."""
    cfg = Config(str(ALEMBIC_INI))
    cfg.set_main_option("script_location", str((REPO_ROOT / "alembic").resolve()))
    cfg.attributes["database_url"] = database_url
    return cfg


def _clean_postgres_alembic_version(database_url: str) -> None:
    engine = create_db_engine(database_url)
    try:
        with engine.begin() as conn:
            conn.execute(text("DROP TABLE IF EXISTS alembic_version"))
    finally:
        engine.dispose()


@pytest.fixture(params=["sqlite", "postgres"])
def db_url(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[str]:
    """Yield a clean database URL for both SQLite (WAL) and Docker PostgreSQL."""
    if request.param == "sqlite":
        yield f"sqlite:///{tmp_path / 'grainvision_test.db'}"
        return

    pg_url = os.environ.get("GV_TEST_POSTGRES_URL", DEFAULT_TEST_POSTGRES_URL)
    _clean_postgres_alembic_version(pg_url)
    try:
        yield pg_url
    finally:
        _clean_postgres_alembic_version(pg_url)


@pytest.fixture()
def migrated_db_url(db_url: str) -> Iterator[str]:
    """Yield a database URL upgraded to Alembic head on both engines."""
    cfg = make_alembic_config(db_url)
    command.upgrade(cfg, "head")
    try:
        yield db_url
    finally:
        if not is_sqlite_url(db_url):
            command.downgrade(cfg, "base")
