"""Shared pytest fixtures parametrizing database tests over SQLite and isolated PostgreSQL."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from alembic.config import Config

from alembic import command
from app.db.engine import is_sqlite_url
from scripts.local_postgres import local_connection
from scripts.provision_runtime_group import provision_runtime_group
from tests.pg_isolation import (
    DisposablePostgresDatabase,
    disposable_postgres_database,
    reset_owned_test_database_alembic,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
ALEMBIC_INI = REPO_ROOT / "alembic.ini"


def make_alembic_config(database_url: str) -> Config:
    """Create an Alembic Config targeting the given database URL."""
    cfg = Config(str(ALEMBIC_INI))
    cfg.set_main_option("script_location", str((REPO_ROOT / "alembic").resolve()))
    cfg.attributes["database_url"] = database_url
    return cfg


@pytest.fixture(scope="session")
def _session_postgres_test_db() -> Iterator[DisposablePostgresDatabase]:
    """Create one disposable PostgreSQL database owned by this test session."""
    with disposable_postgres_database() as db_info:
        with local_connection(db_info.admin_url) as conn:
            provision_runtime_group(conn)
        yield db_info


@pytest.fixture(
    params=[
        "sqlite",
        pytest.param("postgres", marks=pytest.mark.postgres),
    ]
)
def db_url(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[str]:
    """Yield a clean database URL for SQLite (WAL) and an isolated disposable PostgreSQL DB."""
    if request.param == "sqlite":
        yield f"sqlite:///{tmp_path / 'grainvision_test.db'}"
        return

    pg_db: DisposablePostgresDatabase = request.getfixturevalue("_session_postgres_test_db")
    reset_owned_test_database_alembic(pg_db)
    try:
        yield pg_db.url
    finally:
        reset_owned_test_database_alembic(pg_db)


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
