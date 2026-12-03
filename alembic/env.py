"""Alembic migration environment for GrainVision api-server (SQLite WAL & PostgreSQL)."""

from __future__ import annotations

import os
from logging.config import fileConfig

from sqlalchemy.engine import Connection, Engine
from sqlalchemy.exc import DBAPIError

from alembic import context
from app.config import Settings
from app.db.engine import create_db_engine, is_sqlite_url, parse_database_url
from app.db.migrations import include_object

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

# WG-1 has no domain ORM models yet (M0 empty baseline).
target_metadata = None


def _resolve_database_url() -> str:
    attr_url = config.attributes.get("database_url")
    if isinstance(attr_url, str) and attr_url.strip():
        return attr_url.strip()

    for env_key in ("GV_DATABASE_MIGRATION_URL", "GV_DATABASE_URL"):
        env_val = os.environ.get(env_key, "").strip()
        if env_val:
            return env_val

    ini_url = (config.get_main_option("sqlalchemy.url") or "").strip()
    if ini_url:
        return ini_url

    return Settings().effective_migration_url


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode."""
    url = parse_database_url(_resolve_database_url())
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        render_as_batch=url.drivername == "sqlite",
        include_object=include_object,
    )

    with context.begin_transaction():
        context.run_migrations()


def _run_migrations_with_connection(connection: Connection, *, is_sqlite: bool) -> None:
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        render_as_batch=is_sqlite,
        include_object=include_object,
    )

    with context.begin_transaction():
        context.run_migrations()


def _connect_for_migrations(engine: Engine) -> Connection:
    try:
        return engine.connect()
    except DBAPIError:
        if engine.dialect.name != "postgresql":
            raise

    # A libpq connection error may include raw option values in its message or exception chain.
    raise RuntimeError("Could not connect to PostgreSQL for migrations.")


def run_migrations_online() -> None:
    """Run migrations in 'online' mode."""
    url = _resolve_database_url()
    engine = create_db_engine(url)
    try:
        with _connect_for_migrations(engine) as connection:
            _run_migrations_with_connection(connection, is_sqlite=is_sqlite_url(url))
    finally:
        engine.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
