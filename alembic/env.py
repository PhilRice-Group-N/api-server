"""Alembic migration environment for GrainVision api-server (SQLite WAL & PostgreSQL)."""

from __future__ import annotations

import os
from logging.config import fileConfig

from sqlalchemy import MetaData
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.exc import DBAPIError
from sqlalchemy.schema import BLANK_SCHEMA

from alembic import context
from app.config import Settings
from app.db.engine import create_db_engine, is_sqlite_url, parse_database_url
from app.db.migrations import include_object, include_postgres_name
from app.models import analysis, benchmarks, capture, evaluation, results  # noqa: F401 - register owned tables
from app.models.identity import IdentityBase

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name, disable_existing_loggers=False)


def _metadata(is_sqlite: bool) -> MetaData:
    if not is_sqlite:
        return IdentityBase.metadata
    normalized = MetaData()
    for table in IdentityBase.metadata.sorted_tables:
        table.to_metadata(
            normalized,
            schema=None,
            referred_schema_fn=lambda _table, _schema, _constraint, _referred: BLANK_SCHEMA,
        )
    return normalized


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
    is_sqlite = url.drivername == "sqlite"
    context.configure(
        url=url,
        target_metadata=_metadata(is_sqlite),
        version_table_schema=None if is_sqlite else "public",
        transactional_ddl=True,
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
        target_metadata=_metadata(is_sqlite),
        include_schemas=not is_sqlite,
        include_name=None if is_sqlite else include_postgres_name,
        version_table_schema=None if is_sqlite else "public",
        transactional_ddl=True,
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
            if is_sqlite_url(url):
                _run_migrations_with_connection(connection, is_sqlite=True)
            else:
                with connection.begin():
                    connection.exec_driver_sql("SET LOCAL search_path TO public")
                    connection.dialect.default_schema_name = "public"
                    _run_migrations_with_connection(connection, is_sqlite=False)
    finally:
        engine.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
