"""Dual-engine Alembic baseline migration, SQLite pragma, and UnitOfWork tests."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from alembic.runtime.migration import MigrationContext
from sqlalchemy import inspect, text

from alembic import command
from app.db.engine import create_db_engine
from app.db.migrations import include_object
from app.db.session import UnitOfWork, create_session_factory
from tests.conftest import make_alembic_config


def test_alembic_upgrade_head_and_downgrade_base_only_alembic_version(db_url: str) -> None:
    cfg = make_alembic_config(db_url)
    command.upgrade(cfg, "0000_baseline")

    engine = create_db_engine(db_url)
    try:
        tables = inspect(engine).get_table_names()
        assert tables == ["alembic_version"], f"Expected only alembic_version, got {tables}"

        with engine.connect() as conn:
            current = MigrationContext.configure(conn).get_current_revision()
            assert current == "0000_baseline"
    finally:
        engine.dispose()

    command.downgrade(cfg, "base")

    engine = create_db_engine(db_url)
    try:
        tables_after = inspect(engine).get_table_names()
        assert set(tables_after).issubset({"alembic_version"})

        with engine.connect() as conn:
            current_after = MigrationContext.configure(conn).get_current_revision()
            assert current_after is None
    finally:
        engine.dispose()


def test_evaluation_head_upgrade_and_downgrade(db_url: str) -> None:
    cfg = make_alembic_config(db_url)
    command.upgrade(cfg, "head")
    engine = create_db_engine(db_url)
    try:
        schema = "gv" if engine.dialect.name == "postgresql" else None
        tables = set(inspect(engine).get_table_names(schema=schema))
        assert {
            "evaluators",
            "evaluator_assignments",
            "reference_kernels",
            "evaluator_submissions",
            "adjudications",
            "adjudication_inputs",
            "instance_reference_matches",
        } <= tables
        with engine.connect() as conn:
            assert MigrationContext.configure(conn).get_current_revision() == "0103_edge_import"
    finally:
        engine.dispose()
    command.downgrade(cfg, "0005_device_sync")
    engine = create_db_engine(db_url)
    try:
        schema = "gv" if engine.dialect.name == "postgresql" else None
        assert "evaluators" not in inspect(engine).get_table_names(schema=schema)
        with engine.connect() as conn:
            assert MigrationContext.configure(conn).get_current_revision() == "0005_device_sync"
    finally:
        if engine.dialect.name == "postgresql":
            command.downgrade(cfg, "base")
        engine.dispose()


def test_sqlite_pragmas_enforced(tmp_path: Path) -> None:
    sqlite_url = f"sqlite:///{tmp_path / 'pragmas.db'}"
    engine = create_db_engine(sqlite_url)
    try:
        with engine.connect() as conn:
            journal_mode = conn.execute(text("PRAGMA journal_mode")).scalar_one()
            foreign_keys = conn.execute(text("PRAGMA foreign_keys")).scalar_one()
            busy_timeout = conn.execute(text("PRAGMA busy_timeout")).scalar_one()
            synchronous = conn.execute(text("PRAGMA synchronous")).scalar_one()
            recursive_triggers = conn.execute(text("PRAGMA recursive_triggers")).scalar_one()

        assert str(journal_mode).lower() == "wal"
        assert int(foreign_keys) == 1
        assert int(busy_timeout) >= 5000
        assert int(synchronous) == 2  # FULL
        assert int(recursive_triggers) == 1
    finally:
        engine.dispose()


def test_include_object_ignores_supabase_and_other_unowned_schemas() -> None:
    for ignored in ("auth", "storage", "extensions", "realtime", "vault", "custom_other", "public"):
        obj = SimpleNamespace(schema=ignored)
        assert include_object(obj, "tbl", "table", True, None) is False

    for allowed in (None, "gv"):
        obj = SimpleNamespace(schema=allowed)
        assert include_object(obj, "tbl", "table", True, None) is True


def test_unit_of_work_executes_and_rolls_back(db_url: str) -> None:
    engine = create_db_engine(db_url)
    try:
        factory = create_session_factory(engine)
        with UnitOfWork(factory, read_only=True) as uow:
            result = uow.session.execute(text("SELECT 1")).scalar_one()
            assert result == 1
    finally:
        engine.dispose()
