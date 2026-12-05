"""Alembic schema-filtering helpers shared by alembic/env.py and tests."""

from __future__ import annotations

from typing import Any

# Non-GrainVision schemas managed by Supabase or PostgreSQL internals (SB-07).
IGNORED_SCHEMAS: frozenset[str] = frozenset(
    {
        "auth",
        "storage",
        "extensions",
        "realtime",
        "_realtime",
        "supabase_functions",
        "supabase_migrations",
        "vault",
        "pgbouncer",
        "pgsodium",
        "graphql",
        "graphql_public",
        "net",
        "cron",
        "pg_catalog",
        "information_schema",
    }
)


def include_postgres_name(name: str | None, type_: str, parent_names: dict[str, Any]) -> bool:
    """Reflect owned tables, including unexpected tables in gv."""
    if type_ == "schema":
        return name in (None, "gv")
    if type_ == "table":
        return parent_names.get("schema_name") == "gv"
    return True


def include_object(
    obj: Any,
    name: str | None,
    type_: str,
    _reflected: bool,
    _compare_to: Any,
) -> bool:
    """Exclude the version table, SQLite internals, and unrelated PostgreSQL objects."""
    table = obj if type_ == "table" else getattr(obj, "table", None)
    table_name = getattr(table, "name", None) or name
    schema = getattr(table, "schema", None)
    if table_name and (table_name == "alembic_version" or table_name.startswith("sqlite_")):
        return False
    return schema not in IGNORED_SCHEMAS and schema in (None, "gv")
