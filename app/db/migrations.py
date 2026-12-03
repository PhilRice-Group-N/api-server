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


def include_object(
    obj: Any,
    _name: str | None,
    _type_: str,
    _reflected: bool,
    _compare_to: Any,
) -> bool:
    """Exclude Supabase-managed and other non-GrainVision schemas from Alembic."""
    schema = getattr(obj, "schema", None)
    if schema is None:
        table = getattr(obj, "table", None)
        schema = getattr(table, "schema", None) if table is not None else None
    if schema is not None and (schema in IGNORED_SCHEMAS or schema != "public"):
        return False
    return True
