"""Create the M1 Package L identity and audit tables.

Revision ID: 0001_identity
Revises: 0000_baseline
"""

from __future__ import annotations

from pathlib import Path

import sqlalchemy as sa
from alembic.util import load_python_file
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "0001_identity"
down_revision = "0000_baseline"
branch_labels = None
depends_on = None

IMMUTABLE_FIELDS = (
    "id",
    "auth_user_id",
    "creation_source",
    "bootstrap_slot",
    "created_by_user_id",
    "created_at",
)


def _create_tables(schema: str | None) -> None:
    timestamp = sa.DateTime(timezone=True) if schema else sa.Text()
    detail = postgresql.JSONB() if schema else sa.JSON()
    user_fk = "gv.users.id" if schema else "users.id"
    op.create_table(
        "users",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("auth_user_id", sa.Uuid(), nullable=False),
        sa.Column("display_name", sa.Text(), nullable=False),
        sa.Column("role", sa.Text(), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("creation_source", sa.Text(), nullable=False),
        sa.Column("bootstrap_slot", sa.SmallInteger()),
        sa.Column("created_by_user_id", sa.Uuid(), sa.ForeignKey(user_fk, ondelete="RESTRICT")),
        sa.Column("created_at", timestamp, nullable=False),
        sa.Column("updated_at", timestamp, nullable=False),
        sa.Column("deactivated_at", timestamp),
        sa.Column("deactivated_by_user_id", sa.Uuid(), sa.ForeignKey(user_fk, ondelete="RESTRICT")),
        sa.Column("version", sa.Integer(), nullable=False, server_default="1"),
        sa.UniqueConstraint("auth_user_id", name="uq_users_auth_user_id"),
        sa.UniqueConstraint("bootstrap_slot", name="uq_users_bootstrap_slot"),
        sa.CheckConstraint(
            "length(display_name) BETWEEN 1 AND 120 AND display_name = trim(display_name)",
            name="ck_users_display_name",
        ),
        sa.CheckConstraint(
            "role IN ('admin','researcher','operator','evaluator')", name="ck_users_role"
        ),
        sa.CheckConstraint("is_active = (deactivated_at IS NULL)", name="ck_users_is_active"),
        sa.CheckConstraint(
            "creation_source IN ('bootstrap','admin','recovery')", name="ck_users_creation_source"
        ),
        sa.CheckConstraint("bootstrap_slot = 1", name="ck_users_bootstrap_slot"),
        sa.CheckConstraint(
            "(bootstrap_slot IS NOT NULL) = (creation_source = 'bootstrap')",
            name="ck_users_bootstrap_source",
        ),
        sa.CheckConstraint(
            "(created_by_user_id IS NULL) = (creation_source IN ('bootstrap','recovery'))",
            name="ck_users_creator_source",
        ),
        sa.CheckConstraint(
            "created_by_user_id IS NULL OR created_by_user_id <> id",
            name="ck_users_creator_not_self",
        ),
        sa.CheckConstraint("updated_at >= created_at", name="ck_users_updated_at"),
        sa.CheckConstraint(
            "is_active = false OR deactivated_by_user_id IS NULL", name="ck_users_deactivator"
        ),
        sa.CheckConstraint("version >= 1", name="ck_users_version"),
        schema=schema,
    )
    op.create_index("ix_users_role_active", "users", ["role", "is_active"], schema=schema)
    op.create_index("ix_users_created_at_id", "users", ["created_at", "id"], schema=schema)
    op.create_table(
        "audit_events",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("occurred_at", timestamp, nullable=False),
        sa.Column("actor_type", sa.Text(), nullable=False),
        sa.Column("actor_id", sa.Uuid()),
        sa.Column("action", sa.Text(), nullable=False),
        sa.Column("entity_type", sa.Text()),
        sa.Column("entity_id", sa.Text()),
        sa.Column("outcome", sa.Text(), nullable=False),
        sa.Column("request_id", sa.Text()),
        sa.Column("detail_json", detail),
        sa.CheckConstraint("actor_type IN ('user','device','system')", name="ck_audit_actor_type"),
        sa.CheckConstraint(
            "actor_type <> 'system' OR actor_id IS NULL", name="ck_audit_system_actor"
        ),
        sa.CheckConstraint("length(action) BETWEEN 3 AND 64", name="ck_audit_action_length"),
        sa.CheckConstraint("(entity_type IS NULL) = (entity_id IS NULL)", name="ck_audit_entity"),
        sa.CheckConstraint("outcome IN ('success','denied','error')", name="ck_audit_outcome"),
        schema=schema,
    )
    op.create_index("ix_audit_occurred_at", "audit_events", ["occurred_at"], schema=schema)
    op.create_index("ix_audit_entity", "audit_events", ["entity_type", "entity_id"], schema=schema)
    op.create_index("ix_audit_actor", "audit_events", ["actor_type", "actor_id"], schema=schema)


def _verify_runtime_role() -> None:
    op.execute(
        """
        DO $$
        DECLARE runtime_oid oid;
                target_db_oid oid;
        BEGIN
            SELECT oid INTO target_db_oid FROM pg_catalog.pg_database
                WHERE datname = current_database();
            SELECT oid INTO runtime_oid FROM pg_catalog.pg_roles
            WHERE rolname = 'gv_runtime'
              AND NOT (rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole
                       OR rolreplication OR rolbypassrls);
            IF runtime_oid IS NOT NULL
               AND pg_catalog.has_schema_privilege(runtime_oid, 'public', 'CREATE')
            THEN
                RAISE EXCEPTION 'gv_runtime has effective CREATE on schema public';
            END IF;
            IF runtime_oid IS NULL OR EXISTS (
                SELECT 1 FROM pg_catalog.pg_auth_members AS membership
                LEFT JOIN pg_catalog.pg_roles AS member ON member.oid = membership.member
                WHERE membership.member = runtime_oid OR (
                    membership.roleid = runtime_oid
                    -- PostgreSQL 16+ grants the non-superuser creator this membership.
                    AND NOT (member.rolname IS NOT DISTINCT FROM current_user
                             AND membership.grantor = 10
                             AND membership.admin_option AND NOT membership.inherit_option
                             AND NOT membership.set_option)
                    AND (membership.admin_option OR NOT membership.inherit_option
                         OR NOT member.rolcanlogin)
                )
            ) OR EXISTS (
                SELECT 1 FROM pg_catalog.pg_shdepend
                WHERE refclassid = 'pg_catalog.pg_authid'::regclass AND refobjid = runtime_oid
                AND (deptype = 'o' OR (deptype IN ('a', 'i') AND (
                    dbid = target_db_oid
                    OR (dbid = 0 AND classid = 'pg_catalog.pg_database'::regclass
                        AND objid = target_db_oid)
                )))
            ) THEN
                RAISE EXCEPTION 'gv_runtime is missing or does not match the required policy';
            END IF;
        END
        $$;
        """
    )


def _create_postgres_triggers() -> None:
    changed = " OR ".join(f"NEW.{name} IS DISTINCT FROM OLD.{name}" for name in IMMUTABLE_FIELDS)
    op.execute(
        f"""
        CREATE FUNCTION gv.protect_user_update() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF {changed} THEN
                RAISE EXCEPTION 'users provenance is immutable';
            END IF;
            IF NEW.version <> OLD.version + 1 THEN
                RAISE EXCEPTION 'users version must increment by one';
            END IF;
            RETURN NEW;
        END
        $$;
        """
    )
    op.execute(
        """
        CREATE FUNCTION gv.refuse_identity_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'Operation % is not permitted on %', TG_OP, TG_TABLE_NAME;
        END
        $$;
        """
    )
    op.execute(
        "CREATE TRIGGER users_protect_update BEFORE UPDATE ON gv.users "
        "FOR EACH ROW EXECUTE FUNCTION gv.protect_user_update()"
    )
    for table, operations in (("users", "DELETE"), ("audit_events", "UPDATE OR DELETE")):
        op.execute(
            f"CREATE TRIGGER {table}_protect_rows BEFORE {operations} ON gv.{table} "
            "FOR EACH ROW EXECUTE FUNCTION gv.refuse_identity_mutation()"
        )
        op.execute(
            f"CREATE TRIGGER {table}_no_truncate BEFORE TRUNCATE ON gv.{table} "
            "FOR EACH STATEMENT EXECUTE FUNCTION gv.refuse_identity_mutation()"
        )


def _grant_postgres_access() -> None:
    helpers = load_python_file(str(Path(__file__).resolve().parents[1]), "helpers.py")
    for object_name in (
        "SCHEMA gv",
        "TABLE gv.users",
        "TABLE gv.audit_events",
        "TABLE public.alembic_version",
        "FUNCTION gv.protect_user_update()",
        "FUNCTION gv.refuse_identity_mutation()",
    ):
        helpers.revoke_platform_roles(op, object_name)

    op.execute(
        """
        DO $$
        BEGIN
            EXECUTE format('GRANT CONNECT ON DATABASE %I TO gv_runtime', current_database());
        END
        $$;
        """
    )
    op.execute("GRANT USAGE ON SCHEMA gv, public TO gv_runtime")
    op.execute("GRANT SELECT ON TABLE public.alembic_version TO gv_runtime")
    op.execute("GRANT SELECT, INSERT ON TABLE gv.users, gv.audit_events TO gv_runtime")
    op.execute(
        "GRANT UPDATE (display_name, role, is_active, updated_at, deactivated_at, "
        "deactivated_by_user_id, version) ON TABLE gv.users TO gv_runtime"
    )
    for table, prefix in (("users", "users"), ("audit_events", "audit")):
        op.execute(f"ALTER TABLE gv.{table} ENABLE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY {prefix}_rt_select ON gv.{table} FOR SELECT TO gv_runtime USING (true)"
        )
        op.execute(
            f"CREATE POLICY {prefix}_rt_insert ON gv.{table} "
            "FOR INSERT TO gv_runtime WITH CHECK (true)"
        )
    op.execute(
        "CREATE POLICY users_rt_update ON gv.users FOR UPDATE TO gv_runtime "
        "USING (true) WITH CHECK (true)"
    )


def _create_sqlite_triggers() -> None:
    changed = " OR ".join(f"NEW.{name} IS NOT OLD.{name}" for name in IMMUTABLE_FIELDS)
    op.execute(
        f"""
        CREATE TRIGGER users_protect_update BEFORE UPDATE ON users
        WHEN {changed}
        BEGIN
            SELECT RAISE(ABORT, 'users provenance is immutable');
        END;
        """
    )
    op.execute(
        """
        CREATE TRIGGER users_require_next_version BEFORE UPDATE ON users
        WHEN NEW.version IS NOT OLD.version + 1
        BEGIN
            SELECT RAISE(ABORT, 'users version must increment by one');
        END;
        """
    )
    for table, operation in (
        ("users", "DELETE"),
        ("audit_events", "UPDATE"),
        ("audit_events", "DELETE"),
    ):
        op.execute(
            f"""
            CREATE TRIGGER {table}_no_{operation.lower()} BEFORE {operation} ON {table}
            BEGIN
                SELECT RAISE(ABORT, 'Operation is not permitted on {table}');
            END;
            """
        )


def upgrade() -> None:
    if op.get_context().dialect.name == "postgresql":
        _verify_runtime_role()
        op.execute("CREATE SCHEMA gv")
        _create_tables("gv")
        _create_postgres_triggers()
        _grant_postgres_access()
    else:
        _create_tables(None)
        _create_sqlite_triggers()


def downgrade() -> None:
    postgres = op.get_context().dialect.name == "postgresql"
    schema = "gv" if postgres else None
    if not postgres:
        # The entire self-referencing table is removed in this transaction.
        op.execute("PRAGMA defer_foreign_keys=ON")
    op.drop_table("audit_events", schema=schema)
    op.drop_table("users", schema=schema)
    if postgres:
        op.execute("DROP FUNCTION gv.protect_user_update()")
        op.execute("DROP FUNCTION gv.refuse_identity_mutation()")
        op.execute("DROP SCHEMA gv")
        op.execute("REVOKE SELECT ON TABLE public.alembic_version FROM gv_runtime")
        op.execute("REVOKE USAGE ON SCHEMA public FROM gv_runtime")
        op.execute(
            """
            DO $$
            BEGIN
                EXECUTE format('REVOKE CONNECT ON DATABASE %I FROM gv_runtime', current_database());
            END
            $$;
            """
        )
