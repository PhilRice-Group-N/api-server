"""PostgreSQL ACL helpers for GrainVision-owned migration objects."""

from alembic.operations import Operations


def revoke_platform_roles(op: Operations, qualified_name: str) -> None:
    """Revoke inherited defaults from PUBLIC and platform roles present in the cluster."""
    op.execute(f"REVOKE ALL ON {qualified_name} FROM PUBLIC")
    op.execute(
        f"""
        DO $$
        DECLARE platform_role text;
        BEGIN
            FOR platform_role IN
                SELECT rolname FROM pg_catalog.pg_roles
                WHERE rolname IN ('anon', 'authenticated', 'service_role')
            LOOP
                EXECUTE format('REVOKE ALL ON {qualified_name} FROM %I', platform_role);
            END LOOP;
        END
        $$;
        """
    )
