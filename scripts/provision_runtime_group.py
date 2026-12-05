"""Pre-provision the operator-owned gv_runtime group on a local PostgreSQL cluster."""

from __future__ import annotations

import argparse
import os

import psycopg

from scripts.local_postgres import ProvisioningError, local_connection

_ROLE_VALIDITY = """
    SELECT NOT (rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole
                OR rolreplication OR rolbypassrls)
    FROM pg_catalog.pg_roles WHERE rolname = 'gv_runtime'
"""


def provision_runtime_group(conn: psycopg.Connection) -> None:
    """Create the shared role or verify an existing role without changing it."""
    row = conn.execute(_ROLE_VALIDITY).fetchone()
    if row is None:
        conn.execute(
            "CREATE ROLE gv_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
            "NOREPLICATION NOBYPASSRLS"
        )
    elif not row[0]:
        raise ProvisioningError("The existing gv_runtime group has unexpected attributes.")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database-url-env", default="GV_DATABASE_MIGRATION_URL")
    args = parser.parse_args()
    try:
        with local_connection(os.environ.get(args.database_url_env, "")) as conn:
            provision_runtime_group(conn)
    except ProvisioningError as exc:
        parser.exit(1, f"{exc}\n")
    except (ValueError, OSError, psycopg.Error):
        parser.exit(1, "Local runtime group provisioning failed.\n")


if __name__ == "__main__":
    main()
