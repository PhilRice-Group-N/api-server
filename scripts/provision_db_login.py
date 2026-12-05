"""Create or rotate a restricted PostgreSQL login for GrainVision."""

from __future__ import annotations

import argparse
import os
import re
import warnings
from getpass import GetPassWarning, getpass

import psycopg
from psycopg import sql

from scripts.local_postgres import ProvisioningError, local_connection

_LOGIN_NAME = re.compile(r"gv_api(?:_test_[a-z0-9_]{1,51})?")


def provision_login(conn: psycopg.Connection, role: str, password: str) -> None:
    """Provision only a new runtime login or rotate an existing matching login."""
    if not _LOGIN_NAME.fullmatch(role):
        raise ProvisioningError("Use gv_api or a disposable gv_api_test_<run> login.")
    if not password:
        raise ProvisioningError("A non-empty login password is required.")

    existing = conn.execute(
        """
        SELECT rolcanlogin AND rolinherit AND NOT (
            rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls
        ) AND rolconnlimit = 20
        AND EXISTS (
            SELECT 1 FROM pg_catalog.pg_auth_members AS membership
            JOIN pg_catalog.pg_roles AS parent ON parent.oid = membership.roleid
            WHERE membership.member = login.oid AND parent.rolname = 'gv_runtime'
            AND membership.inherit_option AND NOT membership.admin_option
        )
        AND NOT EXISTS (
            SELECT 1 FROM pg_catalog.pg_auth_members AS membership
            JOIN pg_catalog.pg_roles AS parent ON parent.oid = membership.roleid
            WHERE membership.member = login.oid AND parent.rolname <> 'gv_runtime'
        )
        AND NOT EXISTS (
            SELECT 1 FROM pg_catalog.pg_shdepend
            WHERE refclassid = 'pg_catalog.pg_authid'::regclass AND refobjid = login.oid
              AND deptype IN ('o', 'a', 'i')
        )
        FROM pg_catalog.pg_roles AS login WHERE rolname = %s
        """,
        (role,),
    ).fetchone()
    if existing is not None and not existing[0]:
        raise ProvisioningError("The existing database login does not match the runtime policy.")

    # Send a SCRAM verifier without putting the cleartext password into a SQL statement.
    conn.execute("SET LOCAL log_statement = 'none'")
    conn.execute("SET LOCAL log_min_duration_statement = -1")
    conn.execute("SET LOCAL log_min_duration_sample = -1")
    conn.execute("SET LOCAL log_transaction_sample_rate = 0")
    conn.execute("SET LOCAL log_min_error_statement = 'panic'")
    verifier = conn.pgconn.encrypt_password(password.encode(), role.encode(), b"scram-sha-256")
    identifier = sql.Identifier(role)
    password_literal = sql.Literal(verifier.decode())
    if existing is None:
        statement = sql.SQL(
            "CREATE ROLE {} LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE "
            "NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 20 IN ROLE gv_runtime PASSWORD {}"
        ).format(identifier, password_literal)
    else:
        statement = sql.SQL("ALTER ROLE {} PASSWORD {}").format(identifier, password_literal)
    conn.execute(statement)


def _read_password(fd: int | None) -> str:
    if fd is None:
        with warnings.catch_warnings():
            warnings.simplefilter("error", GetPassWarning)
            try:
                return getpass("Database login password: ")
            except (GetPassWarning, EOFError):
                raise ProvisioningError("Use an interactive terminal or --password-fd.") from None
    with os.fdopen(os.dup(fd), encoding="utf-8") as password_file:
        return password_file.readline().rstrip("\r\n")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--role", required=True)
    parser.add_argument("--database-url-env", default="GV_DATABASE_MIGRATION_URL")
    parser.add_argument("--password-fd", type=int)
    parser.add_argument("--hosted", action="store_true", help="Use an authorized hosted target.")
    parser.add_argument(
        "--authorization-ref", help="Non-secret reference to written authorization."
    )
    args = parser.parse_args()
    try:
        with local_connection(
            os.environ.get(args.database_url_env, ""),
            hosted=args.hosted,
            authorization_ref=args.authorization_ref,
        ) as conn:
            provision_login(conn, args.role, _read_password(args.password_fd))
    except ProvisioningError as exc:
        failure = str(exc)
    except (ValueError, OSError, psycopg.Error):
        mode = "Hosted" if args.hosted else "Local"
        failure = f"{mode} database login provisioning failed."
    else:
        if args.hosted:
            print(
                f"Hosted database login provisioned (authorization ref {args.authorization_ref!a})."
            )
        return
    parser.exit(1, f"{failure}\n")


if __name__ == "__main__":
    main()
