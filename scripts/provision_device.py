"""Issue or revoke a device credential from a local server command."""

from __future__ import annotations

import argparse
import logging
import os
from pathlib import Path
from uuid import UUID

from app.config import Settings
from app.db.engine import create_db_engine, parse_database_url
from app.services.device_credentials import DeviceCredentialService, DeviceError
from scripts.local_postgres import ProvisioningError, validate_local_target


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    issue = commands.add_parser("issue")
    revoke = commands.add_parser("revoke")
    for command in (issue, revoke):
        command.add_argument("--device-id", type=UUID, required=True)
        command.add_argument("--actor-user-id", type=UUID, required=True)
        command.add_argument("--hosted", action="store_true")
        command.add_argument("--authorization-ref")
    issue.add_argument("--expires-in-days", type=int, default=90)
    issue.add_argument("--revoke-others", action="store_true")
    issue.add_argument("--output", type=Path)
    revoke.add_argument("--credential-id", type=UUID, required=True)
    args = parser.parse_args()
    engine = None
    psycopg_logger = None
    previous_disabled = False
    try:
        if args.hosted and args.command == "issue" and not args.output:
            raise ValueError("hosted issuance requires an output file")
        settings = Settings()
        if not settings.device_secret_pepper:
            raise ValueError("pepper unavailable")
        url = settings.database_url.get_secret_value()
        if args.hosted:
            hosted_url, hosted_port, options = validate_local_target(
                url, hosted=True, authorization_ref=args.authorization_ref
            )
            if not hosted_url.host.endswith(".pooler.supabase.com") or hosted_port != 5432:
                raise ValueError("hosted target must use the session pooler")
            psycopg_logger = logging.getLogger("psycopg")
            previous_disabled = psycopg_logger.disabled
            psycopg_logger.disabled = True
            engine = create_db_engine(url, connect_args=options)
            with engine.connect() as connection:
                if connection.connection.driver_connection.info.port != hosted_port:
                    raise ValueError("live database target mismatch")
        else:
            parsed = parse_database_url(url)
            if parsed.drivername == "sqlite":
                if parsed.query:
                    raise ValueError("nonlocal database")
            else:
                validate_local_target(url)
            engine = create_db_engine(url)
        service = DeviceCredentialService(engine, settings.device_secret_pepper.get_secret_value())
        if args.command == "issue":
            if not 1 <= args.expires_in_days <= 365:
                raise ValueError("invalid expiry")
            if args.output:
                fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                try:
                    identifier, token = service.issue(
                        args.device_id,
                        args.actor_user_id,
                        expires_in_days=args.expires_in_days,
                        revoke_others=args.revoke_others,
                    )
                    with os.fdopen(fd, "w", encoding="ascii") as output:
                        fd = -1
                        output.write(token + "\n")
                except BaseException:
                    if fd != -1:
                        os.close(fd)
                    args.output.unlink(missing_ok=True)
                    raise
                print(identifier)
            else:
                identifier, token = service.issue(
                    args.device_id,
                    args.actor_user_id,
                    expires_in_days=args.expires_in_days,
                    revoke_others=args.revoke_others,
                )
                print(token)
        else:
            service.revoke(args.device_id, args.credential_id, args.actor_user_id)
            print(args.credential_id)
    except (DeviceError, ValueError, ProvisioningError, OSError):
        parser.exit(1, "Device credential command refused. Check local settings and arguments.\n")
    except Exception:
        if not args.hosted:
            raise
        parser.exit(1, "Device credential command refused. Check local settings and arguments.\n")
    finally:
        if engine is not None:
            engine.dispose()
        if psycopg_logger is not None:
            psycopg_logger.disabled = previous_disabled


if __name__ == "__main__":
    main()
