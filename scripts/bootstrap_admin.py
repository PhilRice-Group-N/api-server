"""Create the one-time owner-authorized Package L bootstrap administrator."""

from __future__ import annotations

import argparse
from uuid import UUID

from app.config import Settings
from scripts._account_cli import local_dependencies
from scripts.account_admin import AdminOperationError, bootstrap_admin


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--auth-user-id", required=True, type=UUID)
    parser.add_argument("--expected-email", required=True)
    parser.add_argument("--display-name", required=True)
    parser.add_argument("--authorization-ref", required=True)
    parser.add_argument("--hosted", action="store_true")
    parser.add_argument(
        "--provider-factory", required=True, help="Configured module:function adapter."
    )
    try:
        args = parser.parse_args()
        factory, provider, engine = local_dependencies(
            args.provider_factory,
            hosted=args.hosted,
            authorization_ref=args.authorization_ref,
        )
        try:
            user_id = bootstrap_admin(
                factory,
                provider,
                auth_user_id=args.auth_user_id,
                expected_email=args.expected_email,
                display_name=args.display_name,
                authorization_ref=args.authorization_ref,
                sole_admin_auth_user_id=Settings().sole_admin_auth_user_id,
            )
        finally:
            engine.dispose()
    except (AdminOperationError, ValueError, ImportError, AttributeError):
        parser.exit(
            1,
            "Bootstrap refused. Check authorization and local settings.\n",
        )
    print(str(user_id))


if __name__ == "__main__":
    main()
