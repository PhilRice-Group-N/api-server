"""Audited local break-glass recovery when no active admin can sign in."""

from __future__ import annotations

import argparse
from uuid import UUID

from app.config import Settings
from scripts._account_cli import local_dependencies
from scripts.account_admin import AdminOperationError, recover_admin


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    choice = parser.add_mutually_exclusive_group(required=True)
    choice.add_argument("--promote", action="store_true")
    choice.add_argument("--reactivate", action="store_true")
    choice.add_argument("--link-new", action="store_true")
    parser.add_argument("--target-user-id", type=UUID)
    parser.add_argument("--auth-user-id", type=UUID)
    parser.add_argument("--expected-email")
    parser.add_argument("--display-name")
    parser.add_argument("--authorization-ref", required=True)
    parser.add_argument("--deactivate-stranded", action="store_true")
    parser.add_argument(
        "--provider-factory", required=True, help="Configured module:function adapter."
    )
    try:
        args = parser.parse_args()
        action = "link-new" if args.link_new else "reactivate" if args.reactivate else "promote"
        if action == "link-new" and not all(
            (args.auth_user_id, args.expected_email, args.display_name)
        ):
            parser.error("--link-new requires --auth-user-id, --expected-email, and --display-name")
        if action != "link-new" and args.target_user_id is None:
            parser.error("--promote and --reactivate require --target-user-id")
        target = str(args.auth_user_id) if action == "link-new" else str(args.target_user_id)
        print(f"Recovery action: {action}; target ID: {target}")
        confirmation = input("Type RECOVER to continue: ").strip() == "RECOVER"
        if not confirmation:
            parser.exit(1, "Recovery cancelled.\n")
        factory, provider, engine = local_dependencies(args.provider_factory)
        try:
            user_id = recover_admin(
                factory,
                provider,
                action=action,
                authorization_ref=args.authorization_ref,
                target_user_id=args.target_user_id,
                auth_user_id=args.auth_user_id,
                expected_email=args.expected_email,
                display_name=args.display_name,
                deactivate_stranded=args.deactivate_stranded,
                confirmation=confirmation,
                sole_admin_auth_user_id=Settings().sole_admin_auth_user_id,
            )
        finally:
            engine.dispose()
    except (AdminOperationError, ValueError, ImportError, AttributeError, EOFError):
        parser.exit(
            1,
            "Recovery refused or could not be completed. Check authorization and local settings.\n",
        )
    print(str(user_id))


if __name__ == "__main__":
    main()
