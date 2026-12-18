from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from alembic import command
from app.config import Settings
from app.domain.identity_contract import UserChanges, UserRecord, VerifiedToken
from app.main import create_app
from tests.conftest import make_alembic_config


class _FakeVerifier:
    def __init__(self, claims_by_token: dict[str, VerifiedToken]) -> None:
        self._claims = claims_by_token

    def verify(self, authorization_header: str | None) -> VerifiedToken:
        assert authorization_header and authorization_header.startswith("Bearer ")
        token = authorization_header.removeprefix("Bearer ")
        return self._claims[token]


def _make_claims(auth_uid: UUID) -> VerifiedToken:
    return VerifiedToken(
        subject=auth_uid,
        expires_at=datetime.now(UTC) + timedelta(hours=1),
        session_id=None,
    )


def _seed_user(
    app,
    *,
    auth_uid: UUID,
    role: str,
    is_active: bool = True,
    deactivated_by: UUID | None = None,
):
    now = datetime.now(UTC)
    record = UserRecord(
        id=uuid4(),
        auth_user_id=auth_uid,
        display_name=f"{role.title()} User",
        role=role,  # type: ignore[arg-type]
        is_active=is_active,
        creation_source="recovery",
        bootstrap_slot=None,
        created_by_user_id=None,
        deactivated_at=None if is_active else now,
        deactivated_by_user_id=None if is_active else deactivated_by,
        created_at=now,
        updated_at=now,
        version=1,
    )
    with app.state.identity_uow_factory.write() as uow:
        uow.acquire_admin_guard()
        uow.users.insert(record)
        uow.commit()
    return record


def test_sole_admin_setting_and_require_roles_enforcement(tmp_path: Path) -> None:
    sole_admin_uid = uuid4()
    other_admin_uid = uuid4()
    operator_uid = uuid4()
    evaluator_uid = uuid4()

    db_url = f"sqlite:///{tmp_path / 'test.db'}"
    command.upgrade(make_alembic_config(db_url), "head")

    app = create_app(
        Settings(
            _env_file=None,
            env="test",
            database_url=db_url,
            sole_admin_auth_user_id=sole_admin_uid,
        )
    )
    with TestClient(app) as client:
        app.state.token_verifier = _FakeVerifier(
            {
                "sole-admin": _make_claims(sole_admin_uid),
                "other-admin": _make_claims(other_admin_uid),
                "operator": _make_claims(operator_uid),
                "evaluator": _make_claims(evaluator_uid),
            }
        )
        _seed_user(app, auth_uid=sole_admin_uid, role="admin")
        other_admin = _seed_user(app, auth_uid=other_admin_uid, role="admin")
        _seed_user(app, auth_uid=operator_uid, role="operator")
        _seed_user(app, auth_uid=evaluator_uid, role="evaluator")

        # Configured admin -> 200
        res = client.get("/v1/users", headers={"Authorization": "Bearer sole-admin"})
        assert res.status_code == 200

        # Non-configured DB admin -> 403
        res = client.get("/v1/users", headers={"Authorization": "Bearer other-admin"})
        assert res.status_code == 403

        # Regular/operator/evaluator -> 403 on admin route
        for tok in ("operator", "evaluator"):
            res = client.get("/v1/users", headers={"Authorization": f"Bearer {tok}"})
            assert res.status_code == 403

        # Audit event recorded for non-configured DB admin denial
        with app.state.db_engine.connect() as conn:
            rows = conn.execute(
                text("SELECT action, outcome, actor_id FROM audit_events")
            ).fetchall()
            assert any(
                r.action == "authz.forbidden"
                and r.outcome == "denied"
                and r.actor_id == other_admin.id.hex
                for r in rows
            )


def test_sole_admin_unset_fails_closed_for_admin_but_allows_non_admin(tmp_path: Path) -> None:
    admin_uid = uuid4()
    operator_uid = uuid4()

    db_url = f"sqlite:///{tmp_path / 'test.db'}"
    command.upgrade(make_alembic_config(db_url), "head")

    app = create_app(
        Settings(
            _env_file=None,
            env="test",
            database_url=db_url,
            sole_admin_auth_user_id=None,
        )
    )
    with TestClient(app) as client:
        app.state.token_verifier = _FakeVerifier(
            {
                "admin": _make_claims(admin_uid),
                "operator": _make_claims(operator_uid),
            }
        )
        _seed_user(app, auth_uid=admin_uid, role="admin")
        _seed_user(app, auth_uid=operator_uid, role="operator")

        # Admin route fails closed when GV_SOLE_ADMIN_AUTH_USER_ID is unset
        res = client.get("/v1/users", headers={"Authorization": "Bearer admin"})
        assert res.status_code == 403

        # Non-admin route still works
        res = client.get("/v1/sessions", headers={"Authorization": "Bearer operator"})
        assert res.status_code == 200


def test_sole_admin_lifecycle_guards(tmp_path: Path) -> None:
    sole_admin_uid = uuid4()
    other_uid = uuid4()

    db_url = f"sqlite:///{tmp_path / 'test.db'}"
    command.upgrade(make_alembic_config(db_url), "head")

    app = create_app(
        Settings(
            _env_file=None,
            env="test",
            database_url=db_url,
            sole_admin_auth_user_id=sole_admin_uid,
        )
    )
    with TestClient(app) as client:
        app.state.token_verifier = _FakeVerifier({"sole-admin": _make_claims(sole_admin_uid)})
        sole_admin = _seed_user(app, auth_uid=sole_admin_uid, role="admin")
        other_user = _seed_user(app, auth_uid=other_uid, role="operator")

        # 1. Create (link) non-configured admin -> 403
        res = client.post(
            "/v1/users",
            headers={"Authorization": "Bearer sole-admin"},
            json={
                "auth_user_id": str(uuid4()),
                "expected_email": "someone@example.com",
                "display_name": "Someone",
                "role": "admin",
            },
        )
        assert res.status_code == 403

        # 2. Promote non-configured user to admin -> 403
        res = client.patch(
            f"/v1/users/{other_user.id}",
            headers={"Authorization": "Bearer sole-admin"},
            json={"expected_version": other_user.version, "role": "admin"},
        )
        assert res.status_code == 403

        # 3. Demote configured sole admin -> refused (409)
        res = client.patch(
            f"/v1/users/{sole_admin.id}",
            headers={"Authorization": "Bearer sole-admin"},
            json={"expected_version": sole_admin.version, "role": "operator"},
        )
        assert res.status_code == 409

        # 4. Deactivate configured sole admin -> refused (409)
        res = client.patch(
            f"/v1/users/{sole_admin.id}",
            headers={"Authorization": "Bearer sole-admin"},
            json={"expected_version": sole_admin.version, "is_active": False},
        )
        assert res.status_code == 409


def test_sole_admin_token_failures_pending_inactive_and_revocation(tmp_path: Path) -> None:
    from app.domain.identity_contract import TokenFailure

    sole_admin_uid = uuid4()
    pending_uid = uuid4()
    inactive_uid = uuid4()

    db_url = f"sqlite:///{tmp_path / 'test.db'}"
    command.upgrade(make_alembic_config(db_url), "head")

    app = create_app(
        Settings(
            _env_file=None,
            env="test",
            database_url=db_url,
            sole_admin_auth_user_id=sole_admin_uid,
        )
    )

    class _RejectingVerifier:
        def verify(self, authorization_header: str | None) -> VerifiedToken:
            if not authorization_header:
                raise TokenFailure("missing")
            tok = authorization_header.removeprefix("Bearer ")
            if tok in {"expired", "invalid-sig", "wrong-iss", "wrong-aud"}:
                reason = "expired" if tok == "expired" else "invalid"
                raise TokenFailure(reason)
            if tok == "pending":
                return _make_claims(pending_uid)
            if tok == "inactive":
                return _make_claims(inactive_uid)
            return _make_claims(sole_admin_uid)

    with TestClient(app) as client:
        app.state.token_verifier = _RejectingVerifier()
        sole_admin = _seed_user(app, auth_uid=sole_admin_uid, role="admin")
        _seed_user(
            app,
            auth_uid=inactive_uid,
            role="operator",
            is_active=False,
            deactivated_by=sole_admin.id,
        )

        # 401 for missing, expired, invalid-signature, wrong-issuer, wrong-audience
        assert client.get("/v1/users").status_code == 401
        for bad_tok in ("expired", "invalid-sig", "wrong-iss", "wrong-aud"):
            res = client.get("/v1/users", headers={"Authorization": f"Bearer {bad_tok}"})
            assert res.status_code == 401

        # Pending (unprovisioned) and deactivated -> 403
        res = client.get("/v1/sessions", headers={"Authorization": "Bearer pending"})
        assert res.status_code == 403
        res = client.get("/v1/sessions", headers={"Authorization": "Bearer inactive"})
        assert res.status_code == 403

        # Revoke role in DB -> next request 403 with the same token
        res = client.get("/v1/users", headers={"Authorization": "Bearer sole-admin"})
        assert res.status_code == 200
        with app.state.identity_uow_factory.write() as uow:
            uow.acquire_admin_guard()
            uow.users.update_if_version(
                sole_admin.id,
                sole_admin.version,
                UserChanges(role="operator"),
                uow.db_decision_time(),
                actor_user_id=sole_admin.id,
            )
            uow.commit()
        res = client.get("/v1/users", headers={"Authorization": "Bearer sole-admin"})
        assert res.status_code == 403


def test_recovery_script_rejects_non_configured_sole_admin(tmp_path: Path) -> None:
    from scripts.account_admin import AdminOperationError, bootstrap_admin, recover_admin

    sole_admin_uid = uuid4()
    other_uid = uuid4()
    db_url = f"sqlite:///{tmp_path / 'test.db'}"
    command.upgrade(make_alembic_config(db_url), "head")

    app = create_app(Settings(_env_file=None, env="test", database_url=db_url))
    with TestClient(app):
        with pytest.raises(AdminOperationError, match="sole_admin_required"):
            bootstrap_admin(
                app.state.identity_uow_factory,
                None,  # type: ignore[arg-type]
                auth_user_id=other_uid,
                expected_email="other@example.com",
                display_name="Other",
                authorization_ref="INC-1",
                sole_admin_auth_user_id=sole_admin_uid,
            )
        with pytest.raises(AdminOperationError, match="sole_admin_required"):
            recover_admin(
                app.state.identity_uow_factory,
                None,  # type: ignore[arg-type]
                action="link-new",
                authorization_ref="INC-2",
                auth_user_id=other_uid,
                expected_email="other@example.com",
                display_name="Other",
                confirmation=True,
                sole_admin_auth_user_id=sole_admin_uid,
            )


def test_sole_admin_protected_with_other_admin_and_last_admin_guard(tmp_path: Path) -> None:
    sole_admin_uid = uuid4()
    other_admin_uid = uuid4()
    db_url = f"sqlite:///{tmp_path / 'test.db'}"
    command.upgrade(make_alembic_config(db_url), "head")

    app = create_app(
        Settings(
            _env_file=None,
            env="test",
            database_url=db_url,
            sole_admin_auth_user_id=sole_admin_uid,
        )
    )
    with TestClient(app) as client:
        app.state.token_verifier = _FakeVerifier({"sole-admin": _make_claims(sole_admin_uid)})
        sole_admin = _seed_user(app, auth_uid=sole_admin_uid, role="admin")

        # Only 1 active admin -> last_admin fires first (409 last_admin)
        res = client.patch(
            f"/v1/users/{sole_admin.id}",
            headers={"Authorization": "Bearer sole-admin"},
            json={"expected_version": sole_admin.version, "role": "operator"},
        )
        assert res.status_code == 409
        assert res.json()["error"] == "last_admin"

        # Add another active admin in DB -> sole_admin_protected fires (409 sole_admin_protected)
        _seed_user(app, auth_uid=other_admin_uid, role="admin")
        res = client.patch(
            f"/v1/users/{sole_admin.id}",
            headers={"Authorization": "Bearer sole-admin"},
            json={"expected_version": sole_admin.version, "is_active": False},
        )
        assert res.status_code == 409
        assert res.json()["error"] == "sole_admin_protected"


def test_token_claims_and_metadata_role_ignored(tmp_path: Path) -> None:
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    from tests.test_m1_contract_conformance import ISSUER, mint

    ec_key = ec.generate_private_key(ec.SECP256R1())
    pub_pem = (
        ec_key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()
    )
    operator_uid = uuid4()
    db_url = f"sqlite:///{tmp_path / 'test.db'}"
    command.upgrade(make_alembic_config(db_url), "head")

    app = create_app(
        Settings(
            _env_file=None,
            env="test",
            database_url=db_url,
            auth_issuer=ISSUER,
            auth_public_key=pub_pem,
            sole_admin_auth_user_id=operator_uid,
        )
    )
    with TestClient(app) as client:
        _seed_user(app, auth_uid=operator_uid, role="operator")
        token = mint(
            ec_key,
            alg="ES256",
            claims={
                "sub": str(operator_uid),
                "role": "authenticated",
                "app_metadata": {"role": "admin"},
                "user_metadata": {"role": "admin"},
            },
        )
        res = client.get("/v1/users", headers={"Authorization": f"Bearer {token}"})
        assert res.status_code == 403


def test_bootstrap_cli_permissive_when_unset(tmp_path: Path) -> None:
    from app.domain.identity_contract import ProviderIdentity
    from scripts.account_admin import bootstrap_admin

    uid = uuid4()
    db_url = f"sqlite:///{tmp_path / 'test.db'}"
    command.upgrade(make_alembic_config(db_url), "head")
    app = create_app(Settings(_env_file=None, env="test", database_url=db_url))

    with TestClient(app):
        app.state.auth_admin.add(ProviderIdentity(uid, "owner@example.com", True, False, False))
        user_id = bootstrap_admin(
            app.state.identity_uow_factory,
            app.state.auth_admin,
            auth_user_id=uid,
            expected_email="owner@example.com",
            display_name="Owner",
            authorization_ref="INC-3",
            sole_admin_auth_user_id=None,
        )
        assert user_id is not None
