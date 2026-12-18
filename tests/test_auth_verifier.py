from __future__ import annotations

import base64
import json
import re
import threading
import time
import tomllib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.metadata import PackageNotFoundError, requires
from pathlib import Path
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient

from app.config import Settings
from app.domain.identity_contract import Principal, ProviderIdentity, TokenFailure, UserRecord
from app.integrations.fake_auth_admin import FakeAuthAdmin
from app.main import create_app
from app.security.auth import HumanTokenVerifier, JwksCache, JwksUnavailable
from tests.fakes.identity import FakeIdentityStorage


def enc(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode()


def rsa_jwk(key, kid="key-1"):
    nums = key.public_key().public_numbers()
    return {
        "kid": kid,
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "n": enc(nums.n.to_bytes((nums.n.bit_length() + 7) // 8, "big")),
        "e": enc(nums.e.to_bytes((nums.e.bit_length() + 7) // 8, "big")),
    }


def mint(key, *, alg="RS256", kid="key-1", claims=None, drop=(), header_extra=None):
    payload = {
        "iss": "https://issuer.test/auth/v1",
        "aud": "authenticated",
        "exp": (datetime.now(UTC) + timedelta(minutes=5)).timestamp(),
        "iat": datetime.now(UTC).timestamp(),
        "sub": str(SUBJECT),
        "role": "authenticated",
        "session_id": "session-1",
        "is_anonymous": False,
        "app_metadata": {"role": "admin"},
        "user_metadata": {"role": "admin"},
    }
    payload.update(claims or {})
    for claim in drop:
        payload.pop(claim, None)
    header = {"alg": alg, "kid": kid}
    header.update(header_extra or {})
    encoded = f"{enc(json.dumps(header).encode())}.{enc(json.dumps(payload).encode())}"
    if alg == "RS256":
        sig = key.sign(encoded.encode(), padding.PKCS1v15(), hashes.SHA256())
    elif alg == "ES256":
        der = key.sign(encoded.encode(), ec.ECDSA(hashes.SHA256()))
        from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

        r, s = decode_dss_signature(der)
        sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    else:
        sig = b""
    return f"{encoded}.{enc(sig)}"


SUBJECT = uuid4()
USER_ID = uuid4()
USER = UserRecord(
    id=USER_ID,
    auth_user_id=SUBJECT,
    display_name="Local Researcher",
    role="researcher",
    is_active=True,
    creation_source="admin",
    bootstrap_slot=None,
    created_by_user_id=None,
    created_at=datetime.now(UTC),
    updated_at=datetime.now(UTC),
    deactivated_at=None,
    deactivated_by_user_id=None,
    version=1,
)


class FakeUow:
    def __init__(self, factory):
        self.users, self.user = self, factory.user
        self.audit = factory.audit

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return None

    def by_auth_uid(self, subject):
        return self.user if subject == SUBJECT else None

    def commit(self):
        return None


class FakeFactory:
    def __init__(self, user=USER, *, fail_audit=False):
        self.user = user
        self.events = []
        self.fail_audit = fail_audit
        self.audit = self

    def append(self, event):
        if self.fail_audit:
            raise RuntimeError("audit unavailable")
        self.events.append(event)

    def read(self):
        return FakeUow(self)

    def write(self):
        return FakeUow(self)


class UnavailableFactory:
    def read(self):
        from app.domain.identity_contract import StorageUnavailable

        raise StorageUnavailable


def make_verifier(*, key=None, fetch=None, **kwargs):
    pem = (
        key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()
        if key
        else None
    )
    return HumanTokenVerifier(
        issuer="https://issuer.test/auth/v1",
        audience="authenticated",
        public_key_pem=pem,
        fetch_jwks=fetch or (lambda: {"keys": []}),
        **kwargs,
    )


def make_client(verifier, user=USER):
    app = create_app(Settings(_env_file=None, env="test", database_url="sqlite://"))
    app.state.token_verifier = verifier
    app.state.identity_uow_factory = FakeFactory(user)
    return TestClient(app)


def make_configured_app(key, storage):
    public_key = key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    settings = Settings(
        _env_file=None,
        env="test",
        database_url="sqlite:///:memory:",
        auth_issuer="https://issuer.test/auth/v1",
        auth_public_key=public_key.decode(),
        sole_admin_auth_user_id=SUBJECT,
    )
    app = create_app(settings)
    app.state.identity_uow_factory = storage
    return app


def test_local_rs256_and_me_contract_and_spoofed_role_is_ignored():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    token = mint(key)
    with make_client(make_verifier(key=key)) as client:
        response = client.get("/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200
    assert response.json() == {
        "id": str(USER_ID),
        "display_name": "Local Researcher",
        "role": "researcher",
        "is_active": True,
    }


def test_jwks_rs256_and_es256_verification():
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    verifier = make_verifier(fetch=lambda: {"keys": [rsa_jwk(rsa_key)]})
    assert verifier.verify(f"Bearer {mint(rsa_key)}").subject == SUBJECT
    ec_key = ec.generate_private_key(ec.SECP256R1())
    nums = ec_key.public_key().public_numbers()
    jwk = {
        "kid": "key-1",
        "kty": "EC",
        "crv": "P-256",
        "alg": "ES256",
        "use": "sig",
        "x": enc(nums.x.to_bytes(32, "big")),
        "y": enc(nums.y.to_bytes(32, "big")),
    }
    verifier = make_verifier(fetch=lambda: {"keys": [jwk]})
    assert verifier.verify(f"Bearer {mint(ec_key, alg='ES256')}").subject == SUBJECT


def test_jku_is_ignored_and_key_type_must_match_algorithm():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    calls = []
    verifier = make_verifier(fetch=lambda: calls.append(True) or {"keys": [rsa_jwk(key)]})
    token = mint(key, header_extra={"jku": "https://attacker.invalid/jwks.json"})
    assert verifier.verify(f"Bearer {token}").subject == SUBJECT
    assert calls == [True]
    ec_key = ec.generate_private_key(ec.SECP256R1())
    with pytest.raises(TokenFailure):
        verifier.verify(f"Bearer {mint(ec_key, alg='ES256')}")


@pytest.mark.parametrize(
    "header,expected", [(None, "missing"), ("Basic abc", "malformed"), ("Bearer", "malformed")]
)
def test_missing_or_malformed_authorization_is_401(header, expected):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with make_client(make_verifier(key=key)) as client:
        response = client.get("/v1/auth/me", headers={"Authorization": header} if header else {})
    assert response.status_code == 401
    assert response.json()["details"] == {"reason": expected}
    assert response.json()["error"] == "not_authenticated"
    assert response.json()["message"] == "Authentication required."
    assert response.headers["www-authenticate"] == "Bearer"
    assert re.fullmatch(r"req_[0-9a-f]{32}", response.headers["x-request-id"])
    assert response.json()["request_id"] == response.headers["x-request-id"]


@pytest.mark.parametrize(
    "changes,code,reason",
    [
        ({"iss": "https://other.test/auth/v1"}, 401, "invalid"),
        ({"aud": "other"}, 401, "invalid"),
        ({"exp": 1}, 401, "expired"),
        ({"nbf": (datetime.now(UTC) + timedelta(minutes=2)).timestamp()}, 401, "invalid"),
        ({"iat": (datetime.now(UTC) + timedelta(minutes=2)).timestamp()}, 401, "invalid"),
        ({"role": "anon"}, 401, "invalid"),
        ({"is_anonymous": True}, 401, "invalid"),
    ],
)
def test_invalid_claims_are_401(changes, code, reason):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    token = mint(key, claims=changes)
    with make_client(make_verifier(key=key)) as client:
        response = client.get("/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == code
    assert response.json()["details"] == {"reason": reason}


@pytest.mark.parametrize(
    "missing",
    ["iss", "aud", "exp", "iat", "sub", "role", "session_id", "is_anonymous"],
)
def test_required_claims_are_enforced(missing):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    token = mint(key, drop=(missing,))
    with make_client(make_verifier(key=key)) as client:
        response = client.get("/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 401
    assert response.json()["details"] == {"reason": "invalid"}


def test_bad_signature_and_disallowed_algorithm_are_401():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with make_client(make_verifier(key=key)) as client:
        bad_sig = client.get("/v1/auth/me", headers={"Authorization": f"Bearer {mint(other)}"})
        none_alg = mint(key, alg="none")
        bad_alg = client.get("/v1/auth/me", headers={"Authorization": f"Bearer {none_alg}"})
    assert bad_sig.status_code == bad_alg.status_code == 401
    hs256 = mint(key, alg="HS256")
    with make_client(make_verifier(key=key)) as client:
        rejected = client.get("/v1/auth/me", headers={"Authorization": f"Bearer {hs256}"})
    assert rejected.status_code == 401


def test_unknown_kid_and_rotation():
    clock = [0.0]
    old = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    new = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    state = {"keys": [rsa_jwk(old, "old")]}
    verifier = make_verifier(fetch=lambda: state, clock=lambda: clock[0])
    assert verifier.verify(f"Bearer {mint(old, kid='old')}").subject == SUBJECT
    clock[0] = 61
    state["keys"] = [rsa_jwk(new, "new")]
    assert verifier.verify(f"Bearer {mint(new, kid='new')}").subject == SUBJECT
    with pytest.raises(TokenFailure):
        verifier.verify(f"Bearer {mint(old, kid='old')}")


def test_unknown_kid_returns_401_after_successful_refresh():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    verifier = make_verifier(fetch=lambda: {"keys": [rsa_jwk(key)]})
    with pytest.raises(TokenFailure):
        verifier.verify(f"Bearer {mint(key, kid='unknown')}")


def test_unknown_kid_successful_refresh_does_not_refetch_when_interval_elapsed():
    clock = [0.0]
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    fetches = [0]

    def fetch():
        fetches[0] += 1
        clock[0] += 1
        return {"keys": [rsa_jwk(key)]}

    verifier = make_verifier(fetch=fetch, clock=lambda: clock[0], refresh_interval=1)
    with pytest.raises(TokenFailure) as error:
        verifier.verify(f"Bearer {mint(key, kid='unknown')}")
    assert error.value.reason == "invalid"
    assert fetches[0] == 1


def test_waiter_allows_owner_to_publish_after_fetch_deadline(monkeypatch):
    import app.security.auth as auth_module

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    validation_started = threading.Event()
    release_validation = threading.Event()
    original_jwk_key = auth_module._jwk_key

    def delayed_jwk_key(jwk, algorithm):
        validation_started.set()
        assert release_validation.wait(timeout=2)
        return original_jwk_key(jwk, algorithm)

    monkeypatch.setattr(auth_module, "_jwk_key", delayed_jwk_key)
    verifier = make_verifier(fetch=lambda: {"keys": [rsa_jwk(key)]}, fetch_timeout=0.1)
    token = f"Bearer {mint(key)}"
    with ThreadPoolExecutor(max_workers=2) as executor:
        owner = executor.submit(verifier.verify, token)
        assert validation_started.wait(timeout=1)
        waiter = executor.submit(verifier.verify, token)
        time.sleep(0.15)
        release_validation.set()
        assert owner.result(timeout=1).subject == SUBJECT
        assert waiter.result(timeout=1).subject == SUBJECT


def test_unknown_kid_during_outage_returns_503():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    verifier = make_verifier(fetch=lambda: (_ for _ in ()).throw(OSError("offline")))
    with pytest.raises(TokenFailure) as error:
        verifier.verify(f"Bearer {mint(key, kid='unknown')}")
    assert error.value.reason == "keys_unavailable"


def test_cold_jwks_outage_is_503():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    verifier = make_verifier(fetch=lambda: (_ for _ in ()).throw(OSError("offline")))
    with make_client(verifier) as client:
        response = client.get("/v1/auth/me", headers={"Authorization": f"Bearer {mint(key)}"})
    assert response.status_code == 503
    assert response.json()["error"] == "auth_keys_unavailable"
    assert response.json()["message"] == "Authentication key service is temporarily unavailable."
    assert response.json()["details"] == {}
    assert response.headers["retry-after"] == "30"


def test_warm_cache_uses_known_key_during_jwks_outage():
    clock = [0.0]
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    online = [True]

    def fetch():
        if not online[0]:
            raise OSError("offline")
        return {"keys": [rsa_jwk(key)]}

    verifier = make_verifier(
        fetch=fetch,
        clock=lambda: clock[0],
        cache_ttl=10,
        stale_grace=20,
        refresh_interval=1,
    )
    assert verifier.verify(f"Bearer {mint(key)}").subject == SUBJECT
    clock[0] = 11
    online[0] = False
    assert verifier.verify(f"Bearer {mint(key)}").subject == SUBJECT


def test_expired_stale_grace_returns_503():
    clock = [0.0]
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    online = [True]

    def fetch():
        if not online[0]:
            raise OSError("offline")
        return {"keys": [rsa_jwk(key)]}

    verifier = make_verifier(fetch=fetch, clock=lambda: clock[0], cache_ttl=10, stale_grace=2)
    verifier.verify(f"Bearer {mint(key)}")
    clock[0] = 61
    online[0] = False
    with pytest.raises(TokenFailure) as error:
        verifier.verify(f"Bearer {mint(key)}")
    assert error.value.reason == "keys_unavailable"


def test_unprovisioned_inactive_and_role_denial():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    token = mint(key)
    inactive = replace(USER, is_active=False, deactivated_at=datetime.now(UTC))
    with make_client(make_verifier(key=key), user=None) as client:
        missing = client.get("/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert missing.status_code == 403 and missing.json()["error"] == "account_not_provisioned"
    with make_client(make_verifier(key=key), user=inactive) as client:
        response = client.get("/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 403 and response.json()["error"] == "account_inactive"


@pytest.mark.parametrize(
    "user,error,action,fail_audit",
    [
        (None, "account_not_provisioned", "auth.account_not_provisioned", False),
        (
            replace(USER, is_active=False, deactivated_at=datetime.now(UTC)),
            "account_inactive",
            "auth.account_inactive",
            False,
        ),
        (None, "account_not_provisioned", "auth.account_not_provisioned", True),
        (
            replace(USER, is_active=False, deactivated_at=datetime.now(UTC)),
            "account_inactive",
            "auth.account_inactive",
            True,
        ),
    ],
)
def test_authenticated_denials_are_best_effort_audited(user, error, action, fail_audit):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    factory = FakeFactory(user, fail_audit=fail_audit)
    app = create_app(Settings(_env_file=None, env="test", database_url="sqlite://"))
    app.state.token_verifier = make_verifier(key=key)
    app.state.identity_uow_factory = factory
    with TestClient(app) as client:
        response = client.get("/v1/auth/me", headers={"Authorization": f"Bearer {mint(key)}"})
    assert response.status_code == 403 and response.json()["error"] == error
    if fail_audit:
        assert factory.events == []
    else:
        assert len(factory.events) == 1
        event = factory.events[0]
        assert event.action == action and event.outcome == "denied"
        assert event.request_id == response.headers["x-request-id"]


def test_role_denial_is_best_effort_audited_and_invalid_token_is_not():
    from fastapi import Depends

    from app.security.dependencies import require_roles

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    factory = FakeFactory()
    app = create_app(Settings(_env_file=None, env="test", database_url="sqlite://"))
    app.state.token_verifier = make_verifier(key=key)
    app.state.identity_uow_factory = factory

    @app.get("/test/admin")
    def admin_only(principal: Principal = Depends(require_roles("admin"))):  # noqa: B008
        return {"role": principal.role}

    with TestClient(app) as client:
        denied = client.get("/test/admin", headers={"Authorization": f"Bearer {mint(key)}"})
        factory.fail_audit = True
        denied_with_audit_failure = client.get(
            "/test/admin", headers={"Authorization": f"Bearer {mint(key)}"}
        )
        invalid = client.get("/test/admin", headers={"Authorization": "Bearer bad.token.value"})
        malformed = client.get("/test/admin", headers={"Authorization": "Basic malformed"})
    assert denied.status_code == 403
    assert factory.events[0].action == "authz.forbidden"
    assert factory.events[0].request_id == denied.headers["x-request-id"]
    assert invalid.status_code == 401
    assert malformed.status_code == 401
    assert denied_with_audit_failure.status_code == 403
    assert len(factory.events) == 1


def test_role_gate_and_registered_route_inventory():
    from fastapi import Depends

    from app.security.dependencies import require_roles

    app = create_app(Settings(_env_file=None, env="test", database_url="sqlite://"))
    routes = {
        (method.upper(), path)
        for path, operations in app.openapi()["paths"].items()
        for method in operations
    }
    assert routes == {
        ("GET", "/v1/health"),
        ("GET", "/v1/auth/me"),
        ("GET", "/v1/pending-accounts"),
        ("GET", "/v1/users"),
        ("POST", "/v1/users"),
        ("GET", "/v1/users/{user_id}"),
        ("PATCH", "/v1/users/{user_id}"),
        ("POST", "/v1/cultivars"),
        ("GET", "/v1/cultivars"),
        ("POST", "/v1/devices"),
        ("GET", "/v1/devices"),
        ("GET", "/v1/devices/{device_id}"),
        ("POST", "/v1/devices/{device_id}/retire"),
        ("GET", "/v1/devices/{device_id}/credentials"),
        ("DELETE", "/v1/devices/{device_id}/credentials/{credential_id}"),
        ("POST", "/v1/samples"),
        ("GET", "/v1/samples"),
        ("GET", "/v1/samples/{sample_id}"),
        ("GET", "/v1/samples/{sample_id}/summary"),
        ("POST", "/v1/sessions"),
        ("GET", "/v1/sessions"),
        ("GET", "/v1/sessions/{session_id}"),
        ("POST", "/v1/sessions/{session_id}/pairs"),
        ("GET", "/v1/sessions/{session_id}/pairs"),
        ("GET", "/v1/image-pairs/{pair_id}"),
        ("GET", "/v1/assets/{sha256}"),
        ("GET", "/v1/edge/samples"),
        ("PUT", "/v1/edge/assets/{sha256}"),
        ("POST", "/v1/edge/sync"),
        ("POST", "/v1/edge/runs"),
        ("GET", "/v1/edge/runs/{run_id}"),
        ("GET", "/v1/sync-conflicts"),
        ("GET", "/v1/runs"),
        ("POST", "/v1/runs"),
        ("GET", "/v1/runs/{run_id}"),
        ("GET", "/v1/runs/{run_id}/kernels"),
        ("GET", "/v1/runs/{run_id}/manifest"),
        ("GET", "/v1/runs/{run_id}/sweep"),
        ("GET", "/v1/runs/{run_id}/summary"),
        ("GET", "/v1/runs/{run_id}/export.{format}"),
        ("GET", "/v1/runs/{run_id}/assets/{sha256}"),
        ("POST", "/v1/evaluation/reference-kernels"),
        ("POST", "/v1/evaluation/assignments"),
        ("GET", "/v1/evaluation/agreement"),
        ("POST", "/v1/evaluation/matches:import"),
        ("GET", "/v1/benchmarks"),
        ("GET", "/v1/evaluator/assignments"),
        ("GET", "/v1/evaluator/tasks/{pair_id}/blinded"),
        ("GET", "/v1/evaluator/assets/{assignment_id}/{kind}"),
        ("POST", "/v1/evaluator/submissions"),
        ("GET", "/v1/evaluator/adjudications/{assignment_id}/{reference_kernel_id}"),
        ("POST", "/v1/evaluator/adjudications"),
    }

    app = create_app(Settings(_env_file=None, env="test", database_url="sqlite://"))
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    app.state.token_verifier = make_verifier(key=key)
    app.state.identity_uow_factory = FakeFactory()

    @app.get("/test/admin")
    def admin_only(principal: Principal = Depends(require_roles("admin"))):  # noqa: B008
        return {"role": principal.role}

    @app.get("/test/researcher")
    def researcher_only(
        principal: Principal = Depends(require_roles("researcher")),  # noqa: B008
    ):
        return {"role": principal.role}

    with TestClient(app) as client:
        response = client.get("/test/admin", headers={"Authorization": f"Bearer {mint(key)}"})
        allowed = client.get("/test/researcher", headers={"Authorization": f"Bearer {mint(key)}"})
    assert response.status_code == 403
    assert allowed.status_code == 200 and allowed.json() == {"role": "researcher"}


def test_signed_bearer_token_exercises_all_users_routes_and_shared_role_audit():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    researcher_auth_id, researcher_id = uuid4(), uuid4()
    researcher = replace(
        USER,
        id=researcher_id,
        auth_user_id=researcher_auth_id,
        display_name="Synthetic Researcher",
    )
    admin = replace(USER, role="admin", creation_source="bootstrap", bootstrap_slot=1)
    storage = FakeIdentityStorage()
    with storage.write() as scope:
        scope.acquire_admin_guard()
        scope.users.insert(admin)
        scope.users.insert(researcher)
        scope.commit()
    app = make_configured_app(key, storage)
    assert isinstance(app.state.auth_admin, FakeAuthAdmin)
    provider_id = uuid4()
    app.state.auth_admin.add(
        ProviderIdentity(
            auth_user_id=provider_id,
            email_normalized="new@example.test",
            email_confirmed=True,
            banned=False,
            anonymous=False,
        )
    )
    admin_token = mint(key)
    researcher_token = mint(key, claims={"sub": str(researcher_auth_id)})

    with TestClient(app) as client:
        linked = client.post(
            "/v1/users",
            headers={"Authorization": f"Bearer {admin_token}"},
            json={
                "auth_user_id": str(provider_id),
                "expected_email": "new@example.test",
                "display_name": "Synthetic New User",
                "role": "operator",
            },
        )
        assert linked.status_code == 201
        user_id = linked.json()["user"]["id"]
        listed = client.get("/v1/users", headers={"Authorization": f"Bearer {admin_token}"})
        fetched = client.get(
            f"/v1/users/{user_id}", headers={"Authorization": f"Bearer {admin_token}"}
        )
        patched = client.patch(
            f"/v1/users/{user_id}",
            headers={"Authorization": f"Bearer {admin_token}"},
            json={"expected_version": 1, "display_name": "Renamed Synthetic User"},
        )
        denied = client.get("/v1/users", headers={"Authorization": f"Bearer {researcher_token}"})

    assert linked.json()["user"]["id"] == user_id
    assert any(item["id"] == user_id for item in listed.json()["items"])
    assert fetched.json()["id"] == user_id
    assert patched.json()["display_name"] == "Renamed Synthetic User"
    assert denied.status_code == 403
    assert storage.audit_events[-1].action == "authz.forbidden"
    assert re.fullmatch(r"req_[0-9a-f]{32}", linked.headers["x-request-id"])


def test_users_provider_outage_returns_retry_after_with_signed_token():
    from app.integrations.fake_auth_admin import ProviderFault

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    admin = replace(USER, role="admin", creation_source="bootstrap", bootstrap_slot=1)
    storage = FakeIdentityStorage()
    with storage.write() as scope:
        scope.acquire_admin_guard()
        scope.users.insert(admin)
        scope.commit()
    app = make_configured_app(key, storage)
    assert isinstance(app.state.auth_admin, FakeAuthAdmin)
    app.state.auth_admin.inject(ProviderFault("unavailable"))
    with TestClient(app) as client:
        response = client.post(
            "/v1/users",
            headers={"Authorization": f"Bearer {mint(key)}"},
            json={
                "auth_user_id": str(uuid4()),
                "expected_email": "unavailable@example.test",
                "display_name": "Synthetic Unavailable User",
                "role": "operator",
            },
        )
    assert response.status_code == 503
    assert response.headers["retry-after"] == "30"


def test_database_outage_has_contract_503_envelope():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    app = create_app(Settings(_env_file=None, env="test", database_url="sqlite://"))
    app.state.token_verifier = make_verifier(key=key)
    app.state.identity_uow_factory = UnavailableFactory()
    with TestClient(app) as client:
        response = client.get("/v1/auth/me", headers={"Authorization": f"Bearer {mint(key)}"})
    assert response.status_code == 503
    assert response.json()["error"] == "database_unavailable"
    assert response.json()["message"] == "The database is temporarily unavailable."
    assert response.json()["details"] == {}
    assert response.headers["retry-after"] == "30"


def test_preflight_does_not_require_auth():
    with make_client(
        make_verifier(key=rsa.generate_private_key(public_exponent=65537, key_size=2048))
    ) as client:
        response = client.options(
            "/v1/auth/me",
            headers={
                "Origin": "http://localhost:5173",
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Headers": "authorization",
            },
        )
    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == "http://localhost:5173"
    assert "GET" in response.headers["access-control-allow-methods"]
    assert "authorization" in response.headers["access-control-allow-headers"].lower()
    assert response.headers["access-control-max-age"] == "600"
    assert response.headers["access-control-allow-methods"] == "GET, POST, PATCH"
    with make_client(
        make_verifier(key=rsa.generate_private_key(public_exponent=65537, key_size=2048))
    ) as client:
        denied = client.options(
            "/v1/auth/me",
            headers={
                "Origin": "https://not-allowed.invalid",
                "Access-Control-Request-Method": "GET",
            },
        )
    assert denied.status_code == 400
    assert "access-control-allow-origin" not in denied.headers
    with make_client(
        make_verifier(key=(key := rsa.generate_private_key(public_exponent=65537, key_size=2048)))
    ) as client:
        actual = client.get(
            "/v1/auth/me",
            headers={"Origin": "http://localhost:5173", "Authorization": f"Bearer {mint(key)}"},
        )
    assert actual.headers["access-control-expose-headers"] == "X-Request-ID, Retry-After, Location"


def test_openapi_documents_bearer_security_and_denial_contracts():
    app = create_app(Settings(_env_file=None, env="test", database_url="sqlite://"))
    schema = app.openapi()
    operation = schema["paths"]["/v1/auth/me"]["get"]
    assert "HTTPBearer" in schema["components"]["securitySchemes"]
    assert operation["security"] == [{"HTTPBearer": []}]
    for status, header in (("401", "WWW-Authenticate"), ("503", "Retry-After")):
        response = operation["responses"][status]
        assert "schema" in response["content"]["application/json"]
        assert header in response["headers"]
    assert "schema" in operation["responses"]["403"]["content"]["application/json"]


def test_dev_compose_environment_without_auth_starts_and_serves_health(monkeypatch):
    for name in (
        "GV_SUPABASE_URL",
        "GV_AUTH_ISSUER",
        "GV_AUTH_JWKS_URL",
        "GV_AUTH_PUBLIC_KEY",
    ):
        monkeypatch.delenv(name, raising=False)
    settings = Settings(
        _env_file=None,
        env="dev",
        database_url="postgresql+psycopg://gv_api:local@localhost:5432/grainvision_dev",
    )
    from app.schemas.health import HealthResponse

    monkeypatch.setattr(
        "app.routers.v1.health.get_health_status",
        lambda *_args, **_kwargs: HealthResponse(
            status="ok",
            app_version="test",
            database_reachable=True,
            alembic_current_revision="test",
            alembic_head_revision="test",
            alembic_up_to_date=True,
            blob_store_ready=True,
        ),
    )
    app = create_app(settings)
    with TestClient(app) as client:
        assert client.get("/v1/health").status_code == 200
        protected = client.get("/v1/auth/me")
    assert protected.status_code == 401
    assert protected.json()["details"] == {"reason": "missing"}


def test_cryptography_is_declared_as_runtime_dependency():
    project = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))
    assert "cryptography>=43,<46" in project["project"]["dependencies"]
    try:
        metadata_requires = requires("grainvision-api-server")
    except PackageNotFoundError:
        metadata_requires = None
    if metadata_requires is not None:
        assert any(item.startswith("cryptography>=43,<46") for item in metadata_requires)


def _serve_response(handler_type, callback):
    handler_type.do_GET = callback
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_type)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def test_jwks_redirect_is_rejected_without_following_location():
    redirected = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

    def endpoint(self):
        if self.path == "/jwks":
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/redirected")
            self.end_headers()
        else:
            redirected.append(True)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"keys": []}')

    server, thread = _serve_response(Handler, endpoint)
    try:
        verifier = HumanTokenVerifier(
            issuer="https://issuer.test/auth/v1",
            audience="authenticated",
            jwks_url=f"http://127.0.0.1:{server.server_port}/jwks",
        )
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        with pytest.raises(TokenFailure) as error:
            verifier.verify(f"Bearer {mint(key)}")
        assert error.value.reason == "keys_unavailable"
        assert redirected == []
    finally:
        server.shutdown()
        thread.join(timeout=2)
        server.server_close()


def test_jwks_download_has_total_deadline_for_trickling_body():
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

    def slow_endpoint(self):
        self.send_response(200)
        self.send_header("Content-Length", "32")
        self.end_headers()
        try:
            for _ in range(32):
                self.wfile.write(b" ")
                self.wfile.flush()
                time.sleep(0.03)
        except (BrokenPipeError, ConnectionResetError):
            pass

    server, thread = _serve_response(Handler, slow_endpoint)
    try:
        verifier = HumanTokenVerifier(
            issuer="https://issuer.test/auth/v1",
            audience="authenticated",
            jwks_url=f"http://127.0.0.1:{server.server_port}/jwks",
            fetch_timeout=0.15,
        )
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        started = time.monotonic()
        with pytest.raises(TokenFailure) as error:
            verifier.verify(f"Bearer {mint(key)}")
        assert error.value.reason == "keys_unavailable"
        assert time.monotonic() - started < 0.3
    finally:
        server.shutdown()
        thread.join(timeout=2)
        server.server_close()


def test_failed_refresh_cooldown_keeps_unknown_kid_as_503():
    clock = [0.0]
    old = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    new = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    online = [True]

    def fetch():
        if not online[0]:
            raise OSError("offline")
        return {"keys": [rsa_jwk(old, "old")]}

    verifier = make_verifier(fetch=fetch, clock=lambda: clock[0])
    verifier.verify(f"Bearer {mint(old, kid='old')}")
    clock[0], online[0] = 61, False
    for now in (61, 62):
        clock[0] = now
        with pytest.raises(TokenFailure) as error:
            verifier.verify(f"Bearer {mint(new, kid='new')}")
        assert error.value.reason == "keys_unavailable"


def test_fresh_known_key_is_not_blocked_by_slow_refresh():
    clock = [0.0]
    old = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    new = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    refresh_started = threading.Event()
    finish_refresh = threading.Event()
    fetch_count = [0]

    def fetch():
        fetch_count[0] += 1
        if fetch_count[0] > 1:
            refresh_started.set()
            finish_refresh.wait(timeout=3)
            return {"keys": [rsa_jwk(new, "new")]}
        return {"keys": [rsa_jwk(old, "old")]}

    verifier = make_verifier(
        fetch=fetch,
        clock=lambda: clock[0],
        cache_ttl=600,
        refresh_interval=60,
    )
    old_token = mint(old, kid="old")
    verifier.verify(f"Bearer {old_token}")
    clock[0] = 61
    with ThreadPoolExecutor(max_workers=1) as executor:
        refreshing = executor.submit(verifier.verify, f"Bearer {mint(new, kid='new')}")
        assert refresh_started.wait(timeout=1)
        started = time.monotonic()
        assert verifier.verify(f"Bearer {old_token}").subject == SUBJECT
        assert time.monotonic() - started < 1
        finish_refresh.set()
        assert refreshing.result(timeout=1).subject == SUBJECT


def test_cold_cache_concurrent_requests_share_successful_fetch():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    fetch_started = threading.Event()
    release_fetch = threading.Event()
    fetch_count = [0]

    def fetch():
        fetch_count[0] += 1
        fetch_started.set()
        assert release_fetch.wait(timeout=2)
        return {"keys": [rsa_jwk(key)]}

    verifier = make_verifier(fetch=fetch)
    token = f"Bearer {mint(key)}"
    with ThreadPoolExecutor(max_workers=2) as executor:
        first = executor.submit(verifier.verify, token)
        assert fetch_started.wait(timeout=1)
        second = executor.submit(verifier.verify, token)
        time.sleep(0.03)
        assert fetch_count[0] == 1
        release_fetch.set()
        assert first.result(timeout=1).subject == SUBJECT
        assert second.result(timeout=1).subject == SUBJECT
    assert fetch_count[0] == 1


def test_rotated_kid_concurrent_requests_share_successful_refresh():
    clock = [0.0]
    old = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    new = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    fetch_started = threading.Event()
    release_fetch = threading.Event()
    fetch_count = [0]

    def fetch():
        fetch_count[0] += 1
        if fetch_count[0] == 1:
            return {"keys": [rsa_jwk(old, "kid_1")]}
        fetch_started.set()
        assert release_fetch.wait(timeout=2)
        return {"keys": [rsa_jwk(old, "kid_1"), rsa_jwk(new, "kid_2")]}

    verifier = make_verifier(fetch=fetch, clock=lambda: clock[0])
    assert verifier.verify(f"Bearer {mint(old, kid='kid_1')}").subject == SUBJECT
    clock[0] = 61
    rotated_token = f"Bearer {mint(new, kid='kid_2')}"
    with ThreadPoolExecutor(max_workers=2) as executor:
        first = executor.submit(verifier.verify, rotated_token)
        assert fetch_started.wait(timeout=1)
        second = executor.submit(verifier.verify, rotated_token)
        time.sleep(0.03)
        assert fetch_count[0] == 2
        release_fetch.set()
        assert first.result(timeout=1).subject == SUBJECT
        assert second.result(timeout=1).subject == SUBJECT
    assert fetch_count[0] == 2


def test_concurrent_cold_callers_share_failed_fetch_result():
    fetch_started = threading.Event()
    release_fetch = threading.Event()
    fetch_count = [0]

    def fetch():
        fetch_count[0] += 1
        fetch_started.set()
        assert release_fetch.wait(timeout=2)
        raise OSError("offline")

    verifier = make_verifier(fetch=fetch)
    token = f"Bearer {mint(rsa.generate_private_key(public_exponent=65537, key_size=2048))}"
    with ThreadPoolExecutor(max_workers=2) as executor:
        first = executor.submit(verifier.verify, token)
        assert fetch_started.wait(timeout=1)
        second = executor.submit(verifier.verify, token)
        time.sleep(0.03)
        assert fetch_count[0] == 1
        release_fetch.set()
        for result in (first, second):
            with pytest.raises(TokenFailure) as error:
                result.result(timeout=1)
            assert error.value.reason == "keys_unavailable"
    assert fetch_count[0] == 1


@pytest.mark.parametrize("stale_grace", [0, 20])
def test_expired_cached_key_waits_for_inflight_refresh(stale_grace):
    clock = [0.0]
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    refresh_started = threading.Event()
    release_refresh = threading.Event()
    calls = [0]

    def fetch():
        calls[0] += 1
        if calls[0] > 1:
            refresh_started.set()
            assert release_refresh.wait(timeout=2)
        return {"keys": [rsa_jwk(key)]}

    verifier = make_verifier(
        fetch=fetch,
        clock=lambda: clock[0],
        cache_ttl=10,
        stale_grace=stale_grace,
        refresh_interval=1,
        fetch_timeout=1,
    )
    token = f"Bearer {mint(key)}"
    verifier.verify(token)
    clock[0] = 11
    with ThreadPoolExecutor(max_workers=2) as executor:
        refresh = executor.submit(verifier.verify, token)
        assert refresh_started.wait(timeout=1)
        concurrent = executor.submit(verifier.verify, token)
        time.sleep(0.03)
        assert not concurrent.done()
        release_refresh.set()
        assert refresh.result(timeout=1).subject == SUBJECT
        assert concurrent.result(timeout=1).subject == SUBJECT


@pytest.mark.parametrize("refreshing", [False, True])
@pytest.mark.parametrize("due", [False, True])
@pytest.mark.parametrize("last_failed", [False, True])
def test_past_stale_deadline_never_returns_cached_key(refreshing, due, last_failed):
    clock = [100.0]

    def unavailable():
        raise OSError("offline")

    cache = JwksCache(
        unavailable,
        ttl=10,
        stale_grace=20,
        refresh_interval=60,
        clock=lambda: clock[0],
        fetch_timeout=0.03,
    )
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
    cache.keys = {"kid": ("RS256", key)}
    cache.last_success = 0
    cache.last_attempt = 0 if due else 100
    cache.last_failed = last_failed
    if refreshing:
        cache._inflight_event = threading.Event()
        cache._inflight_deadline = time.monotonic() + 0.03
    with pytest.raises(JwksUnavailable):
        cache.get("kid", "RS256")


def test_failed_refresh_rechecks_stale_deadline_after_fetch():
    clock = [0.0]
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    online = [True]

    def fetch():
        if not online[0]:
            clock[0] = 2401
            raise OSError("offline")
        return {"keys": [rsa_jwk(key)]}

    verifier = make_verifier(
        fetch=fetch,
        clock=lambda: clock[0],
        cache_ttl=600,
        stale_grace=1800,
        refresh_interval=1,
    )
    verifier.verify(f"Bearer {mint(key)}")
    clock[0], online[0] = 2399, False
    with pytest.raises(TokenFailure) as error:
        verifier.verify(f"Bearer {mint(key)}")
    assert error.value.reason == "keys_unavailable"
