from __future__ import annotations

import base64
import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient

from app.config import Settings
from app.domain.identity_contract import TokenFailure, UserRecord
from app.main import create_app
from app.security.auth import HumanTokenVerifier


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
    def __init__(self, user):
        self.users, self.user = self, user

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return None

    def by_auth_uid(self, subject):
        return self.user if subject == SUBJECT else None


class FakeFactory:
    def __init__(self, user=USER):
        self.user = user

    def read(self):
        return FakeUow(self.user)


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


def test_role_gate_and_registered_route_inventory():
    from fastapi import Depends

    from app.domain.identity_contract import Principal
    from app.security.dependencies import require_roles

    app = create_app(Settings(_env_file=None, env="test", database_url="sqlite://"))
    routes = {
        (method.upper(), path)
        for path, operations in app.openapi()["paths"].items()
        for method in operations
    }
    assert routes == {("GET", "/v1/health"), ("GET", "/v1/auth/me")}
    # `/v1/auth/me` is this issue's D6 route; `/v1/users*` belongs to issue #6.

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
