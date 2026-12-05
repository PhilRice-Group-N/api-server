"""Human Supabase JWT verification with issuer-pinned asymmetric keys."""

from __future__ import annotations

import base64
import json
import time
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from threading import Event, Lock, Timer
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, OpenerDirector, Request, build_opener
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from app.domain.identity_contract import TokenFailure, VerifiedToken


class JwksUnavailable(Exception):
    """No usable signing keys are available."""


class _RejectRedirects(HTTPRedirectHandler):
    """Reject every redirect so issuer-pinned JWKS retrieval cannot change origin."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        raise HTTPError(req.full_url, code, "JWKS redirects are not permitted", headers, fp)


def _http_fetch_jwks(url: str, *, timeout: float, clock: Callable[[], float]):
    opener: OpenerDirector = build_opener(_RejectRedirects())
    request = Request(url, headers={"Accept": "application/json"})
    finished = Event()
    response_holder = []
    deadline = clock() + timeout

    def abort_read() -> None:
        finished.set()
        if response_holder:
            response_holder[0].close()

    timer = Timer(timeout, abort_read)
    timer.daemon = True
    timer.start()
    response = None
    try:
        response = opener.open(request, timeout=timeout)
        response_holder.append(response)
        if finished.is_set() or clock() >= deadline:
            raise TimeoutError("JWKS fetch exceeded its deadline")
        body = response.read(65537)
        if finished.is_set() or clock() >= deadline:
            raise TimeoutError("JWKS body download exceeded its deadline")
    finally:
        timer.cancel()
        if response is not None:
            response.close()
    if len(body) > 65536:
        raise ValueError("JWKS response is too large")
    return json.loads(body)


def _b64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _jwk_key(item: Mapping[str, object], algorithm: str):
    if item.get("use", "sig") != "sig":
        raise ValueError("Not a signing key")
    if algorithm == "RS256" and item.get("kty") == "RSA":
        n = int.from_bytes(_b64(str(item["n"])), "big")
        e = int.from_bytes(_b64(str(item["e"])), "big")
        key = rsa.RSAPublicNumbers(e, n).public_key()
        if key.key_size < 2048:
            raise ValueError("RSA key is too short")
        return key
    if algorithm == "ES256" and item.get("kty") == "EC" and item.get("crv") == "P-256":
        return ec.EllipticCurvePublicNumbers(
            int.from_bytes(_b64(str(item["x"])), "big"),
            int.from_bytes(_b64(str(item["y"])), "big"),
            ec.SECP256R1(),
        ).public_key()
    raise ValueError("JWK type does not match algorithm")


def _verify_signature(key, algorithm: str, signing_input: bytes, signature: bytes) -> None:
    if algorithm == "RS256" and isinstance(key, rsa.RSAPublicKey):
        key.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
    elif algorithm == "ES256" and isinstance(key, ec.EllipticCurvePublicKey):
        if len(signature) != 64:
            raise InvalidSignature
        r = int.from_bytes(signature[:32], "big")
        s = int.from_bytes(signature[32:], "big")
        key.verify(encode_dss_signature(r, s), signing_input, ec.ECDSA(hashes.SHA256()))
    else:
        raise InvalidSignature


class JwksCache:
    """Atomic per-process JWKS cache with a failed-refresh stale grace window."""

    def __init__(
        self,
        fetch: Callable[[], Mapping[str, object]],
        ttl: int = 600,
        stale_grace: int = 1800,
        refresh_interval: int = 60,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.fetch, self.ttl, self.stale_grace = fetch, ttl, stale_grace
        self.refresh_interval, self.clock = refresh_interval, clock
        self.keys: dict[str, tuple[str, object]] = {}
        self.last_success: float | None = None
        self.last_attempt: float | None = None
        self.last_failed = False
        self.lock = Lock()
        self.refreshing = False

    def get(self, kid: str, algorithm: str):
        with self.lock:
            now = self.clock()
            fresh = self.last_success is not None and now - self.last_success < self.ttl
            known = self.keys.get(kid)
            if known is None and self.refreshing:
                raise JwksUnavailable
            if known is not None and fresh:
                if known[0] != algorithm:
                    raise TokenFailure("invalid") from None
                return known[1], self.last_failed
            if known is None and self.last_failed and self.last_attempt is not None:
                if now - self.last_attempt < self.refresh_interval:
                    raise JwksUnavailable
            due = self.last_attempt is None or now - self.last_attempt >= self.refresh_interval
            if not due or self.refreshing:
                if known is not None and self.last_success is not None:
                    if self.last_failed and now - self.last_success >= self.ttl + self.stale_grace:
                        raise JwksUnavailable
                    if known[0] != algorithm:
                        raise TokenFailure("invalid")
                    return known[1], self.last_failed
                if fresh and not self.last_failed:
                    raise TokenFailure("invalid")
                raise JwksUnavailable
            self.last_attempt = now
            self.refreshing = True

        try:
            doc = self.fetch()
            raw_keys = doc.get("keys")
            if not isinstance(raw_keys, list):
                raise ValueError("Invalid JWKS")
            candidate = {}
            for item in raw_keys:
                if not isinstance(item, dict) or not item.get("kid"):
                    continue
                alg = item.get("alg") or ("RS256" if item.get("kty") == "RSA" else "ES256")
                if alg not in ("ES256", "RS256") or item.get("use", "sig") != "sig":
                    continue
                candidate[str(item["kid"])] = (str(alg), _jwk_key(item, str(alg)))
            if not candidate:
                raise ValueError("Empty JWKS")
        except Exception:
            # Sample after network I/O: the fetch itself may have crossed the stale-key deadline.
            failed_at = self.clock()
            with self.lock:
                self.refreshing = False
                self.last_failed = True
                known = self.keys.get(kid)
                if (
                    self.last_success is None
                    or failed_at - self.last_success >= self.ttl + self.stale_grace
                    or known is None
                ):
                    raise JwksUnavailable from None
                if known[0] != algorithm:
                    raise TokenFailure("invalid") from None
                return known[1], True
        with self.lock:
            self.refreshing = False
            self.keys = candidate
            self.last_success = self.clock()
            self.last_failed = False
            known = self.keys.get(kid)
            if known is None:
                raise TokenFailure("invalid")
            if known[0] != algorithm:
                raise TokenFailure("invalid")
            return known[1], self.last_failed


class HumanTokenVerifier:
    """Verify configured ES256/RS256 bearer JWTs without trusting token metadata."""

    def __init__(
        self,
        *,
        issuer: str | None,
        audience: str,
        algorithms: tuple[str, ...] = ("ES256", "RS256"),
        jwks_url: str | None = None,
        public_key_pem: str | None = None,
        cache_ttl: int = 600,
        stale_grace: int = 1800,
        refresh_interval: int = 60,
        leeway: int = 30,
        fetch_jwks: Callable[[], Mapping[str, object]] | None = None,
        clock: Callable[[], float] = time.monotonic,
        fetch_timeout: float = 3,
    ) -> None:
        self.issuer, self.audience, self.algorithms, self.leeway = (
            issuer,
            audience,
            algorithms,
            leeway,
        )
        self._static_key = load_pem_public_key(public_key_pem.encode()) if public_key_pem else None

        def fetch() -> Mapping[str, object]:
            if fetch_jwks:
                return fetch_jwks()
            if not jwks_url:
                raise OSError("JWKS is not configured")
            return _http_fetch_jwks(jwks_url, timeout=fetch_timeout, clock=clock)

        self._cache = JwksCache(fetch, cache_ttl, stale_grace, refresh_interval, clock)

    def verify(self, authorization: str | None) -> VerifiedToken:
        if authorization is None:
            raise TokenFailure("missing")
        parts = authorization.split()
        if len(parts) != 2 or parts[0].lower() != "bearer":
            raise TokenFailure("malformed")
        try:
            h, p, s = parts[1].split(".")
            header, claims = json.loads(_b64(h)), json.loads(_b64(p))
            algorithm, kid = header.get("alg"), header.get("kid")
            if (
                algorithm not in self.algorithms
                or algorithm not in ("ES256", "RS256")
                or not isinstance(kid, str)
                or not kid
            ):
                raise TokenFailure("invalid")
            if self._static_key is not None:
                key, stale = self._static_key, False
            else:
                key, stale = self._cache.get(kid, algorithm)
            _verify_signature(key, algorithm, f"{h}.{p}".encode(), _b64(s))
            required = ("iss", "aud", "exp", "iat", "sub", "role", "session_id", "is_anonymous")
            if any(name not in claims for name in required):
                raise TokenFailure("invalid")
            aud = claims["aud"]
            if not isinstance(aud, (str, list)) or (
                isinstance(aud, list) and not all(isinstance(item, str) for item in aud)
            ):
                raise TokenFailure("invalid")
            if claims["iss"] != self.issuer or self.audience not in (
                [aud] if isinstance(aud, str) else aud
            ):
                raise TokenFailure("invalid")
            if (
                not isinstance(claims["sub"], str)
                or not isinstance(claims["session_id"], str)
                or not claims["session_id"]
                or not isinstance(claims["role"], str)
                or isinstance(claims["exp"], bool)
                or not isinstance(claims["exp"], (int, float))
                or isinstance(claims["iat"], bool)
                or not isinstance(claims["iat"], (int, float))
            ):
                raise TokenFailure("invalid")
            now = datetime.now(UTC).timestamp()
            if claims["exp"] <= now - self.leeway:
                raise TokenFailure("expired")
            if "nbf" in claims:
                if (
                    isinstance(claims["nbf"], bool)
                    or not isinstance(claims["nbf"], (int, float))
                    or claims["nbf"] > now + self.leeway
                ):
                    raise TokenFailure("invalid")
            if claims["iat"] > now + self.leeway:
                raise TokenFailure("invalid")
            if claims["role"] != "authenticated" or claims["is_anonymous"] is not False:
                raise TokenFailure("invalid")
            subject = UUID(claims["sub"])
            if str(subject) != claims["sub"]:
                raise TokenFailure("invalid")
            return VerifiedToken(
                subject,
                str(claims["session_id"]),
                datetime.fromtimestamp(claims["exp"], UTC),
            )
        except JwksUnavailable:
            raise TokenFailure("keys_unavailable") from None
        except TokenFailure:
            raise
        except Exception:
            raise TokenFailure("invalid") from None
