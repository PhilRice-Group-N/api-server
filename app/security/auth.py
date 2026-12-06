"""Human Supabase JWT verification with issuer-pinned asymmetric keys."""

from __future__ import annotations

import base64
import json
import time
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from threading import Event, Lock, Thread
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


class _FetchCancellation:
    """Cancellation signal and best-effort response cleanup for a timed-out fetch worker."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._cancelled = False
        self._response = None

    def register(self, response) -> None:  # noqa: ANN001
        with self._lock:
            self._response = response
            cancelled = self._cancelled
        if cancelled:
            self._schedule_close(response)

    def cancel(self) -> None:
        with self._lock:
            self._cancelled = True
            response = self._response
        if response is not None:
            self._schedule_close(response)

    def _schedule_close(self, response) -> None:  # noqa: ANN001
        def close() -> None:
            try:
                raw_socket = response.fp.raw._sock
                raw_socket.shutdown(2)
                raw_socket.close()
            except Exception:
                pass
            try:
                response.close()
            except Exception:
                pass

        Thread(target=close, daemon=True).start()


def _http_fetch_jwks(url: str, cancellation: _FetchCancellation, *, timeout: float):
    opener: OpenerDirector = build_opener(_RejectRedirects())
    request = Request(url, headers={"Accept": "application/json"})
    response = opener.open(request, timeout=timeout)
    cancellation.register(response)
    try:
        body = response.read(65537)
        if len(body) > 65536:
            raise ValueError("JWKS response is too large")
        return json.loads(body)
    finally:
        try:
            response.close()
        except Exception:
            pass


def _fetch_with_deadline(
    fetch: Callable[[], Mapping[str, object]],
    timeout: float,
    *,
    fetch_with_cancel: Callable[[_FetchCancellation], Mapping[str, object]] | None = None,
) -> Mapping[str, object]:
    """Run the complete open/read operation off-thread and enforce a caller-side deadline."""
    completed = Event()
    cancellation = _FetchCancellation()
    result: list[Mapping[str, object]] = []
    failure: list[BaseException] = []
    completed_at: list[float] = []
    deadline = time.monotonic() + timeout

    def worker() -> None:
        try:
            document = fetch_with_cancel(cancellation) if fetch_with_cancel else fetch()
            result.append(document)
        except BaseException as exc:
            failure.append(exc)
        finally:
            completed_at.append(time.monotonic())
            completed.set()

    Thread(target=worker, daemon=True).start()
    completed.wait(timeout=max(0.0, deadline - time.monotonic()))
    if not completed.is_set() or completed_at[0] > deadline:
        cancellation.cancel()
        raise TimeoutError("JWKS fetch exceeded its deadline")
    if failure:
        raise failure[0]
    return result[0]


def _b64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _b64_token_segment(value: str, *, allow_empty: bool = False) -> bytes:
    if not value:
        if allow_empty:
            return b""
        raise ValueError("Empty JWT segment")
    if "=" in value or len(value) % 4 == 1:
        raise ValueError("Invalid base64url segment")
    return base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)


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
        fetch_timeout: float = 3,
        fetch_with_cancel: Callable[[_FetchCancellation], Mapping[str, object]] | None = None,
    ) -> None:
        self.fetch, self.ttl, self.stale_grace = fetch, ttl, stale_grace
        self.refresh_interval, self.clock = refresh_interval, clock
        self.fetch_timeout, self.fetch_with_cancel = fetch_timeout, fetch_with_cancel
        self.keys: dict[str, tuple[str, object]] = {}
        self.last_success: float | None = None
        self.last_attempt: float | None = None
        self.last_failed = False
        self.lock = Lock()
        self._inflight_event: Event | None = None
        self._inflight_deadline: float | None = None

    def get(self, kid: str, algorithm: str):
        while True:
            with self.lock:
                now = self.clock()
                known = self.keys.get(kid)
                age = None if self.last_success is None else now - self.last_success

                # Fresh keys stay immediately available, even while another caller refreshes.
                if known is not None and age is not None and age < self.ttl:
                    if known[0] != algorithm:
                        raise TokenFailure("invalid")
                    return known[1], self.last_failed

                stale_allowed = (
                    known is not None
                    and age is not None
                    and self.last_failed
                    and self.stale_grace > 0
                    and age < self.ttl + self.stale_grace
                )
                due = self.last_attempt is None or now - self.last_attempt >= self.refresh_interval

                if self._inflight_event is not None:
                    if stale_allowed:
                        if known[0] != algorithm:
                            raise TokenFailure("invalid")
                        return known[1], True
                    inflight = self._inflight_event
                    deadline = self._inflight_deadline or time.monotonic()
                    should_fetch = False
                elif not due:
                    if stale_allowed:
                        if known[0] != algorithm:
                            raise TokenFailure("invalid")
                        return known[1], True
                    if known is None and self.last_failed:
                        raise JwksUnavailable
                    if known is None and self.last_success is not None and age < self.ttl:
                        raise TokenFailure("invalid")
                    raise JwksUnavailable
                else:
                    inflight = Event()
                    deadline = time.monotonic() + self.fetch_timeout
                    self._inflight_event = inflight
                    self._inflight_deadline = deadline
                    self.last_attempt = now
                    self.last_failed = False
                    should_fetch = True

            if not should_fetch:
                # Fetch I/O is bounded by deadline; waiters also need time for the
                # owner to validate and publish the bounded JWKS document.
                remaining = max(0.0, deadline - time.monotonic()) + 1.0
                if not inflight.wait(timeout=remaining):
                    raise JwksUnavailable
                # The fetch owner publishes cache/failure state before setting this event.
                continue

            try:
                doc = _fetch_with_deadline(
                    self.fetch,
                    self.fetch_timeout,
                    fetch_with_cancel=self.fetch_with_cancel,
                )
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
                failed_at = self.clock()
                with self.lock:
                    self.last_failed = True
                    self._inflight_event = None
                    self._inflight_deadline = None
                    inflight.set()
                    known = self.keys.get(kid)
                    age = None if self.last_success is None else failed_at - self.last_success
                    stale_allowed = (
                        known is not None
                        and age is not None
                        and self.stale_grace > 0
                        and age < self.ttl + self.stale_grace
                    )
                    if not stale_allowed:
                        raise JwksUnavailable from None
                    continue
            else:
                with self.lock:
                    self.keys = candidate
                    self.last_success = self.clock()
                    self.last_attempt = self.last_success
                    self.last_failed = False
                    self._inflight_event = None
                    self._inflight_deadline = None
                    inflight.set()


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
            raise RuntimeError("JWKS HTTP fetch must use cancellation-aware worker")

        def fetch_http(cancellation: _FetchCancellation) -> Mapping[str, object]:
            if not jwks_url:
                raise OSError("JWKS is not configured")
            return _http_fetch_jwks(jwks_url, cancellation, timeout=fetch_timeout)

        self._cache = JwksCache(
            fetch,
            cache_ttl,
            stale_grace,
            refresh_interval,
            clock,
            fetch_timeout,
            fetch_http if fetch_jwks is None else None,
        )

    def verify(self, authorization: str | None) -> VerifiedToken:
        if authorization is None:
            raise TokenFailure("missing")
        parts = authorization.split()
        if len(parts) != 2 or parts[0].lower() != "bearer":
            raise TokenFailure("malformed")
        segments = parts[1].split(".")
        if len(segments) != 3:
            raise TokenFailure("malformed")
        h, p, s = segments
        try:
            header = json.loads(_b64_token_segment(h))
            claims = json.loads(_b64_token_segment(p))
            signature = _b64_token_segment(s, allow_empty=True)
        except Exception:
            raise TokenFailure("malformed") from None
        if not isinstance(header, dict) or not isinstance(claims, dict):
            raise TokenFailure("malformed")
        try:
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
            _verify_signature(key, algorithm, f"{h}.{p}".encode(), signature)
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
