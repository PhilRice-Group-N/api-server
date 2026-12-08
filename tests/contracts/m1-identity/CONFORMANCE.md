# M1 Identity Contract Conformance (`m1-identity/0.3.0-proposed`)

Authoritative normative specification: Plan `022` (`022-m1-identity-design-reconciliation.md` §7.2, §10, §11).
Vendored contract snapshot: `documentation-and-architecture` commit `7b428af490c287fd38f2d9f22d0a2a5c6281bf8d` (`SOURCE_COMMIT`).
Contract status: `m1-identity/0.3.0-proposed` (**PROPOSED — provisional, not frozen**; `D6` is not frozen; Option A is used with no deny endpoint).

## 1. Comparison Rules (`tests/test_m1_contract_conformance.py`)

1. **Manifest & Completeness**
   - Every entry in `manifest.json` must exist on disk and match its recorded SHA-256 digest; no unlisted contract files may appear outside `SOURCE_COMMIT` and `CONFORMANCE.md`.
   - Every JSON fixture in `fixtures/*.json` (61 total) must belong to either the replayed set (48 fixtures: all 36 `common` + all 12 Package `L`) or `EXCLUDED_FIXTURES` (13 Package `P` fixtures), with zero overlap.
2. **HTTP Status & Contract Headers**
   - Status code matches the fixture exactly.
   - `X-Request-ID` is server-generated (`^req_[0-9a-f]{32}$`), never echoes a client-supplied header, and matches `body.request_id` on error envelopes and `audit_events.request_id` on audited operations.
   - `Location` on `201` equals `/v1/users/<created_user_id>`.
   - `Content-Type`, `WWW-Authenticate`, `Retry-After`, and `Cache-Control` match the fixture exactly.
   - CORS headers follow `README.md` §3: exact `Access-Control-Allow-Origin`, `Access-Control-Max-Age`, and `Access-Control-Expose-Headers`; absence of `Access-Control-Allow-Origin` on disallowed origins and absence of `Access-Control-Allow-Credentials` everywhere; `Access-Control-Allow-Methods` compared as a set; `Access-Control-Allow-Headers` compared case-insensitively allowing standard CORS-safelisted request headers (`Accept`, `Accept-Language`, `Content-Language`, `Content-Type`); `Vary` includes `Origin`.
3. **Error Envelopes (`status >= 400` JSON)**
   - Exact keys `{"error", "message", "request_id", "details"}`.
   - `error` matches the fixture exactly.
   - `message` is human-facing outer envelope copy owned by the frontend (`ADR7-7` / `api-design.md`); conformance asserts it is a non-empty string that never leaks bearer tokens, email addresses, provider IDs, or submitted invalid values.
   - `details` matches the fixture exactly (`401` `reason` ∈ `{"missing", "malformed", "expired", "invalid"}`, `409` conflict metadata, `422 identity_verification_failed` `reason`), except on `422 validation_error` where each item must have exact keys `{"type", "loc", "msg"}` and exact `(type, loc)` matching the fixture. Validation items whose `msg` is explicitly specified by the contract (`json_invalid` → `"Malformed JSON."`, per `022` §11.2 / `025` §2 N-02) are compared for exact `msg` equality; generic Pydantic validation `msg` strings must be non-empty and never echo submitted values or unknown property names.
4. **Success Bodies (`status < 400` JSON)**
   - Exact object key sets at every nesting level.
   - **Timestamps** (`022` §11: RFC 3339 UTC with `Z`, 0–6 fractional digits): validated as RFC 3339 UTC strings ending with `Z` and compared by parsed UTC `datetime` value for seeded records (and verified as aware UTC timestamps for write-time generated fields).
   - **Cursors** (`022` §11.7: opaque base64url strings): when non-null, asserted to be unpadded base64url, round-trip decodable by the route's cursor codec, and rejected with `422 validation_error` when malformed. Multi-page replay (`users-list-200-last-page`) obtains its continuation cursor from the application's preceding pages rather than assuming a specific internal encoding on `/v1/users`.
   - **Generated IDs**: `POST /v1/users` `201` `user.id` is asserted as a canonical v4 UUID matching `Location`; all seeded entity IDs, roles, versions, display names, `PendingAccount` fields (`auth_user_id`, `email`, `provider`, `created_at`), and `operation_id` match the fixture literally.

## 2. Explicit Fixture Exclusions (13 of 61)

All 13 excluded fixtures belong to **Package P** (`"package": "P"`), which covers server-side identity provisioning (`202 ProvisioningPending`, `operation_id` state machine, and `idempotency_key` replay). Package P is deferred out of M1 local scope per Proposal `026` (Package L link-only selected for M1).

| Fixture ID | Package | Reason for Exclusion |
|---|---|---|
| `users-create-P-200-replay-completed` | `P` | Package P server-side provisioning deferred per Proposal 026 (Package L link-only implemented). |
| `users-create-P-200-replay-completed-edited` | `P` | Package P server-side provisioning deferred per Proposal 026 (Package L link-only implemented). |
| `users-create-P-201` | `P` | Package P server-side provisioning deferred per Proposal 026 (Package L link-only implemented). |
| `users-create-P-202-pending` | `P` | Package P server-side provisioning deferred per Proposal 026 (Package L link-only implemented). |
| `users-create-P-202-replay-pending` | `P` | Package P server-side provisioning deferred per Proposal 026 (Package L link-only implemented). |
| `users-create-P-409-identity-unlinked` | `P` | Package P server-side provisioning deferred per Proposal 026 (Package L link-only implemented). |
| `users-create-P-409-in-progress` | `P` | Package P server-side provisioning deferred per Proposal 026 (Package L link-only implemented). |
| `users-create-P-409-key-reuse` | `P` | Package P server-side provisioning deferred per Proposal 026 (Package L link-only implemented). |
| `users-create-P-409-replay-abandoned` | `P` | Package P server-side provisioning deferred per Proposal 026 (Package L link-only implemented). |
| `users-create-P-409-replay-already-linked` | `P` | Package P server-side provisioning deferred per Proposal 026 (Package L link-only implemented). |
| `users-create-P-409-replay-needs-attention` | `P` | Package P server-side provisioning deferred per Proposal 026 (Package L link-only implemented). |
| `users-create-P-422-provisioning-rejected` | `P` | Package P server-side provisioning deferred per Proposal 026 (Package L link-only implemented). |
| `users-create-P-422-replay-failed` | `P` | Package P server-side provisioning deferred per Proposal 026 (Package L link-only implemented). |
