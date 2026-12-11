# Provisional Contract — M1 Human Identity (`m1-identity/0.4.0-proposed`)

> **M1 identity: PROPOSED** — see [`022`](../../../api-server/plans/022-m1-identity-design-reconciliation.md) (reconciles [`016`](../../../api-server/plans/016-corrected-m1-implementation-readiness.md)); not approved, not implementation-authorized.
> **Contract status:** **PROPOSED — provisional, not frozen.** Not reviewed by FE or QA, not owner-approved (`M1-D1`–`M1-D9` pending), and not frozen until the WG-3 OpenAPI `/v1` freeze.

| Field | Value |
|---|---|
| Contract version | `m1-identity/0.4.0-proposed` |
| Status | `PROPOSED — provisional, not frozen` |
| Tracking issue | [`PhilRice-Group-N/api-server#2`](https://github.com/PhilRice-Group-N/api-server/issues/2) (`BE-M1-01`; `GV-ARCH-03`, `GV-API-01`; `DO-3.1` / `BE-OBJ-01`) |
| Authoritative design | [`../../../api-server/plans/022-m1-identity-design-reconciliation.md`](../../../api-server/plans/022-m1-identity-design-reconciliation.md) §11 (reconciling [`016`](../../../api-server/plans/016-corrected-m1-implementation-readiness.md) §9) |
| OpenAPI notes | [`openapi-compatibility-notes.md`](openapi-compatibility-notes.md) |
| Integrity manifest | [`manifest.json`](manifest.json) (SHA-256 over the contract README, compatibility notes and fixture JSON) |

## 1. How to use these fixtures

The outer error `message` is illustrative text. Timestamps use RFC 3339 UTC with `Z` and allow zero to six fractional digits. Pagination cursors are opaque; clients must pass them back unchanged.

- **Frontend (`web-dashboard`):** Mock `/v1/auth/me` and `/v1/users*` responses directly from [`fixtures/`](fixtures/) before backend identity code exists. Fixtures tagged `"package": "common"` apply regardless of `M1-D4`–`M1-D6`; `"package": "L"` applies if link-only is selected; `"package": "P"` applies if server-side provisioning is selected.
- **Backend (`api-server`, future issue `#7`):** Copy the approved subset (`common` + chosen package `L` or `P`) into `tests/contract/m1_identity/` alongside a SHA-256 check against [`manifest.json`](manifest.json) (`022` §14.1, §14.3).
- **QA:** Use each fixture's `request`, `response`, and (for [`audit-correlation.json`](fixtures/audit-correlation.json)) `expected_audit_event` as deterministic contract and security oracles.
- **Synthetic hygiene:** Every UUID is synthetic v4, every domain uses `.invalid`, and every bearer credential is a literal `<synthetic-access-token:...>` placeholder (never a real JWT). These fixture responses contain no provider user IDs, email addresses, or submitted validation values. The single exception is the proposed admin-only pending-account page (`022` §11.3 exception, ADR7-3), which carries `auth_user_id` and a synthetic `.invalid` email.

## 2. Synthetic directory state used across fixtures

| Label | `users.id` | `role` | `is_active` | `version` | `created_at` | `created_by_user_id` |
|---|---|---|---|---|---|---|
| Admin A (bootstrap) | `3f6c1a2e-8b4d-4c1e-9a7f-2d5e6b7c8a90` | `admin` | `true` | `1` | `2026-12-01T09:00:00.000000Z` | `null` |
| Admin B | `1b3d5f7a-9c2e-4d6f-8a1b-3c5e7f9a2b4d` | `admin` | `true` | `1` | `2026-12-01T09:30:00.000000Z` | Admin A |
| Researcher R | `5b7e9d1f-2a4c-4e6b-8d0f-1a3c5e7b9d2f` | `researcher` | `true` | `3` | `2026-12-01T10:00:00.000000Z` | Admin A |
| Operator O | `7d9f1b3e-4c6a-4e8b-a0c2-3e5a7c9e1b4d` | `operator` | `true` | `1` | `2026-12-01T10:05:00.000000Z` | Admin A |
| Evaluator E | `9e1a3c5b-6d8f-4a0c-b2e4-5f7a9c1e3b6d` | `evaluator` | `true` | `1` | `2026-12-01T10:10:00.000000Z` | Admin A |
| Inactive I | `2c4e6a8b-0d2f-4b4d-86f8-7a9c1e3f5b8d` | `researcher` | `false` (`deactivated_at = 2026-12-02T08:00:00.000000Z`) | `2` | `2026-12-01T10:15:00.000000Z` | Admin A |
| New user N (created) | `4a6c8e0f-2b4d-4f6a-88c0-9e1b3d5f7a2c` | `operator` | `true` | `1` | `2026-12-03T08:15:30.123456Z` | Admin A |

Provider subjects (`auth_user_id`, never serialized in responses): Admin A `a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d`, Admin B `e5f6a7b8-c9d0-4e1f-8a2b-4c5d6e7f8091`, Researcher R `b2c3d4e5-f6a7-4b8c-9d0e-1f2a3b4c5d6e`, Unprovisioned subject `c3d4e5f6-a7b8-4c9d-8e0f-2a3b4c5d6e7f`, New user N `d4e5f6a7-b8c9-4d0e-9f1a-3b4c5d6e7f80`. Pending provider identities (proposed, ADR7-3; no `users` row): the unprovisioned subject above (`pending.one@example.invalid`, `email`, created `2026-12-04T08:00:00.000000Z`) and `f1e2d3c4-b5a6-4978-8a9b-0c1d2e3f4a5b` (`pending.two@example.invalid`, `google`, created `2026-12-04T09:00:00.000000Z`). Package P operation ID: `6e8a0c2d-4f6b-4a8c-9e0a-1c3e5a7b9d4f`; idempotency key: `8f0b2d4e-6a8c-4c0e-a2b4-3d5f7a9c1e6b`; email: `new.operator@example.invalid`.

## 3. Scenario coverage table

Maps every required scenario from [`api-server#2`](https://github.com/PhilRice-Group-N/api-server/issues/2) and `022` §11 to fixture files:

| Scenario category | Package | Fixture ID(s) | Route & outcome |
|---|---|---|---|
| Valid active identity | `common` | [`auth-me-200-active`](fixtures/auth-me-200-active.json), [`auth-me-200-evaluator`](fixtures/auth-me-200-evaluator.json) | `GET /v1/auth/me` → `200 Me` (researcher and evaluator) |
| Expired token | `common` | [`auth-me-401-expired`](fixtures/auth-me-401-expired.json) | `GET /v1/auth/me` → `401 not_authenticated` (`reason: "expired"`, `WWW-Authenticate: Bearer`) |
| Invalid / missing / malformed token | `common` | [`auth-me-401-invalid`](fixtures/auth-me-401-invalid.json), [`auth-me-401-missing`](fixtures/auth-me-401-missing.json), [`auth-me-401-malformed`](fixtures/auth-me-401-malformed.json) | `GET /v1/auth/me` → `401 not_authenticated` (`reason: "invalid" \| "missing" \| "malformed"`) |
| Unprovisioned identity | `common` | [`auth-me-403-not-provisioned`](fixtures/auth-me-403-not-provisioned.json) | `GET /v1/auth/me` → `403 account_not_provisioned` (`details: {}`) |
| Inactive application account | `common` | [`auth-me-403-inactive`](fixtures/auth-me-403-inactive.json) | `GET /v1/auth/me` → `403 account_inactive` (`details: {}`) |
| Unauthorized application role | `common` | [`users-list-403-operator`](fixtures/users-list-403-operator.json) | `GET /v1/users` as operator → `403 forbidden` (`details: {}`) |
| Generic denial (zero disclosure) | `common` | [`users-get-403-evaluator-existing`](fixtures/users-get-403-evaluator-existing.json), [`users-get-403-evaluator-nonexistent`](fixtures/users-get-403-evaluator-nonexistent.json) | `GET /v1/users/{id}` as evaluator → identical `403 forbidden` shape whether target exists or not (only `request_id` differs) |
| Admin user directory & detail | `common` | [`users-list-200-admin`](fixtures/users-list-200-admin.json), [`users-list-200-last-page`](fixtures/users-list-200-last-page.json), [`users-get-200-admin`](fixtures/users-get-200-admin.json), [`users-get-404-admin`](fixtures/users-get-404-admin.json) | `GET /v1/users` cursor pagination (`next_after` opaque string / `null`) and `GET /v1/users/{id}` (`200` / `404`) |
| Admin account creation | `L`, `P` | [`users-create-L-201`](fixtures/users-create-L-201.json), [`users-create-L-409-already-exists`](fixtures/users-create-L-409-already-exists.json), [`users-create-L-422-verification-failed`](fixtures/users-create-L-422-verification-failed.json), [`users-create-P-201`](fixtures/users-create-P-201.json), [`users-create-P-409-in-progress`](fixtures/users-create-P-409-in-progress.json), [`users-create-P-409-identity-unlinked`](fixtures/users-create-P-409-identity-unlinked.json) | `POST /v1/users` → `201 UserCreated` (`Location`), duplicate/concurrent/unlinked `409`s, and Package L `422 identity_verification_failed` |
| Pending provisioning | `P` | [`users-create-P-202-pending`](fixtures/users-create-P-202-pending.json), [`users-create-P-202-replay-pending`](fixtures/users-create-P-202-replay-pending.json) | `POST /v1/users` → `202 ProvisioningPending` (`state: "requested" \| "auth_created"`, `Retry-After: 30`) |
| Idempotent replay & key reuse | `L`, `P` | [`users-create-L-200-replay`](fixtures/users-create-L-200-replay.json), [`users-create-P-200-replay-completed`](fixtures/users-create-P-200-replay-completed.json), [`users-create-P-409-key-reuse`](fixtures/users-create-P-409-key-reuse.json) | `POST /v1/users` → `200 UserCreated` on identical replay; `409 idempotency_key_reuse` on body mismatch (Package P) |
| Lifecycle, version conflict & last-admin | `common` | [`users-patch-200-deactivate`](fixtures/users-patch-200-deactivate.json), [`users-patch-409-version-conflict`](fixtures/users-patch-409-version-conflict.json), [`users-patch-409-last-admin`](fixtures/users-patch-409-last-admin.json) | `PATCH /v1/users/{id}` → `200 User`, `409 version_conflict` (`{expected_version, current_version}`), `409 last_admin` |
| Safe validation failure | `common` | [`users-create-422-validation-safe`](fixtures/users-create-422-validation-safe.json) | `POST /v1/users` → `422 validation_error` with `{type, loc, msg}` items only; uses Package L fields as the example request. The same error envelope applies in Package P |
| Provider / JWKS outage | `common`, `L` | [`auth-me-503-keys-unavailable`](fixtures/auth-me-503-keys-unavailable.json), [`users-create-L-503-provider-unavailable`](fixtures/users-create-L-503-provider-unavailable.json) | `503 auth_keys_unavailable` and `503 auth_provider_unavailable` with `Retry-After: 30` |
| Definitive provisioning rejection | `P` | [`users-create-P-422-provisioning-rejected`](fixtures/users-create-P-422-provisioning-rejected.json) | `POST /v1/users` → `422 provisioning_rejected` with `operation_id` |
| Local identity store unavailable | `common` | [`auth-me-503-database-unavailable`](fixtures/auth-me-503-database-unavailable.json) | `GET /v1/auth/me` → `503 database_unavailable` after token verification. The example delay is illustrative |
| CORS preflight & exposed headers | `common` | [`cors-preflight-allowed`](fixtures/cors-preflight-allowed.json), [`cors-preflight-disallowed`](fixtures/cors-preflight-disallowed.json), [`cors-actual-response-headers`](fixtures/cors-actual-response-headers.json) | `OPTIONS /v1/users` (`200` allowed vs `400` disallowed) and `GET /v1/auth/me` (`Access-Control-Expose-Headers: X-Request-ID, Retry-After, Location`) |
| Pending accounts *(proposed, ADR7-3)* | `L` | [`pending-accounts-200-admin`](fixtures/pending-accounts-200-admin.json), [`pending-accounts-403-operator`](fixtures/pending-accounts-403-operator.json), [`pending-accounts-503-provider-unavailable`](fixtures/pending-accounts-503-provider-unavailable.json) | `GET /v1/pending-accounts` → `200 PendingAccountPage` (`Cache-Control: no-store`), generic `403 forbidden` for non-admins, and `503 auth_provider_unavailable` with `Retry-After: 30` and no partial list when the provider listing is unavailable or incomplete (`022` §11.10) |
| Server-owned audit correlation | `common` | [`audit-correlation`](fixtures/audit-correlation.json) | Client `X-Request-ID` ignored for storage/echo; server `req_<32 hex>` matches response `X-Request-ID` and `expected_audit_event.request_id` |

For CORS, treat the fixture response headers as required values. Compare methods as a set and header names case-insensitively, and allow additional CORS-safelisted request headers. QA should verify that server request IDs are present on middleware-generated preflights as well as application responses.

### Targeted review scenarios

- Package L repeats verify provider eligibility again. See fixtures
  `users-create-L-409-repeat-{role-changed,name-changed,inactive}` and
  `users-create-L-503-repeat-outage`. A matching active row returns the
  current representation; the request is a conditional link.
- Package P fixtures distinguish provider outcome from email verification,
  completed replay after edits, definitive failure, abandonment, already
  linked and needs-attention outcomes. A 201 means linked and audited.
- JWKS fixtures exercise failed refresh and cooldown with unknown keys,
  successful-set cooldown, known stale acceptance and expired grace.
- For `users-post-422-malformed-json` and `users-patch-422-malformed-json`,
  send the request body string as raw bytes, without JSON string encoding.
  The fixed syntactic failure precedes auth. Valid JSON and GET parameters
  follow the role gate. Pagination examples are standalone snapshots.
- Run [tracked validation](../../../tools/m1-identity/README.md) from a clean checkout.

## 4. FE and QA review checklist (from `022` §11.9)

FE and QA have **not** reviewed this contract. Requested review (to be recorded on the documentation PR or [`api-server#2`](https://github.com/PhilRice-Group-N/api-server/issues/2), not assumed):

1. **FE:** Can `web-dashboard` implement flows [`022` §11.1](../../../api-server/plans/022-m1-identity-design-reconciliation.md#111-flows-browser) against the fixtures without backend code? Which of Package L / P fits the admin screen?
2. **FE:** Is `UserPage` / `next_after` acceptable for the admin list?
3. **QA:** Are the fixtures sufficient as oracles for valid, expired, invalid, unprovisioned, inactive, wrong role, generic denial, create/pending/replay, version conflict, validation and preflight?
4. **QA:** Is the server audit correlation (`X-Request-ID` = `audit_events.request_id`) testable as specified?
