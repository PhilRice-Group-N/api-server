# OpenAPI Compatibility Notes — M1 Identity (`m1-identity/0.3.0-proposed`)

> **M1 identity: PROPOSED** — see [`022`](../../../api-server/plans/022-m1-identity-design-reconciliation.md) (reconciles [`016`](../../../api-server/plans/016-corrected-m1-implementation-readiness.md)); not approved, not implementation-authorized.
> **Contract status:** **PROPOSED — provisional, not frozen.** Authoritative OpenAPI `/v1` generation belongs exclusively to [`PhilRice-Group-N/api-server`](https://github.com/PhilRice-Group-N/api-server) (`openapi/v1.json`) once owner decisions `M1-D1`–`M1-D9` and consumer review (`022` §11.9) are completed and WG-3 freezes the `/v1` spec.

This note documents how the provisional M1 identity contract ([`022` §11](../../../api-server/plans/022-m1-identity-design-reconciliation.md#11-frontend-identity-contract-gv-c04-proposed-for-m1-d6)) maps cleanly onto **OpenAPI 3.1** (FastAPI's default output) and generated TypeScript clients (`openapi-typescript` + `openapi-fetch` in `web-dashboard`).

## 1. Security scheme (`bearerAuth`)

All five M1 routes require an HTTP Bearer access token issued by Supabase Auth (or the local test issuer in automated tests):

```yaml
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
      bearerFormat: JWT
      description: >
        Supabase Auth access token (asymmetric ES256/RS256). FastAPI verifies
        the JWT locally via JWKS and resolves application authorization solely
        from gv.users (SB-02, SB-08). No cookies are used.
```

- Every M1 operation declares `security: [{ bearerAuth: [] }]`.
- Unauthenticated `GET /v1/health` declares `security: []`.
- Device routes (`/v1/edge/*` and device-authenticated `POST /v1/sessions`, deferred to WG-4b / M4) will use separate API-key header schemes (`X-Device-ID`, `X-Device-Token`) so human and device auth never share a scheme.

## 2. Shared `ErrorEnvelope` and safe `ValidationErrorItem`

FastAPI's default `HTTPValidationError` describes its own validation response shape. At the referenced WG-1 backend revision, GrainVision's custom handler wraps Pydantic v2 error items verbatim, which can include `input`, `ctx`, and `url`. Under [`022` R-04](../../../api-server/plans/022-m1-identity-design-reconciliation.md#3-implementation-reality-at-a79432e-amendments-to-016) (aligned with `api-server#3`), `/v1` overrides FastAPI's `422` response schema in OpenAPI so all HTTP error statuses (`401`, `403`, `404`, `409`, `422`, `500`, `503`) share one `ErrorEnvelope`:

- `ErrorEnvelope`: `{ error: string, message: string, request_id: string, details: object }`
- `ValidationErrorItem`: `{ type: string, loc: (string | integer)[], msg: string }` (`additionalProperties: false` — never `input`, `ctx`, or `url`)
- On `422 validation_error`, `details` conforms to `{ errors: ValidationErrorItem[] }`. On `422 identity_verification_failed` (Package L) or `422 provisioning_rejected` (Package P), `details` carries `{ reason }` or `{ operation_id }`. OpenAPI documents `422` using `ErrorEnvelope` with a `details` union (`oneOf`) or typed examples per error code.

[Backend PR #27](https://github.com/PhilRice-Group-N/api-server/pull/27)
at `b5950dc8e943bbc64387df61b5c6c1fb775d62c6` trims the final
`extra_forbidden` segment. A top-level unknown property therefore uses
`loc: ["body"]`. The backend patch adds a whole-response regression.
Re-review and merge are pending. The M1 contract additionally proposes a
fixed malformed-JSON item (body-only location) before dependency checks
and fixed UUID/limit parsing messages after the role gate. These M1
projections and precedence still need implementation evidence. Preserve
schema-derived fields, never echo unexpected keys, raw values or fragments.

## 3. Package-dependent `POST /v1/users` schema (Package L vs Package P)

Owner decisions `M1-D4`, `M1-D5`, and `M1-D6` select **either** Package L **or** Package P before implementation (`022` §8, §13). Only the selected package's schema will appear in the generated `openapi/v1.json`:

| Aspect | Package L (`M1-D4` declined — link-only) | Package P (`M1-D4` approved — server-side provisioning) |
|---|---|---|
| Request body schema | `LinkUserRequest`: `{ auth_user_id, expected_email, display_name, role }` (`additionalProperties: false`) | `CreateUserRequest`: `{ idempotency_key, email, display_name, role }` (`additionalProperties: false`; key in body per `022` X-10 / TP-3, no `Idempotency-Key` header) |
| `201 Created` body | `UserCreated` (`{ user: User, operation_id: null }`) + `Location` header | `UserCreated` (`{ user: User, operation_id: uuid }`) + `Location` header |
| `200 OK` replay body | `UserCreated` (`{ user: User, operation_id: null }`) | `UserCreated` (`{ user: User, operation_id: uuid }`) |
| `202 Accepted` | **Not documented / never returned** | `ProvisioningPending`: `{ operation_id: uuid, state: "requested" \| "auth_created", pending_reason: "provider_outcome" \| "email_verification", retry_after_seconds: integer }` + `Retry-After` header |

Package L verifies the provider on repeat and can return 200 or conflict/outage.
Package P uses the persisted operation outcome and returns the current linked
user on completed replay. On 201 the operator may display “Account linked”;
the response does not promise email delivery or session readiness. For
`email_verification` pending, instruct the recipient to complete the approved
provider email flow. Abandoned and needs-attention outcomes return separate
409 codes with operation IDs and require admin intervention.

Both packages use the same `UserCreated` shape (`022` X-11). In OpenAPI, give `200` and `201` their own response entries referencing `#/components/schemas/UserCreated`. In Package P, the `202` entry references `#/components/schemas/ProvisioningPending`.

## 4. OpenAPI 3.1 `null` unions vs OpenAPI 3.0 `nullable`

FastAPI 0.115+ emits **OpenAPI 3.1.0**, which represents nullable fields as JSON Schema type unions rather than OpenAPI 3.0's `nullable: true`:

```json
{
  "anyOf": [{ "type": "string", "format": "uuid" }, { "type": "null" }]
}
```

Affected M1 DTO properties:

- `User.created_by_user_id`: `string (uuid) | null` (`null` for bootstrap and break-glass recovery rows)
- `User.deactivated_at`: `string (date-time) | null` (`null` when `is_active == true`)
- `UserPage.next_after`: `string | null` (`null` on the final page)
- `UserCreated.operation_id`: `string (uuid) | null` (`null` in Package L; UUID in Package P)

`openapi-typescript` v7+ natively supports OpenAPI 3.1 `anyOf: [T, { type: "null" }]` and generates `string | null` in TypeScript. Do not downgrade FastAPI's schema version to 3.0.x unless a downstream code generator defect is proven.

## 5. Response headers in OpenAPI and CORS

Every operation documents `X-Request-ID` (`type: string`, pattern `^req_[0-9a-f]{32}$`), and specific statuses document:

- `201 Created` (`POST /v1/users`): `Location` (`type: string`, e.g. `/v1/users/{user_id}`)
- `202 Accepted` (`POST /v1/users`, Package P) and `503 Service Unavailable`: `Retry-After` (`type: integer` seconds on wire as decimal digits, e.g. `30`)
- `401 Unauthorized`: `WWW-Authenticate` (`Bearer`)

Because browsers hide non-CORS-safelisted response headers from JavaScript `fetch()`, `CORSMiddleware` must declare `expose_headers=["X-Request-ID", "Retry-After", "Location"]`, `allow_methods=["GET", "POST", "PATCH"]`, `allow_headers=["Authorization", "Content-Type"]`, `allow_credentials=False`, and `max_age=600` (`022` R-03, §11.5). Note that CORS `OPTIONS` preflight responses (`200` or Starlette's `400 Disallowed CORS origin` plain-text response) are handled at the ASGI middleware layer and are not listed as OpenAPI path operations.

## 6. Generated `openapi-fetch` client expectations (`web-dashboard`)

1. **Single middleware attaches Bearer token:** An `openapi-fetch` request middleware reads the current `supabase-js` session token and sets `Authorization: Bearer <token>`. On `401`, the client calls `supabase.auth.refreshSession()` once and retries once before redirecting to sign-in (`016` §9.1).
2. **Handling success variants:** Inspect `response.status` for the runtime branch. In Package P, use a body guard such as checking for `state` to narrow the generated success union (`UserCreated | ProvisioningPending`) in TypeScript. `openapi-fetch` returns the native `Response` alongside the typed payload. [Client response documentation](https://openapi-ts.dev/openapi-fetch/#response).
3. **Request correlation in UI:** Error handlers read `error.request_id` (or `response.headers.get("X-Request-ID")` if body parsing fails) and display it verbatim so users can quote it to an administrator (`022` §11.1, §11.5).
4. **Strict request bodies:** Every request model sets Pydantic `model_config = ConfigDict(extra="forbid")` (`additionalProperties: false` in OpenAPI 3.1), so unknown client properties fail fast with `422 validation_error` (`extra_forbidden`).
5. **Timestamps:** Server serializes RFC 3339 UTC with `Z` and microsecond precision (`YYYY-MM-DDTHH:MM:SS.ffffffZ` in fixtures); clients must parse standard RFC 3339 UTC strings with 0–6 fractional digits (`022` §7).
