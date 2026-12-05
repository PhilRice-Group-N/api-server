# `/v1` consumer handoff (WG-3 draft)

**Status:** provisional consumer material, not a Gate 0 freeze. `openapi/v1.json` is generated from the routes implemented by this checkout. The canonical WG-3 route catalog is kept separately at [`fixtures/wg3/contract-catalog-v1.json`](../../fixtures/wg3/contract-catalog-v1.json); catalog entries do not imply implemented routes.

## Maturity

| Surface | Current maturity | Consumer guidance |
|---|---|---|
| `GET /v1/health` and the shared safe error envelope | Approved WG-1 foundation | Use the generated OpenAPI schema for this checkout. |
| Five M1 identity routes (`/v1/auth/me`, `/v1/users*`) | Proposed and disputed | Fixtures in documentation-and-architecture are historical proposals, not a frozen backend contract. |
| Eleven blueprint canonical routes | Provisional draft; Gate 0 pending | Use the catalog only to track route inventory. Shapes, roles, and later-gate errors need core release and wire decisions. |
| Full Gate 0 contract | Pending | Requires GV-ARCH-02/core release, OD-B01 and wire decisions, consumer review, and owner sign-off. |

The 11 canonical routes are the sessions registration and pair ingestion routes; run enqueue, retrieval, kernels, sweep, and export; evaluator blinded task and submission; edge sync; and benchmarks. Their full wire shapes are not frozen here. Routes behind unopened gates are expected to authenticate before returning a gate error, but this foundation app does not yet implement those routes.

## IDs, runs, and kernel projections

API and database entity identifiers are UUIDs. Scientific `kernel_id` values are canonical kernel identifiers, not UUIDs. Run response DTOs must remain status-discriminated. `KernelSummary` is a distinct projection and must not be treated as the canonical `gv-kernel-v1.0` record. The 48-field schema and scientific examples remain provisional until released by `GV-ARCH-02` and Technical Record 004's prerequisites are met.

## Edge and Web sync digest (draft)

The local edge integration proposal defines `payload_sha256` over `{event_type, payload, assets, image_pair_id, run_id}`. Serialize as UTF-8 JSON with lexicographically sorted object keys and no insignificant whitespace; absent IDs are explicit `null`; sort assets by `(role, sha256)`; then compute lowercase hexadecimal SHA-256. The server must recompute the digest. A matching idempotency replay is acknowledged; a conflicting digest is quarantined and returns conflict. The checked-in vector file is explicitly provisional until cross-language vectors are verified against the released core canonicalizer.

## Gate status

Gate 0 remains open and unapproved. Nothing in this artifact declares Gate 0 passed or approves OD-B01 additions. FE, Edge, AI/Core, QA, and the owner must review the resulting contract once the upstream prerequisites are available.
