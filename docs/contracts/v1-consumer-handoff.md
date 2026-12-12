# `/v1` consumer handoff (WG-3 initial draft)

**Issue #12 status is `status:proposed`. This artifact is not frozen, does not approve OD-B01 or ADR-007, and does not declare Gate 0 passed.** `openapi/v1.json` combines live FastAPI routes with clearly marked, non-executable canonical route drafts for parallel consumer review.

## Contract tiers

| Surface | Status | How consumers should use it |
|---|---|---|
| Live M1 identity routes (`/v1/auth/me`, `/v1/users*`) | Approved M1 implementation from merged #4–#6 work | Generate clients from their schemas and auth requirements in the OpenAPI artifact. Their inclusion does not approve ADR-007 additions. |
| Live M1 health route (`/v1/health`) | Approved foundation implementation | Health is executable and separate from the proposed WG-3 routes. |
| Eleven canonical blueprint routes | `canonical-blueprint-draft`; not executable in this checkout | FE, Edge, AI/Core, and QA may review the documented operation inventory, role requirements, response envelopes, and examples. Treat wire payload details as provisional pending the core/wire decision review. |
| ADR-007 additions and dashboard S-1 fields | `proposed-unapproved-adr007` | Review as options only. Pending-account routes, chalkiness-first fields, and estimated PNS grade are not approved API behavior or scientific outputs. |
| Full Gate 0 contract | Pending | Requires GV-ARCH-02/core release, approved OD-B01 and relevant wire decisions, FE/Edge/AI/QA agreement, and owner sign-off. |

## Consumer review instructions

### Capture registry and upload fixtures

The provisional capture suite is in `tests/contracts/capture-v1/`. Dashboard uploads use `capture_source: "dataset_replay"` with no device. Each replay image pair requires a `manifest` file and `source_manifest_sha256`. The client supplies stable `sample_id` and `session_id` UUIDs for safe retries. Sample and session responses include `created_by_display_name`; device-created sessions return `null`. Region and station fields are absent.

Fixture QC reports have `qc_engine: "fixture"` and `genuine: false`. Display them as unverified; never interpret their `flagged` status as a passed scientific QC result.

Freeze still requires the released core contract, approved OD-B01 and wire decisions, FE/Edge/AI/QA agreement, owner sign-off, and Gate 0 evidence.

- **Frontend (`GV-WEB-01/02`):** use M1 schemas for identity; review the canonical run, kernel, sweep, and export drafts. Dashboard `S-1` fields such as `count_chalky_pct`, `mean_r_chalk`, and an estimated PNS grade are proposal-only. Keep any PNS value explicitly labelled as an estimate; it is not a verified lab result.
- **Edge (`GV-EDGE-01`):** review device headers, replay/conflict behavior, and digest vectors. The BE-M4-02 routes below are implemented provisionally; cross-verification is still pending.
- **AI/Core (`GV-ARCH-02`):** compare `kernel-v1-schema-draft.json` against the released `grainvision_core` contract before accepting it. The 48 names are copied from the approved blueprint, but the included golden is synthetic and provisional; it is not evidence of a released kernel schema or validated COCO RLE encoding.
- **QA:** validate error envelopes, request ID syntax, UUID/kernel ID separation, status-discriminated run examples, and the missing-artifact policy. Report contract review separately from Gate 0 evidence.

## IDs, runs, and scientific schema

API/database entity IDs are RFC UUIDs. `kernel_id` is a canonical run-scoped identifier (`<run UUID>:k<kernel_index>`) and is never a UUID. Run examples are discriminated by `job_status` (`queued`, `running`, `succeeded`, `failed`). A missing or checksum-mismatched model artifact fails the job with an error and does not publish a run or fall back to another artifact, per Technical Record 004's implementation roadmap. `published_run_id` and `fallback_used` on the failed-run example are explicitly tagged proposal additions, not blueprint fields.

`KernelSummaryProjection` has a separate schema and omits mask fields. It must never be serialized as `CanonicalKernelRecordV1Draft`. The 48-field draft schema is marked provisional pending the GV-ARCH-02 release and confirmation of every field and codec against that release.

## WG-3 edge sync digest draft (provisional)

The design hashes `{event_type, payload, assets, image_pair_id, run_id}` as UTF-8 canonical JSON: lexicographically sorted object keys, compact separators, absent IDs represented as `null`, and assets sorted by `(role, sha256)`. The checked-in provisional vectors use integer-only numeric payload values because Python and JavaScript serialize floating-point numbers differently; float canonicalization awaits a shared RFC 8785 implementation in the core. The output is lowercase hexadecimal SHA-256. The server recomputes the digest; identical idempotency replay is acknowledged, while a mismatched digest conflicts and is quarantined. Consumers should run the checked-in vectors in their language and raise mismatches for review; the vectors remain provisional until compared with the released core canonicalizer.

## Implemented edge sync (BE-M4-02, provisional)

The live device routes are `GET /v1/edge/samples`, `PUT /v1/edge/assets/{sha256}?role=rgb|nir`, and `POST /v1/edge/sync`. They require `X-Device-ID` and `X-Device-Token`. Staff with the `admin` or `researcher` role can read `GET /v1/sync-conflicts`; this view contains receipt conflict metadata only. Conflict resolution and edge run upload are outside this implementation.

For the implemented `capture_pair_upload` event, hash only `{"event_type":...,"payload":...}` using sorted UTF-8 JSON keys, compact separators, and unescaped non-ASCII text. Normalize UUIDs to lowercase hyphenated form and aware datetimes to UTC with a `Z` suffix; reject floating-point values. `idempotency_key` and `payload_sha256` are outside the digest. The implementation vector is `tests/contracts/edge_sync_vectors.json`. The older WG-3 vectors above describe a separate draft and are not the executable wire format.

Upload referenced RGB and NIR assets first. The server accepts only pre-registered, unarchived samples. A committed request returns 201 with a durable receipt; an identical replay returns 200 with its original receipt ID; a changed digest on the same device and key returns 409 after the submitted payload is quarantined. These contracts remain provisional and do not declare Gate 0 or edge cross-verification complete.

## Governance

ADR-007 (documentation-and-architecture PR #15, merged) remains proposed. `web-dashboard#3` describes proposed S-1 consumer expectations and does not approve API fields. The 11 canonical routes, identity fixtures, and draft OpenAPI preserve these maturity distinctions. **Issue #12 remains un-frozen (`status:proposed`) and Gate 0 is not passed.**
