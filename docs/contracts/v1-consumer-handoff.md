# `/v1` consumer handoff (WG-3 initial draft)

## Blinded evaluation endpoints (BE-M5-01, provisional)

Evaluators use `GET /v1/evaluator/tasks/{pair_id}/blinded` for their assigned pair. The response contains only assignment ID, their own evaluator code, pair ID, `ai_labels_hidden: true`, original RGB/NIR asset URLs, and reference kernel ID, index, bbox, and grain mask RLE. `GET /v1/evaluator/assets/{assignment_id}/{kind}` serves only an owned rating assignment's original `rgb` or `nir` asset. `POST /v1/evaluator/submissions` writes one immutable judgment per evaluator, kernel, and annotation version. Assigned adjudicators use `GET /v1/evaluator/adjudications/{assignment_id}/{reference_kernel_id}` for the eligible first submissions and `POST /v1/evaluator/adjudications` with exactly those submission IDs; later decisions create a new version.

Admin and researcher roles use `POST /v1/evaluation/reference-kernels`, `POST /v1/evaluation/assignments`, `GET /v1/evaluation/agreement?protocol_version=...`, and `POST /v1/evaluation/matches:import`. Match imports must cover every predicted instance and reference kernel for a sealed, QC-passed, nonpilot run. Evaluator routes require the evaluator role and ownership; unknown, withdrawn, and wrong-kind assignments return 403. Writes and agreement return 409 `evaluation_protocol_not_approved` until the server's `evaluation_protocol_version` is set. These live routes do not resolve the open protocol decisions or freeze the WG-3 contract.

## BE-M3-05 dashboard API client update (provisional)

The backend basis is commit `5d3fe6b2b8deacebde1b9d6e77c290e1e7c3cad0` plus the local BE-M3-05 implementation. The dashboard reference is `15c31075d6c0c63fa47300e0248b8c03499109ea`. The regenerated `openapi/v1.json` SHA-256 is `3bf7d239d2435196e70005f10ce3f0941a0b54159fbb8809ed695d8324978de2`. The checked-in WG-3 and capture fixtures remain provisional; the HTTP consumer flow is exercised in `tests/test_run_submission.py`.

The dashboard API client can submit `POST /v1/runs` with `idempotency_key`, `image_pair_id`, `model_artifact_id`, `quantification_paradigm`, `runtime_config`, and optional `calibration_profile_id`. The response is HTTP 202 with `job_id`, `run_id`, and current `status`. The client must obtain `model_artifact_id` through project configuration or another authorized channel; this API has no artifact listing route. The backend computes `config_sha256` with the installed core and rejects client supplied digests. A matching idempotency replay returns the same job, including after artifact retirement; a changed request returns 409. `failure_code` is nullable on both run status and history, and is restricted to stable codes.

Paradigm 2 submissions currently return HTTP 422 with `calibration_reference_unavailable` after valid calibration and NIR checks because the installed core requires reference intensities that this backend cannot supply. The reference mapping is tracked in [api-server issue #55](https://github.com/PhilRice-Group-N/api-server/issues/55). A paradigm 2 pair without NIR also returns 422. Model arms B, C, and D require a NIR pair at submission.

The installed core registers NIR into the native RGB frame. Predictor bboxes and masks, including those from registered NIR inference, use that RGB coordinate frame. The protected NIR asset endpoint serves the uploaded raw NIR image, so clients must not treat its pixels as already registered. The export `ETag` contains the sealed byte digest, but CORS does not expose `ETag`; a cross-origin dashboard client cannot read it from the response headers. Contracts are still provisional and not frozen.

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

API/database entity IDs are RFC UUIDs. `kernel_id` is a canonical run-scoped identifier (`<run UUID>:k<kernel_index>`) and is never a UUID. The live run status and history use `status` (`queued`, `running`, `succeeded`, `failed`) and nullable `failure_code`; the WG-3 run examples use these names. A missing or checksum-mismatched model artifact at submission returns a sanitized 503. If an accepted job's pinned artifact later becomes unavailable, the worker fails the job without publishing a run or falling back to another artifact, per Technical Record 004's implementation roadmap. `published_run_id` and `fallback_used` remain only in the `RunFailed` draft schema, as explicitly tagged proposal additions, not blueprint fields; the live run status does not return them.

`KernelSummaryProjection` has a separate schema and omits mask fields. It must never be serialized as `CanonicalKernelRecordV1Draft`. The 48-field draft schema is marked provisional pending the GV-ARCH-02 release and confirmation of every field and codec against that release.

## WG-3 edge sync digest draft (provisional)

The design hashes `{event_type, payload, assets, image_pair_id, run_id}` as UTF-8 canonical JSON: lexicographically sorted object keys, compact separators, absent IDs represented as `null`, and assets sorted by `(role, sha256)`. The checked-in provisional vectors use integer-only numeric payload values because Python and JavaScript serialize floating-point numbers differently; float canonicalization awaits a shared RFC 8785 implementation in the core. The output is lowercase hexadecimal SHA-256. The server recomputes the digest; identical idempotency replay is acknowledged, while a mismatched digest conflicts and is quarantined. Consumers should run the checked-in vectors in their language and raise mismatches for review; the vectors remain provisional until compared with the released core canonicalizer.

## Implemented edge sync (BE-M4-02, provisional)

The live device routes are `GET /v1/edge/samples`, `PUT /v1/edge/assets/{sha256}?role=rgb|nir`, and `POST /v1/edge/sync`. They require `X-Device-ID` and `X-Device-Token`. Staff with the `admin` or `researcher` role can read `GET /v1/sync-conflicts`; this view contains receipt conflict metadata only. Conflict resolution and edge run upload are outside this implementation.

For the implemented `capture_pair_upload` event, hash only `{"event_type":...,"payload":...}` using sorted UTF-8 JSON keys, compact separators, and unescaped non-ASCII text. Normalize UUIDs to lowercase hyphenated form and aware datetimes to UTC with a `Z` suffix; reject floating-point values. `idempotency_key` and `payload_sha256` are outside the digest. The implementation vector is `tests/contracts/edge_sync_vectors.json`. The older WG-3 vectors above describe a separate draft and are not the executable wire format.

Upload referenced RGB and NIR assets first. The server accepts only pre-registered, unarchived samples. A committed request returns 201 with a durable receipt; an identical replay returns 200 with its original receipt ID; a changed digest on the same device and key returns 409 after the submitted payload is quarantined. These contracts remain provisional and do not declare Gate 0 or edge cross-verification complete.

## Governance

ADR-007 (documentation-and-architecture PR #15, merged) remains proposed. `web-dashboard#3` describes proposed S-1 consumer expectations and does not approve API fields. The 11 canonical routes, identity fixtures, and draft OpenAPI preserve these maturity distinctions. **Issue #12 remains un-frozen (`status:proposed`) and Gate 0 is not passed.**

## Hybrid Bridge runs (BE-M4-G2, provisional)

A provisioned device sends `X-Device-ID` and `X-Device-Token` on both routes. `POST /v1/edge/runs` accepts the existing `RunEnqueueRequest`: `idempotency_key`, `image_pair_id`, `model_artifact_id`, `quantification_paradigm`, `runtime_config`, and optional `calibration_profile_id`. HTTP 202 returns `job_id`, `run_id`, and current `status`. Only a pair synced by that device from a non-`dataset_replay` capture session is eligible. The device must use a new idempotency key to request a new run; a matching replay returns the same job, and a changed body returns 409 `idempotency_key_reuse`.

`GET /v1/edge/runs/{run_id}?after=&limit=50&projection=full|summary` accepts `limit` 1–100 and returns all run status fields, `inference_location: "hybrid_host_api"`, and `result: null` until sealed. A sealed `result` contains `manifest`, `config_sha256`, `artifact_sha256`, and `kernels: {items, next_after}`. Responses use `Cache-Control: private, no-store` and contain no asset URLs, export, sweep, or storage paths. Missing, foreign, and staff runs return 404 `not_found`; ineligible capture source returns 422 `capture_source_ineligible`; missing or foreign calibration returns 422 `invalid_job_request`. Invalid credentials return 401. Artifact or runtime request errors return 422; unavailable artifact bytes return 503. These routes remain provisional. Real ONNX inference, Pi execution, LAN disconnect behavior, Edge client integration, QA-HW-01, and Gate 2 remain outstanding; none has passed through this work group.

## Research benchmarks (BE-M6-01, provisional)

`GET /v1/benchmarks` is an implemented admin and researcher read endpoint. `gate=3A|3B` filters frozen reports; each response item contains the report and dataset hashes, reference snapshot, producer revision, split, stratum, evaluation unit, population, denominator, metric value, and optional confidence interval. Evaluators, operators, and devices cannot read it. Research reports are imported through an internal service, not an upload endpoint. These synthetic provisional fixtures do not establish research acceptance.
