# Provisional capture contract (`capture-v1/0.1.0-proposed`)

These 19 synthetic request and response examples cover cultivar, sample, session, pair upload, fixture QC, replay, validation, and auth behavior. They remain **PROPOSED**. The manifest pins every fixture by SHA-256. `SOURCE_COMMIT` names the baseline code from which live responses were recorded.

Requests use symbolic `{session_id}` and `{image_pair_id}` paths where IDs are seeded at replay time. Multipart `files` names identify generated synthetic image and manifest bytes in `tests/test_capture_contract_conformance.py`. No credential in a fixture is usable.

Dashboard capture uses `dataset_replay` with a manifest and `source_manifest_sha256`. Human creators have `created_by_display_name`; device-created sessions have `null`. Fixture QC is not scientific verification.
