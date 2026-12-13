# Local inference worker (provisional)

Run migrations with Alembic, stage and register a model bundle before enqueuing jobs, and start one worker with `python -m app.worker`. The worker uses `GV_DATABASE_URL`, `GV_BLOB_ROOT`, and `GV_ARTIFACT_ROOT`, claims queued jobs, verifies artifacts and input blobs, and publishes sealed results through the queue service. Stop it with Ctrl-C. Only local SQLite or local Docker PostgreSQL are authorized here.

## Registering a local model bundle

Use `scripts/register_model.py` to register a model bundle from its `weights/model_manifest.json` against a local SQLite or loopback Docker PostgreSQL database:

```bash
python -m scripts.register_model \
  --manifest /path/to/bundle/weights/model_manifest.json \
  --actor-user-id <registered-user-uuid>
```

Complete local host workflow (one terminal, same `.env` and working directory throughout; run it on the host, because the Compose API/worker mount `/app/var/artifacts` read-only and cannot stage files):

```bash
sh scripts/fetch_core_wheel.sh
python3.12 -m venv .venv && source .venv/bin/activate
pip install --require-hashes --find-links vendor -r requirements-dev.lock
cp .env.example .env && mkdir -p var
alembic upgrade head
python -m scripts.register_model --manifest /path/to/bundle/weights/model_manifest.json --actor-user-id <existing-local-user-uuid>
```

Prerequisites: the private bundle comes from the team's approved channel (never invent or edit digests), and `--actor-user-id` must be an existing local `users` row; this command does not create users.

Manifest fields (UTF-8 JSON): non-empty `model_family` and `model_version`; positive integer `input_size`; `class_mapping` with contiguous string keys `"0"..."N-1"` (or non-empty `class_names`); an `arms` object whose entries have `primary_onnx` (relative to the bundle) and a 64-character lowercase `primary_sha256`. `C_dual_branch` also needs `secondary_onnx`/`secondary_sha256`; when present it must reuse the `A_rgb` primary and `B_nir` primary files, and requires both arms. If `C_dual_branch` is omitted but A and B are present it is synthesized. Optional `compatible_grainvision_core_version` must equal the installed `grainvision-core` version or registration is refused. A/B/C use 3 channels, D uses 4.

The command:

1. Refuses non-local database targets (only local SQLite without query options or loopback PostgreSQL via `GV_DATABASE_URL` are accepted).
2. Verifies the SHA-256 of every referenced ONNX file against the manifest, and checks every arm for conflicts with existing rows, before writing anything.
3. Copies each verified ONNX file atomically to `GV_ARTIFACT_ROOT/<sha256>` (symlinked destinations or roots are refused) and stores the exact manifest bytes in `GV_BLOB_ROOT`.
4. Writes `assets` rows and all `model_artifacts` rows in one database transaction, so a failure leaves no partial arm set (`C_dual_branch` uses the `A_rgb` file as `sha256` and the `B_nir` file as `secondary_sha256`; `class_map_json` is `{"class_names": [...]}`; `artifact_identity_sha256` is computed through `app.core_adapter.runtime`).
5. Prints one `<arm_code>=<model_artifact_id>` line per arm. Re-running the same bundle is safe and idempotent: it re-verifies integrity and prints the existing IDs. A conflicting row (same family/arm/version with different bytes) is refused with a reason and nothing is changed; fix the bundle or use a new `model_version`, then retry.

Registering a model does not by itself make the web dashboard run end to end: setting `VITE_MODEL_ARTIFACT_ID` requires the dashboard's live API calls and a real bearer token (see `docs/contracts/v1-consumer-handoff.md`).

Never commit real model weight files to the repository.

The model artifact columns and core result contract remain provisional. This backend path provides software inference and integrity checks; genuine paired count and ratio acceptance belongs to issue #19.
