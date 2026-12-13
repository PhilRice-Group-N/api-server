# Local inference worker (provisional)

Run migrations with Alembic, stage and register a model bundle before enqueuing jobs, and start one worker with `python -m app.worker`. The worker uses `GV_DATABASE_URL`, `GV_BLOB_ROOT`, and `GV_ARTIFACT_ROOT`, claims queued jobs, verifies artifacts and input blobs, and publishes sealed results through the queue service. Stop it with Ctrl-C. Only local SQLite or local Docker PostgreSQL are authorized here.

## Registering a local model bundle

Use `scripts/register_model.py` to register a model bundle from its `weights/model_manifest.json` against a local SQLite or loopback Docker PostgreSQL database:

```bash
python -m scripts.register_model \
  --manifest /path/to/bundle/weights/model_manifest.json \
  --actor-user-id <registered-user-uuid>
```

The command:

1. Refuses non-local database targets (only local SQLite without query options or loopback PostgreSQL via `GV_DATABASE_URL` are accepted).
2. Verifies the SHA-256 of every referenced ONNX file against `weights/model_manifest.json` before writing anything.
3. Copies each verified ONNX file atomically to `GV_ARTIFACT_ROOT/<sha256>`.
4. Inserts `assets` rows (for each ONNX file and `model_manifest.json`) and `model_artifacts` rows (`C_dual_branch` uses the `A_rgb` file as `sha256` and the `B_nir` file as `secondary_sha256`, with `class_map_json` populated as `{"class_names": [...]}` and `artifact_identity_sha256` computed through `app.core_adapter.runtime`).
5. Prints one `<arm_code>=<model_artifact_id>` line per registered arm (e.g., `A_rgb=<uuid>`) for use in local client configuration such as `VITE_MODEL_ARTIFACT_ID`. Re-running the command against the same bundle is idempotent and prints the existing IDs after re-verifying integrity.

Never commit real model weight files to the repository.

The model artifact columns and core result contract remain provisional. This backend path provides software inference and integrity checks; genuine paired count and ratio acceptance belongs to issue #19.
