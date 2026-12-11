# Local inference worker (provisional)

Run migrations with Alembic, place each registered ONNX file under `GV_ARTIFACT_ROOT/<sha256>`, and register its existing asset row and model metadata before enqueuing jobs. Start one worker with `python -m app.worker`; it uses `GV_DATABASE_URL` and `GV_BLOB_ROOT`, claims queued jobs, verifies artifacts and input blobs, and publishes sealed results through the queue service. Stop it with Ctrl-C. Only local SQLite or local Docker PostgreSQL are authorized here.

The model artifact columns and core result contract remain provisional. This backend path provides software inference and integrity checks; genuine paired count and ratio acceptance belongs to issue #19.
