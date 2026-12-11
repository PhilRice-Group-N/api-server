"""Run one local durable inference worker until interrupted."""

from __future__ import annotations

import logging
import threading

from app.config import Settings
from app.db.engine import create_db_engine
from app.services.artifact_registry import ArtifactRegistry
from app.services.inference_worker import InferenceWorker
from app.storage.local_fs import LocalFsBlobStore


def main() -> None:
    settings = Settings()
    engine = create_db_engine(settings.database_url.get_secret_value())
    stopped = threading.Event()
    worker = InferenceWorker(
        engine,
        settings,
        LocalFsBlobStore(settings.blob_root),
        ArtifactRegistry(engine, settings.artifact_root),
    )
    try:
        while not stopped.is_set():
            try:
                if not worker.run_once():
                    stopped.wait(settings.poll_seconds)
            except Exception:
                logging.exception("inference worker iteration failed")
                stopped.wait(settings.poll_seconds)
    except KeyboardInterrupt:
        stopped.set()
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
