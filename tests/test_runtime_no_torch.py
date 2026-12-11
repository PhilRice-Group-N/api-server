"""Importing the production worker never imports PyTorch."""

import subprocess
import sys
from pathlib import Path


def test_worker_import_has_no_torch():
    subprocess.run(
        [sys.executable, "-c", "import app.worker, sys; assert 'torch' not in sys.modules"],
        check=True,
    )
    root = Path(__file__).resolve().parents[1]
    for name in ("requirements.lock", "requirements-dev.lock"):
        assert "torch==" not in (root / name).read_text().lower()
