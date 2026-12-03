"""Secret-hygiene and .gitignore verification tests."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

SKIP_DIRS = {".git", ".venv", "__pycache__", ".pytest_cache", ".ruff_cache", "var"}
SKIP_SUFFIXES = {".lock", ".pyc", ".db", ".sqlite", ".sqlite3"}

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("supabase_secret_key", re.compile(r"sb_secret_[A-Za-z0-9_-]{12,}")),
    ("supabase_publishable_key", re.compile(r"sb_publishable_[A-Za-z0-9_-]{12,}")),
    (
        "jwt_token",
        re.compile(r"eyJhbGci[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    ),
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"AKIA[0-9A-Z]{16}")),
)


def _iter_repo_text_files() -> list[Path]:
    result = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "ls-files"],
        capture_output=True,
        text=True,
        check=True,
    )
    files: list[Path] = []
    for rel_path in sorted(result.stdout.splitlines()):
        if not rel_path:
            continue
        path = REPO_ROOT / rel_path
        if any(part in SKIP_DIRS or part.startswith(".venv") for part in path.parts):
            continue
        if not path.is_file() or path.suffix in SKIP_SUFFIXES:
            continue
        # Skip this test file itself because it contains regex pattern literals.
        if path.resolve() == Path(__file__).resolve():
            continue
        files.append(path)
    return files


def test_no_real_looking_secrets_in_repository_files() -> None:
    findings: list[str] = []
    for path in _iter_repo_text_files():
        content = path.read_text(encoding="utf-8", errors="ignore")
        for label, pattern in SECRET_PATTERNS:
            if pattern.search(content):
                findings.append(f"{path.relative_to(REPO_ROOT)}: matched {label}")

    assert findings == [], "Potential secrets detected:\n" + "\n".join(findings)


def test_dotenv_files_are_gitignored() -> None:
    for env_name in (".env", ".env.local", ".env.prod"):
        result = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "check-ignore", env_name],
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode == 0, f"Expected {env_name} to be ignored by .gitignore"

    example_result = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "check-ignore", ".env.example"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert example_result.returncode != 0, ".env.example must NOT be gitignored"
