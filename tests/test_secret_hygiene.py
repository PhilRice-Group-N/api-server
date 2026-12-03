"""Limited-pattern repository hygiene sample and .gitignore verification tests (GV-A03).

This test suite is a limited-pattern repository hygiene sample covering Git-tracked
index blobs and working-tree regular files. It is not a comprehensive secret-detection
guarantee.

Symlink and path-boundary policy:
- Working-tree scanning anchors traversal to an open repository-root directory
  descriptor and opens each intermediate directory component relative to its verified
  parent using O_DIRECTORY | O_NOFOLLOW, then opens the leaf file relative to that
  verified parent descriptor using O_NOFOLLOW and verifies S_ISREG. It never falls
  back to opening absolute paths, so leaf symlinks, intermediate-directory symlinks,
  and parent-directory substitution during opening cannot read files outside repo_root.
- Git index symlink entries (mode 120000) are never dereferenced on the filesystem;
  only the raw symlink target path stored in the Git index blob is scanned.
"""

from __future__ import annotations

import errno
import os
import re
import stat
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]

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


def _is_forbidden_tracked_dotenv(rel_path: str) -> bool:
    name = Path(rel_path).name
    return name == ".env" or (name.startswith(".env.") and name != ".env.example")


def _list_tracked_paths(repo_root: Path) -> list[str]:
    result = subprocess.run(
        ["git", "-C", str(repo_root), "ls-files", "-z"],
        capture_output=True,
        check=True,
    )
    return [
        entry.decode("utf-8", errors="surrogateescape")
        for entry in result.stdout.split(b"\x00")
        if entry
    ]


def _read_index_blobs(repo_root: Path) -> list[tuple[str, str, bytes]]:
    """Return (rel_path, git_mode, blob_bytes) for tracked index entries."""
    stage_result = subprocess.run(
        ["git", "-C", str(repo_root), "ls-files", "-s", "-z"],
        capture_output=True,
        check=True,
    )
    entries: list[tuple[str, str, str]] = []
    for raw_entry in stage_result.stdout.split(b"\x00"):
        if not raw_entry:
            continue
        meta_bytes, rel_bytes = raw_entry.split(b"\t", 1)
        meta_parts = meta_bytes.decode("ascii").split()
        mode, blob_sha = meta_parts[0], meta_parts[1]
        # Skip gitlink / submodule entries (mode 160000)
        if mode == "160000":
            continue
        rel_path = rel_bytes.decode("utf-8", errors="surrogateescape")
        entries.append((rel_path, mode, blob_sha))

    if not entries:
        return []

    batch_input = "".join(f"{sha}\n" for _, _, sha in entries).encode("ascii")
    cat_result = subprocess.run(
        ["git", "-C", str(repo_root), "cat-file", "--batch"],
        input=batch_input,
        capture_output=True,
        check=True,
    )

    out = cat_result.stdout
    pos = 0
    blobs: list[tuple[str, str, bytes]] = []
    for rel_path, mode, _sha in entries:
        newline_idx = out.index(b"\n", pos)
        header = out[pos:newline_idx].decode("ascii")
        pos = newline_idx + 1
        parts = header.split()
        if len(parts) < 3 or parts[1] == "missing":
            continue
        size = int(parts[2])
        content = out[pos : pos + size]
        pos += size + 1  # trailing LF after blob payload
        blobs.append((rel_path, mode, content))

    return blobs


def _read_worktree_file_safely(repo_root: Path, rel_path: str) -> bytes | None:
    """Read a tracked regular file via dirfd-anchored O_NOFOLLOW traversal inside repo_root."""
    rel = Path(rel_path)
    if rel.is_absolute() or not rel.parts:
        return None
    for part in rel.parts:
        if not part or part in {".", ".."} or "/" in part or "\\" in part or "\x00" in part:
            return None

    cloexec = getattr(os, "O_CLOEXEC", 0)
    o_directory = getattr(os, "O_DIRECTORY", 0)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    root_flags = os.O_RDONLY | o_directory | cloexec
    dir_flags = os.O_RDONLY | o_directory | o_nofollow | cloexec
    file_flags = os.O_RDONLY | o_nofollow | cloexec

    skip_errnos = {errno.ELOOP, errno.ENOENT, errno.EISDIR, errno.ENOTDIR}
    try:
        current_fd = os.open(repo_root, root_flags)
    except OSError as exc:
        if exc.errno in skip_errnos:
            return None
        raise

    leaf_fd = -1
    try:
        for dir_part in rel.parts[:-1]:
            try:
                next_fd = os.open(dir_part, dir_flags, dir_fd=current_fd)
            except OSError as exc:
                if exc.errno in skip_errnos:
                    return None
                raise
            os.close(current_fd)
            current_fd = next_fd

        try:
            leaf_fd = os.open(rel.parts[-1], file_flags, dir_fd=current_fd)
        except OSError as exc:
            if exc.errno in skip_errnos:
                return None
            raise

        st_fd = os.fstat(leaf_fd)
        if not stat.S_ISREG(st_fd.st_mode):
            return None

        with os.fdopen(leaf_fd, "rb") as handle:
            leaf_fd = -1
            return handle.read()
    finally:
        if leaf_fd >= 0:
            os.close(leaf_fd)
        if current_fd >= 0:
            os.close(current_fd)


def _scan_bytes_for_patterns(rel_path: str, data: bytes, source: str) -> list[str]:
    if b"\x00" in data:
        return []
    text = data.decode("utf-8", errors="ignore")
    findings: list[str] = []
    for label, pattern in SECRET_PATTERNS:
        if pattern.search(text):
            findings.append(f"{rel_path} ({source}): matched {label}")
    return findings


def scan_repository_hygiene(repo_root: Path) -> list[str]:
    """Scan Git-tracked index blobs and in-repo working-tree regular files for hygiene issues.

    Returns findings formatted with file path and rule label only (never matched values).
    """
    findings: list[str] = []
    tracked_paths = _list_tracked_paths(repo_root)

    for rel_path in sorted(set(tracked_paths)):
        if _is_forbidden_tracked_dotenv(rel_path):
            findings.append(f"{rel_path}: matched tracked_dotenv_file")

    for rel_path, mode, blob_bytes in _read_index_blobs(repo_root):
        source = "index-symlink" if mode == "120000" else "index"
        findings.extend(_scan_bytes_for_patterns(rel_path, blob_bytes, source))

    for rel_path in sorted(set(tracked_paths)):
        worktree_bytes = _read_worktree_file_safely(repo_root, rel_path)
        if worktree_bytes is None:
            continue
        findings.extend(_scan_bytes_for_patterns(rel_path, worktree_bytes, "worktree"))

    return findings


def test_no_real_looking_secrets_in_repository_files() -> None:
    """Limited-pattern repository hygiene sample across tracked index and worktree files."""
    findings = scan_repository_hygiene(REPO_ROOT)
    assert findings == [], "Potential secrets or forbidden tracked files detected:\n" + "\n".join(
        findings
    )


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


def _init_temp_repo(repo: Path) -> None:
    subprocess.run(["git", "init", str(repo)], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.email", "test@example.invalid"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.name", "Test User"],
        check=True,
        capture_output=True,
    )


def test_hygiene_scanner_regression_cases(tmp_path: Path) -> None:
    """Verify non-ASCII paths, staged/worktree mismatch, force-added, lockfile, and .env.local."""
    repo = tmp_path / "sample_repo"
    repo.mkdir()
    _init_temp_repo(repo)

    # Synthetic values assembled at runtime so no literal secret-looking string is committed.
    synth_supa = "sb_" + "secret_" + "syntheticToken012345"
    synth_aws = "AKIA" + "0123456789ABCDEF"
    synth_jwt = "eyJhbGci" + "SyntheticHdr01" + "." + "SyntheticPay01" + "." + "SyntheticSig01"

    (repo / ".gitignore").write_text(".venv/\nvar/\n.env*\n!.env.example\n", encoding="utf-8")
    (repo / ".env.example").write_text("GV_ENV=dev\n", encoding="utf-8")

    # Untracked virtualenv containing a secret must remain excluded (index-driven).
    untracked_venv = repo / ".venv" / "untracked_secret.txt"
    untracked_venv.parent.mkdir(parents=True)
    untracked_venv.write_text(f"KEY={synth_aws}\n", encoding="utf-8")

    # 1. Non-ASCII tracked filename
    non_ascii = repo / "café_notes.txt"
    non_ascii.write_text(f"token={synth_supa}\n", encoding="utf-8")

    # 2. Staged blob differs from working tree (secret only in staged index)
    mismatch = repo / "staged_mismatch.txt"
    mismatch.write_text(f"jwt={synth_jwt}\n", encoding="utf-8")

    # 3. Ignored file force-added
    force_added = repo / "var" / "forced_secret.txt"
    force_added.parent.mkdir(parents=True)
    force_added.write_text(f"aws={synth_aws}\n", encoding="utf-8")

    # 4. Secret-like value in a lockfile
    lockfile = repo / "requirements-sample.lock"
    lockfile.write_text(f"# leaked {synth_supa}\n", encoding="utf-8")

    # 5. Tracked .env.local (force-added)
    dotenv_local = repo / ".env.local"
    dotenv_local.write_text("GV_ENV=dev\n", encoding="utf-8")

    subprocess.run(
        [
            "git",
            "-C",
            str(repo),
            "add",
            ".gitignore",
            ".env.example",
            "café_notes.txt",
            "staged_mismatch.txt",
            "requirements-sample.lock",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", str(repo), "add", "-f", "var/forced_secret.txt", ".env.local"],
        check=True,
        capture_output=True,
    )

    # Overwrite working-tree file after staging so the secret exists ONLY in the index blob.
    mismatch.write_text("clean worktree content\n", encoding="utf-8")

    findings = scan_repository_hygiene(repo)
    rendered = "\n".join(findings)

    assert any("café_notes.txt" in f and "supabase_secret_key" in f for f in findings)
    assert any("staged_mismatch.txt (index)" in f and "jwt_token" in f for f in findings)
    assert any("var/forced_secret.txt" in f and "aws_access_key" in f for f in findings)
    assert any("requirements-sample.lock" in f and "supabase_secret_key" in f for f in findings)
    assert any(".env.local" in f and "tracked_dotenv_file" in f for f in findings)
    assert not any(".venv/untracked_secret.txt" in f for f in findings)
    assert not any(".env.example" in f for f in findings)

    # Failure output must NEVER contain any matched synthetic secret value.
    assert synth_supa not in rendered
    assert synth_aws not in rendered
    assert synth_jwt not in rendered


def test_hygiene_scanner_never_follows_symlinks_or_reads_external_files(tmp_path: Path) -> None:
    """Tracked symlinks and worktree symlink swaps must never open files outside repo_root."""
    external_dir = tmp_path / "external"
    external_dir.mkdir()
    synth_aws = "AKIA" + "9876543210FEDCBA"
    external_secret = external_dir / "outside_secret.txt"
    external_secret.write_text(f"AWS={synth_aws}\n", encoding="utf-8")

    # Unreadable external file proves the scanner never attempts to open the symlink target.
    unreadable_external = external_dir / "unreadable_secret.txt"
    unreadable_external.write_text(f"AWS={synth_aws}\n", encoding="utf-8")
    os.chmod(unreadable_external, 0o000)

    repo = tmp_path / "symlink_repo"
    repo.mkdir()
    _init_temp_repo(repo)

    try:
        (repo / "clean.txt").write_text("clean content\n", encoding="utf-8")
        (repo / "rel_escape_link.txt").symlink_to("../external/outside_secret.txt")
        (repo / "abs_escape_link.txt").symlink_to(external_secret)
        (repo / "unreadable_link.txt").symlink_to("../external/unreadable_secret.txt")
        (repo / "internal_link.txt").symlink_to("clean.txt")

        # Regular tracked file later swapped in the worktree for an escaping symlink.
        swapped_file = repo / "swapped_file.txt"
        swapped_file.write_text("clean staged bytes\n", encoding="utf-8")

        # Regular tracked file inside a directory later swapped for a symlink to external_dir.
        sub_dir = repo / "nested"
        sub_dir.mkdir()
        (sub_dir / "outside_secret.txt").write_text("clean nested bytes\n", encoding="utf-8")

        subprocess.run(
            [
                "git",
                "-C",
                str(repo),
                "add",
                "clean.txt",
                "rel_escape_link.txt",
                "abs_escape_link.txt",
                "unreadable_link.txt",
                "internal_link.txt",
                "swapped_file.txt",
                "nested/outside_secret.txt",
            ],
            check=True,
            capture_output=True,
        )

        # Swap worktree regular file and parent directory with symlinks pointing outside repo.
        swapped_file.unlink()
        swapped_file.symlink_to(external_secret)
        (sub_dir / "outside_secret.txt").unlink()
        sub_dir.rmdir()
        sub_dir.symlink_to(external_dir)

        assert scan_repository_hygiene(repo) == []

        # Path-traversal helper directly refuses relative escapes and absolute paths.
        assert _read_worktree_file_safely(repo, "../external/outside_secret.txt") is None
        assert _read_worktree_file_safely(repo, str(external_secret)) is None
    finally:
        os.chmod(unreadable_external, 0o600)


def test_hygiene_scanner_inspects_index_symlink_target_text_without_dereferencing(
    tmp_path: Path,
) -> None:
    """Git index 120000 blob text is scanned safely without opening any target path."""
    repo = tmp_path / "symlink_index_repo"
    repo.mkdir()
    _init_temp_repo(repo)

    synth_supa = "sb_" + "secret_" + "symlinkTarget012345"
    (repo / "bad_target_link").symlink_to(f"../nonexistent/{synth_supa}")
    subprocess.run(
        ["git", "-C", str(repo), "add", "bad_target_link"],
        check=True,
        capture_output=True,
    )

    findings = scan_repository_hygiene(repo)
    rendered = "\n".join(findings)
    assert any(
        "bad_target_link (index-symlink)" in f and "supabase_secret_key" in f for f in findings
    )
    assert synth_supa not in rendered


@pytest.mark.parametrize("swap_timing", ["before_dir_open", "before_leaf_open"])
def test_hygiene_scanner_blocks_parent_directory_substitution_during_open(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    swap_timing: str,
) -> None:
    """Reproduce Codex 018 GV-A03: swapping parent dir during traversal never reads external."""
    external_dir = tmp_path / "external"
    external_dir.mkdir()
    synth_aws = "AKIA" + "5555666677778888"
    (external_dir / "target.txt").write_text(f"AWS={synth_aws}\n", encoding="utf-8")

    repo = tmp_path / "sub_repo"
    repo.mkdir()
    _init_temp_repo(repo)

    nested_dir = repo / "nested"
    nested_dir.mkdir()
    (nested_dir / "target.txt").write_text("clean in-repo content\n", encoding="utf-8")
    subprocess.run(
        ["git", "-C", str(repo), "add", "nested/target.txt"],
        check=True,
        capture_output=True,
    )

    real_open = os.open
    swapped = False

    def _substitute_parent() -> None:
        nonlocal swapped
        if swapped:
            return
        swapped = True
        backup = repo / "nested_original"
        nested_dir.rename(backup)
        nested_dir.symlink_to(external_dir)

    def _intercepted_open(
        path: os.PathLike[str] | str, flags: int, *args: object, **kwargs: object
    ) -> int:
        if swap_timing == "before_dir_open" and path == "nested" and "dir_fd" in kwargs:
            _substitute_parent()
        elif swap_timing == "before_leaf_open" and path == "target.txt" and "dir_fd" in kwargs:
            _substitute_parent()
        return real_open(path, flags, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "open", _intercepted_open)

    data = _read_worktree_file_safely(repo, "nested/target.txt")
    assert swapped is True
    if swap_timing == "before_dir_open":
        assert data is None
    else:
        # Anchored to the original in-repo directory descriptor: reads clean bytes, never external.
        assert data == b"clean in-repo content\n"

    assert scan_repository_hygiene(repo) == []
