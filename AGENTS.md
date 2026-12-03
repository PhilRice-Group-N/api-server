# AI Agent Instructions (`AGENTS.md`) — `api-server`

## Official Development Workflow

```text
Claude (Planning) -> AGY (Implementation) -> Codex (Review and Audit) -> Human Approval
```

- Implement only work groups explicitly authorized by the project owner.
- Do not push, force-push, or merge branches without explicit human authorization.
- Keep self-validation distinct from independent Codex/QA verification.

## Mandatory Operating Rules

1. **Alembic-only schema changes (`SB-07`).**
   Alembic in `api-server` is the sole authoritative migration mechanism across SQLite, local Docker PostgreSQL, and hosted Supabase. Never modify schemas via the Supabase SQL Editor, Table Editor, Supabase CLI migrations, or hand-maintained `schema.sql`. Alembic's `include_object` filter must continue ignoring Supabase-managed schemas (`auth`, `storage`, `extensions`, etc.).
2. **No hosted Supabase operations without written authorization.**
   Do not connect to, migrate, create roles on, or upload files to the hosted Supabase project without explicit written authorization from the project owner. Local development and CI use SQLite and local Docker PostgreSQL only.
3. **No secrets in Git, logs, docs, or chat.**
   Real credentials belong only in git-ignored `.env` files or approved secret stores. `.env.example` must contain placeholders only. Secrets in `app/config.py` must be typed as `SecretStr`.
4. **Scientific logic lives only in `grainvision_core` (ADR-3).**
   Never implement or duplicate registration, calibration, `R_chalk`, nested mask clipping/union, threshold sweep math, or statistical calculations inside `api-server`. When `grainvision_core[runtime]` is integrated in later work groups, it may only be imported through `app/core_adapter/`, and PyTorch (`torch`) must never be bundled in `api-server`.
5. **Enforce strict architectural layering.**
   - `app/routers/` -> `app/schemas/`, `app/services/`, `app/security/`, `app/errors.py` (never `sqlalchemy`, `alembic`, `app/db/`, `app/repositories/`, `app/models/`, `app/storage/`, `app/core_adapter/`).
   - `app/services/` -> `app/repositories/`, `app/models/`, `app/db/`, `app/storage/`, `app/core_adapter/` (never `fastapi`, `starlette`, `app/routers/`).
   - `app/db/` -> `sqlalchemy`, `alembic` (never `fastapi`, `app/routers/`, `app/services/`).
   - All rules are verified by Ruff `TID251` and `tests/test_layering.py`.
