# GrainVision `api-server`

FastAPI backend service for GrainVision (`PhilRice-Group-N/api-server`).

## Current Scope Boundary (WG-1 Foundation — `GV-ARCH-03`)

This repository currently implements **WG-1 (Backend Foundation)** only:
- Python 3.12 project with hash-pinned dependencies (`requirements.lock`, `requirements-dev.lock`)
- FastAPI app factory (`app/main.py`), validated `GV_*` settings (`app/config.py`), and structured error envelope (`app/errors.py`)
- SQLAlchemy 2.0 synchronous engine and Unit of Work (`app/db/`) for SQLite WAL and PostgreSQL via psycopg 3
- Alembic configured with one empty baseline revision (`0000_baseline`, creating `alembic_version` only)
- `GET /v1/health` reporting service version, database reachability, and Alembic revision vs head
- Dual-engine `pytest` suite (SQLite WAL + local Docker PostgreSQL 17), Ruff `TID251` + AST layering tests, secret-hygiene tests, slim PyTorch-free `Dockerfile`, and GitHub Actions CI workflow

**Not yet implemented (deferred to later authorized work groups):** domain tables/models (`M1`–`M6`), Supabase Auth JWT verification, Supabase Storage backend, device auth, edge sync, durable job queue/worker, `grainvision_core` integration, and blinded evaluation routes.

## Local Setup

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install --require-hashes -r requirements-dev.lock
cp .env.example .env
```

To regenerate hash-pinned lock files (install `pip-tools` inside `.venv` only):

```bash
pip install pip-tools
pip-compile --generate-hashes --strip-extras --output-file=requirements.lock requirements.in
pip-compile --generate-hashes --strip-extras --output-file=requirements-dev.lock requirements-dev.in
```

## Local Docker PostgreSQL

Start the local PostgreSQL 17 service on host port `55432` (uses local-only throwaway credentials; hosted Supabase dev project confirmed on PostgreSQL 17.12 (2026-12-03); keep the local/CI major version at 17):

```bash
docker compose up -d
```

Optional: start both PostgreSQL and the containerized API server:

```bash
docker compose --profile api up -d --build
```

## Database Migrations (Alembic)

Alembic reads `GV_DATABASE_MIGRATION_URL` (if set) or `GV_DATABASE_URL`:

```bash
# SQLite
GV_DATABASE_URL=sqlite:///./var/grainvision_dev.db alembic upgrade head
GV_DATABASE_URL=sqlite:///./var/grainvision_dev.db alembic downgrade base

# Local Docker PostgreSQL (provisions the runtime group and login before upgrade)
docker compose --profile api run --rm migrate
```

For PostgreSQL, both migration modes validate URL syntax, connection option names, and the
documented values for `sslmode`, `sslnegotiation`, `sslcertmode`, `gssencmode`,
`channel_binding`, `target_session_attrs`, and `load_balance_hosts`. Offline SQL generation
can still succeed when libpq will reject a connection-time setting, such as an invalid
`require_auth` method or an incompatible TLS configuration. Online Alembic reports PostgreSQL
connection failures without printing driver diagnostics or URL fragments.

## Running the Server

```bash
uvicorn app.main:create_app --factory --host 127.0.0.1 --port 8000
curl -s http://127.0.0.1:8000/v1/health
```

## Running Tests and Linting

Ensure local Docker PostgreSQL is running (`docker compose up -d`), then run:

```bash
ruff check .
ruff format --check .
pytest -v
```

PostgreSQL tests use `GV_TEST_POSTGRES_ADMIN_URL` (defaulting locally to the Compose server's `postgres` maintenance database on `127.0.0.1:55432`, and set explicitly in CI). The test fixture validates the target before connecting (enforcing strict loopback-only hosts `127.0.0.1`/`::1`/`localhost` resolving exclusively to loopback IPs, refusing URL query overrides, libpq `PG*` routing env vars, any Supabase host, non-maintenance databases, wrong drivers, or URLs matching `GV_DATABASE_URL` / `GV_DATABASE_MIGRATION_URL`), verifies the live effective connection before DDL, creates a per-run disposable `gv_test_*` database, and drops only that database on teardown without modifying `grainvision_dev`.

Set `GV_TEST_POSTGRES_ADMIN_URL` explicitly to include the M1 PostgreSQL acceptance tests.

To run tests without a local PostgreSQL server, deselect the `postgres` marker:

```bash
pytest -v -m "not postgres"
```

Note: `tests/test_secret_hygiene.py` is a limited-pattern repository hygiene sample over Git-tracked index blobs and working-tree files, not a comprehensive secret-detection guarantee.

## Future Supabase Configuration

Supabase settings in `.env.example` (`GV_SUPABASE_*`, `GV_AUTH_*`) are placeholders only and are unused in WG-1. When hosted Supabase integration is authorized in later work groups, real credentials will be placed in each developer's git-ignored `.env` (never committed to Git). See the consolidated specifications in `documentation-and-architecture`:
- `api-server/architecture/configuration-and-environments.md`
- `api-server/architecture/supabase-integration.md`
- `api-server/database/migration-strategy.md`
