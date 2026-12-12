# Portable Docker deployment (local integration mode)

Runs PostgreSQL 17, migrations, the API and the ONNX inference worker from one
image on Windows (Docker Desktop/WSL2), Linux or macOS. Verified on linux/amd64
only; ARM64 (Apple Silicon) is **not verified**.

## Teammate setup

```bash
git clone https://github.com/PhilRice-Group-N/api-server.git && cd api-server
gh auth login                       # needs read access to PhilRice-Group-N/ai-model
sh scripts/fetch_core_wheel.sh      # pinned grainvision_core wheel -> vendor/, hash-checked
cp docker.env.example .env.docker  # fill in; git-ignored, never committed
# approved ONNX files go in models/ (tracked empty dir), named by their sha256
docker compose --profile api up -d --build
```

Checks:

```bash
curl -s http://127.0.0.1:8000/v1/health          # alembic_up_to_date: true
docker compose --profile api run --rm --no-deps migrate alembic heads   # exactly one head
docker compose --profile api ps                   # migrate exited 0; api, worker running
docker compose logs -f worker
```

Stop / restart without losing data (named volumes `gv-api-pgdata`, `gv-api-blobs` persist):

```bash
docker compose --profile api down        # never add -v unless you want to wipe data
docker compose --profile api up -d
```

## What Compose runs

| Service | Notes |
|---|---|
| `postgres` | PostgreSQL 17, `127.0.0.1:55432`, healthchecked, volume `gv-api-pgdata` |
| `migrate` | provisions `gv_api` login, `alembic upgrade head`; API/worker wait for it to exit 0 |
| `api` | `127.0.0.1:8000`, non-root `gvuser`, `restart: unless-stopped` |
| `worker` | same image, `python -m app.worker`, stops on SIGINT; same DB and blob volume |

Both API and worker mount `gv-api-blobs` at `/app/var/blobs` and `${GV_MODEL_DIR:-./models}`
read-only at `/app/var/artifacts`. Model files stay outside the image; make them
world-readable (`chmod a+r models/*`) so the non-root container can read them.

Capture QC defaults to the genuine `grainvision_core` engine. Do not set
`GV_CAPTURE_QC_ENGINE=fixture` for demonstrations.

## Configuration (`.env.docker`)

`.env.docker` overrides `compose.defaults.env`. Database URL, blob and artifact
paths are fixed in `compose.yaml` and cannot be overridden there.

| Variable | Purpose |
|---|---|
| `GV_SUPABASE_URL`, `GV_AUTH_ISSUER`, `GV_AUTH_JWKS_URL` | Supabase Auth token verification (`<url>/auth/v1`, `<issuer>/.well-known/jwks.json`). All empty = dev-mode local auth. |
| `GV_AUTH_ADMIN_BACKEND` | `fake` (default) or `supabase` |
| `GV_SUPABASE_SECRET_KEY` | only with `supabase` admin backend; administrator only, do not hand out |
| `GV_DEVICE_SECRET_PEPPER` | required for edge-client device credentials |
| `GV_CORS_ALLOWED_ORIGINS` | JSON list incl. the web-dashboard origin |
| `GV_CAPTURE_QC_ENGINE` | `grainvision_core` |
| `GV_MODEL_DIR` (shell env) | host directory of approved ONNX artifacts |

The database URL is fixed in `compose.yaml` to the throwaway local-only `gv_api` login.

## Users with hosted Supabase Auth + local PostgreSQL

Tokens are issued by hosted Supabase Auth, but roles/memberships live in the local
database. Each teammate's local DB starts empty, so provision accounts locally:

```bash
docker compose --profile api exec api python -m scripts.bootstrap_admin --help
docker compose --profile api exec api python -m scripts.account_admin --help
```

Use the Supabase user's UUID (`sub`) when linking. No hosted DB access is needed.

## Model registration

Copy the approved ONNX file to `models/<sha256>` and register its row with
`ArtifactRegistry.register(...)` (approved model-card metadata) inside the `api`
container. There is no CLI/route for registration yet; without a registered real
artifact the worker idles and genuine inference is not executed.

## Clients

- web-dashboard: point its API base URL at `http://127.0.0.1:8000`, add its origin to `GV_CORS_ALLOWED_ORIGINS`.
- edge-client: provision a device with `python -m scripts.provision_device --help` (in the `api` container) and keep its secret out of Git. Port 8000 is loopback-only; to reach it from another machine use an authenticated TLS reverse proxy or SSH tunnel (`ssh -L 8000:127.0.0.1:8000 host`), never plain LAN exposure.

## Hosted Supabase database mode (not part of this deployment)

Last verified hosted revision (Issue #8): `0001_identity`. Later migrations are
**not** assumed applied. Running against the hosted DB, hosted migrations and
Supabase settings changes require separate written owner authorization. Supabase
Storage is out of scope; blobs stay on the local volume.
