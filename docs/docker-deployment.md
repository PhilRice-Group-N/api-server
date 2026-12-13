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

## Hosted Supabase database mode (`compose.hosted.yaml`)

The hosted development database is at `0102_benchmarks`. Release `c00a368` was migrated on 2026-12-13 under Authorization D (Issue #66).

In this mode the API and worker run locally against the hosted database. It has no `postgres` and no `migrate` service, so **startup never migrates the hosted database**. Hosted migrations still need separate written owner authorization.

- **Database:** runtime login `gv_api` only, over the session pooler (port 5432) with `sslmode=verify-full` and the Supabase root CA, mounted at `/run/gv/supabase-ca.crt`. The migration login never goes into these containers.
- **Auth:** the existing Supabase Auth configuration of the same project. No Auth, Storage, key, grant or RLS changes.
- **Storage:** blobs live on the `gv-api-hosted-blobs` volume, shared by the API and worker and separate from local mode. Models come from `${GV_MODEL_DIR:-./models}` (read-only).
- **Secrets:** they live outside the repository. Copy `hosted.env.example` into your private secret store and fill it in. The default path is the git-ignored `.env.hosted`.

With separate written authorization, issue a device credential from a one-off container and write its token to a private host directory:

```bash
install -d -m 700 /path/to/private/device-tokens  # must be writable by container user (uid 999)
docker compose -f compose.hosted.yaml run --rm --no-deps \
  -v /path/to/private/device-tokens:/out \
  api python -m scripts.provision_device issue --hosted --authorization-ref <ref> \
  --device-id <uuid> --actor-user-id <uuid> --output /out/<device-name>.token
```

Move the token file to the device over a secure channel, then delete it from the host.

### Switching modes

```bash
# Local PostgreSQL mode (independent developer testing)
# Stop hosted api + worker. Placeholders only satisfy parsing; works in a fresh shell.
# Keeps the gv-api-hosted-blobs volume (no -v).
GV_SUPABASE_CA_FILE=/dev/null GV_HOSTED_ENV_FILE=/dev/null \
  docker compose -f compose.hosted.yaml --profile worker down
docker compose --profile api up -d --build

# Hosted Supabase mode (centralized integration demo)
docker compose --profile api stop api worker   # frees port 8000; local postgres may keep running
export GV_HOSTED_ENV_FILE=/path/to/private/hosted-runtime.env
export GV_SUPABASE_CA_FILE=/path/to/supabase-ca.crt   # mode 644: the container runs as uid 999
docker compose -f compose.hosted.yaml up -d            # api only; the worker is opt-in:
# docker compose -f compose.hosted.yaml --profile worker up -d   # only when hosted jobs are authorized
curl -s http://127.0.0.1:8000/v1/health               # expect alembic_up_to_date: true
```

Set `GV_API_PORT` to run hosted mode next to a local stack, for example `GV_API_PORT=8001`.

**Read-only smoke test.** Run the default (api only, no worker profile), then check:
- `/v1/health`: 200, `0102_benchmarks`, up to date.
- `/v1/auth/me` with no token, or with a malformed token: 401.
- Hosted `gv.users` and `gv.audit_events` counts are unchanged.

Writing samples, registering devices or models, and submitting hosted jobs each need separate written authorization. Supabase Storage is out of scope; blobs stay on the local volume.
