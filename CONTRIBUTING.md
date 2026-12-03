# Contributing to GrainVision `api-server`

## Before you start

Read the [project blueprint](https://github.com/PhilRice-Group-N/project-blueprint) requirements baseline and the applicable approved technical specifications recorded in [`documentation-and-architecture` (`api-server/APPROVALS.md`)](https://github.com/PhilRice-Group-N/documentation-and-architecture/blob/main/api-server/APPROVALS.md). Always work against the exact commit revisions linked in your issue. Technical design proposals stay pending until explicit approval is recorded.

## Work only on authorized issues

Work on an issue only when the project owner's decision is recorded (marked with the `status:ready` label and linked to an approval record). An issue may authorize design or fixture work while implementation, integration, or deployment remains blocked.

Propose new work using the [Backend task form](.github/ISSUE_TEMPLATE/backend-task.yml). Newly submitted issues start as `status:proposed` and are not authorized until the owner records a decision and a maintainer applies `status:ready`.

## Branches

Create branches from current `main` using `type/issue-number-short-description`, where `type` is one of `feat`, `fix`, `docs`, `chore`, `refactor`, or `test`:

- `feat/4-m1-identity-schema`
- `fix/3-secure-startup-diagnostics`
- `docs/2-m1-identity-design`
- `chore/24-backend-collaboration-governance`

Developers may commit and push to their own feature branches. Direct ordinary pushes to `main` are prohibited. Never force-push shared branches.

## Isolated environments

Use a dedicated worktree and virtual environment (`.venv`) per issue. Run application and database work strictly against local SQLite WAL and disposable local Docker PostgreSQL fixtures (see [README.md](README.md) for local setup and PostgreSQL isolation rules). Never use a developer's personal database or a hosted database for local development or automated tests.

## AI agents

When using AI agents, follow the repository pipeline defined in [AGENTS.md](AGENTS.md):

```text
Claude (planning) -> AGY (implementation) -> Codex (independent review) -> human approval
```

All agents must follow [AGENTS.md](AGENTS.md). Self-validation by the implementing agent is not independent review. Record the status of independent reviews accurately in the pull request as completed, pending, or deferred.

## Test and self-review

Before opening or updating a pull request:

1. Run `ruff check .`, `ruff format --check .`, and `pytest -v` (or the applicable test subset; use `-m "not postgres"` only when local Docker PostgreSQL is unavailable or not applicable, and explain why in the PR).
2. Perform a complete self-review of the full diff (`git diff origin/main...HEAD` and `git diff --check`).
3. Record the exact commands run, their results, and any environment limitations in the PR description.

## Pull requests

Open pull requests targeting `main` using the [pull request template](.github/pull_request_template.md):

- Replace `#123` in `Closes #123` with the actual issue number. Use `Closes #N` only when the PR fully satisfies the issue; otherwise use `Refs #N`.
- Link the exact blueprint, technical specification, and approval commit revisions used.
- Include migration, API contract, or recovery verification evidence when applicable.

## Review and merge

Every pull request requires:

- Independent Codex review where applicable.
- Review and approval from another eligible human team member—**self-review does not count as independent peer approval**.
- Fresh re-approval after any new reviewable push.
- Resolution of all review conversations.
- Passing `lint-and-test` and `docker-build` CI checks on an up-to-date branch.

Merge only after all review and CI requirements are satisfied. Keep auto-merge disabled, and prefer a merge commit so the independently reviewed commit SHA remains in history.

## Migration ownership

- Alembic in `api-server` is the only authoritative schema migration mechanism (`SB-07`). Never edit schemas through the Supabase SQL Editor, Table Editor, dashboard, Supabase CLI migrations, or hand-maintained `schema.sql`.
- The team designates one migration writer per Alembic revision. Record the writer and the reviewed schema, constraints, and predecessor revision in the issue or linked PR.
- Service, repository, verifier, adapter, and fixture owners can work against approved interfaces in parallel. Coordinate integration with the migration writer and run checks against the combined revision.
- Keep one authoritative Alembic history. Run schema change and recovery tests against SQLite WAL and a disposable local Docker PostgreSQL target. Use the project fixture and never substitute a developer or hosted database.
- Test supported upgrade paths and applicable downgrade or recovery behavior. Confirm approved constraints, grants, and RLS where relevant. Check that the migration graph has one intended head. Use a follow-up Alembic revision for changes to a merged migration.
- Hosted migrations require separate written owner authorization for the exact operation, reviewed target, and release operator. Coordinate through the authoritative Alembic history before any hosted migration.

## Credentials and research data

- Never commit or paste secrets, `.env` files, hosted connection strings, or API/session tokens in Git, GitHub issues, pull requests, logs, or chat.
- Keep `.env.example` limited to safe placeholder values only.
- Never commit private research datasets, raw grain images, model weights, or database dumps to the repository.
- Report any accidental credential or private data exposure to the project owner immediately so affected credentials can be rotated and history remediated.

## Branch protection status

Direct ordinary pushes to `main` are prohibited by team policy. Branch protection is **not** currently enabled on GitHub, and this repository has no `CODEOWNERS` file:

- Verified on `2026-12-03`: `GET repos/PhilRice-Group-N/api-server/branches/main/protection` and `GET repos/PhilRice-Group-N/api-server/rulesets` both return HTTP `403` with `"Upgrade to GitHub Pro or make this repository public to enable this feature."`
- Repository visibility is `private`, and the `PhilRice-Group-N` organization plan is `free`.

**Mandatory manual policy while GitHub enforcement is unavailable:** Maintainers must enforce the PR-only workflow manually before merging. Verify independent human approval of the latest reviewable push, disregard stale approvals from earlier pushes, confirm all review conversations are resolved, confirm both `lint-and-test` and `docker-build` pass on a branch up to date with `main`, prevent direct pushes, force pushes, and deletion on `main`, and keep automation on the same review path.

**Owner action required to enable GitHub enforcement:** Upgrade the `PhilRice-Group-N` organization to a plan supporting private-repository branch protection (such as GitHub Team)—or record another explicit owner decision—then configure and verify on `main`:

- Require a pull request before merging
- Require at least 1 approval from another human reviewer
- Dismiss stale pull request approvals when new commits are pushed
- Require approval of the most recent reviewable push
- Require conversation resolution before merging
- Require status checks to pass (`lint-and-test` and `docker-build`) and require branches to be up to date before merging
- Block force pushes and branch deletion
- Do not allow administrator or automation bypass
