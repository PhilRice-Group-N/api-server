# Contributing to GrainVision api-server

## Choose work and open a pull request

1. Read the applicable [project blueprint](https://github.com/PhilRice-Group-N/project-blueprint) requirements and the [technical approval records](https://github.com/PhilRice-Group-N/documentation-and-architecture/blob/main/api-server/APPROVALS.md). Use the exact revisions linked in the issue. Treat design proposals as pending until their approval is recorded.
2. Select an authorized issue and confirm its scope. An issue can allow design or fixture work while implementation, integration, or deployment remains blocked.
3. Start a feature branch from current `main`. Developers may commit and push to their own feature branches. Follow [AGENTS.md](AGENTS.md), the existing code style, and the scope of the issue.
4. Use isolated local resources. Run applicable automated tests, complete a self-review, and record command results and limitations in the PR. See the [README](README.md) for local setup and the PostgreSQL fixture policy.
5. Open a pull request targeting `main` and replace `#123` in the PR template with the actual issue number. Include the reviewed revision, relevant specification and approval links, and migration, contract, or recovery evidence when applicable.
6. Request an independent human review from another eligible team member. Resolve review conversations and obtain any independent technical verification and owner acceptance required by the issue. The author's self-review does not satisfy the human approval requirement. Obtain a fresh approval after any new reviewable push.
7. Merge only after the required approval, a current branch, and passing `lint-and-test` and `docker-build` checks. Keep auto-merge disabled. Prefer a merge commit so the independently reviewed source commit remains in history.

Never share hosted database credentials in GitHub issues, PRs, logs, or commits. Hosted Supabase work requires separate written authorization for the exact operation.

## Own and integrate migrations

- The team designates one migration writer per Alembic revision. Record the writer and the reviewed schema, constraints, and predecessor revision in the issue or linked PR.
- Service, repository, verifier, adapter and fixture owners can work against approved interfaces in parallel. Coordinate integration with the migration writer and run checks against the combined revision.
- Keep one authoritative Alembic history. Run schema change and recovery tests against SQLite WAL and a disposable local PostgreSQL target. Use the project fixture and never substitute a developer or hosted database.
- Test supported upgrade paths and applicable downgrade or recovery behavior. Confirm approved constraints, grants and RLS where relevant. Check that the migration graph has one intended head. Use a follow-up Alembic revision for changes to a merged migration.
- Keep hosted releases under their own written authorization, reviewed target, and release operator. Coordinate through the authoritative history before any hosted migration.

## Branch protection and manual enforcement

Direct ordinary pushes to `main` are prohibited by team policy. GitHub currently reports `main` as unprotected. The protection configuration request returned HTTP 403 with the message “Upgrade to GitHub Pro or make this repository public to enable this feature.”

Until a plan that supports private-repository protection is enabled and the rules are verified, maintainers must enforce the PR-only workflow manually. Check independent review of the latest push, stale approvals, resolved conversations, both passing CI jobs, and branch currency before merging. Keep `main` from direct and force pushes and deletion, and keep automation on the same review path. These restrictions are team policy during the plan limitation.

The project owner can enable a GitHub plan that supports protection for this private organization repository, then configure and verify the rules for `main`. Verify a required PR, one independent approval, stale-review dismissal, latest-push approval, conversation resolution, both current-branch CI checks, no force pushes or deletion, and no administrator or automation bypass.
