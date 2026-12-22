# Upstream maintenance and CI proposal

> Phase 1 status and operating instructions are in the [PostgreSQL foundation](./POSTGRESQL-FOUNDATION.md). The original plan below includes future work.

## What exists

.github/workflows/stale.yml runs actions/stale on a schedule or manual dispatch. It is the only workflow observed. AGENTS.md describes Jenkins and asks contributors not to add workflows. scripts/ci/frontend-build covers lint, locale compilation, Vitest and build. scripts/ci/test-and-build runs backend lint/tests, builds Docker and runs test/host-header-smoke.py. scripts/ci/fulltest-cypress drives Compose and collects logs. These scripts assume infrastructure and can clean outputs or change ownership. No active fork Jenkins integration was verified. No workflow is added here.

## Proposed trust boundaries

1. Keep upstream tests. For public PRs run isolated ephemeral hosted jobs with read-only contents, no secrets, no internal network, no persistent caches shared with trusted jobs and no privileged Docker socket. Treat changed actions, dependencies, artifacts and logs as untrusted. Never check out PR code in a privileged pull_request_target context. Approval alone must not send external code to internal infrastructure.
2. After protected review and merge, run trusted, pinned definitions in restricted **shared-ci** runner group on disposable isolated workers. Restrict group access to approved workflows and refs or use a separate trusted orchestration repository if public repository controls are insufficient. Rebuild from reviewed SHA. Never promote PR artifacts. Separate testing from publishing identities.
3. Run frozen installs, backend lint, schema validation and unit tests, frontend lint, locale compile, Vitest and build, VitePress and link checks. Run standalone SQLite, MySQL/MariaDB and pg regression with Cypress and host header smoke checks. Add PostgreSQL 15 direct and PgBouncer transaction pooling alongside upstream 17, three isolated tasks, local ACME, synchronization, failure injection, import and rolling upgrade suites from the [test plan](./TEST-PLAN.md).
4. Scan dependencies, source, secrets, base layers, plugins and final images. Pin actions to full commit IDs and base images to digests. Generate SPDX or CycloneDX SBOM and signed provenance binding source, lockfiles, builder identity and image digest. Enforce vulnerability remediation or dated approved exceptions. Redact logs before retention.
5. Future approved merges only may trigger a protected release job with scoped short-lived Nexus write access. Build once, test the digest, sign and verify, publish immutable commit and approved release versions, reject overwrite and record rollback digest. No publishing in Phase 0. Confirm organization workflow templates, runner access controls, permitted labels, registry destination, naming, auth, signing and approval rules with owner. None inferred from the group name.

## Keeping the fork small

Record audited SHA and upstream release ancestry per release. Monitor security advisories continuously and review upstream weekly. Import into a separate integration branch, review migrations, templates, s6, dependencies, auth and certificate diffs first. Keep adapters and HA migrations separate, preserve upstream MIT license, copyright and attribution. Review conflicts manually. Gate promotion on standalone parity, HA and mixed-version tests, updated SBOM and rollback rehearsal. Backport urgent security fixes with origin references when full integration is delayed.
