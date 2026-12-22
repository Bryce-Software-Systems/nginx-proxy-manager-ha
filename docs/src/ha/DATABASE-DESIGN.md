# PostgreSQL foundation

> Phase 1 status and operating instructions are in the [PostgreSQL foundation](./POSTGRESQL-FOUNDATION.md). The original plan below includes future work.

## Verified implementation

backend/lib/config.js configure prefers JSON, then complete MySQL credentials (mysql2 including MariaDB), PostgreSQL (pg via DB_POSTGRES_HOST, USER and NAME with the DB_POSTGRES_ prefix, optional port and password), then better-sqlite3. Legacy sqlite3 is recognized by isSqlite. backend/db.js getInstance caches Knex per process and accepts knex-native. Models use Objection queries, graph fetches and JSON attributes. backend/knexfile.js names mysql2 for CLI use. Runtime backend/migrate.js delegates to Knex currentVersion and latest in migrations/ using table migrations.

The standard pg path inherits installed Knex defaults of 2 minimum and 10 maximum connections per process (knex/lib/client.js). db.js forwards cfg.ssl, but the environment pg branch lacks the MySQL SSL controls. docker/docker-compose.ci.postgres.yml targets 17. Knex Migrator guards batches via a lock table. This does not cover all table creation, subsequent seeds, keys or mixed application versions. A lock failure can enter appStart retry.

## Proposed schema and ownership

Keep upstream proxy_host, redirection_host, stream, dead_host, access lists with clients and auth, certificate, setting, user, auth, permissions and audit models. Preserve IDs and soft deletion. Add separate HA migrations and tables under a dedicated namespace only in pg HA mode. No changes to historical migrations.

| Proposed records | Constraints and use |
| --- | --- |
| cluster | One row with cluster UUID, recovery epoch, schema range, desired and approved revisions |
| entity_version and request | Unique kind plus ID, monotone version including tombstones. Unique caller and request ID with payload digest and result |
| revision and artifact | Immutable snapshot per epoch and number, parent, renderer format, normalized inputs, encrypted references and manifest digest. Include custom snippets, HTML, trust ranges and ACL inputs |
| secret_version | Immutable purpose, resource, generation, key ID, wrapped key, nonce, ciphertext and authentication tag. Includes signing keys, OTP seeds, provider secrets and TLS material |
| account, lineage and bundle | CA and account identity, normalized names, renewal policy, active version and immutable chain/key reference. Foreign keys pin complete bundles |
| job, lease, challenge | Unique active operation per conflict key, attempts, next retry, fence, owner, deadline and expiring challenge proof |
| replica_status and receipt | Boot UUID, heartbeat, applied revision, format, content digests and bounded error code. Expire stale reports separately |
| auth_epoch and throttle | Atomic revocation generation per user and bounded login windows |

Use an explicit transaction and lock cluster before related rows in stable order. Compare versions, enforce unique normalized host claims across types and listen tuples, write audit and snapshot, increment the row counter and commit. Sequence allocation alone can reorder commits. Roll back everything on failure. Resolve unknown commit outcomes by request ID. Serialize initially for simplicity and measure contention. Retain latest approved, pending and rollback snapshots with referenced secrets, then garbage collect under lock and retention policy.

## Startup and compatibility gates

Use one release migration job with dedicated DDL role, direct writer connection and session advisory lock held on that connection only. Abort on disconnect and prevent overlapping deployments through orchestration. Use Knex batch locking as a second guard. Record completed schema and bootstrap under transaction, then release. Runtime replicas only check compatibility and retry with jitter. Inspect orphan locks and migration history before operator repair. Never auto-unlock. Expand first, backfill restartably, contract after rollback window. Fence old standalone writers before cutover.

Budget pools across replicas, jobs and rollout overlap below PgBouncer and server limits with admin reserve. Bound acquire, statement and lock timeouts. Use transaction-local settings only. Retry serialization/deadlock errors with capped jitter. Test raw JSONB containment and rows extraction in internal/access-list.js, invalid legacy JSON, count strings, generated IDs, case-sensitive LIKE, timestamp zones (models/now_helper.js uses local SQLite time versus NOW()), integer flags, sequence reset and migrations from empty and populated 15/17 databases. Explicitly test TLS identity through each hop. These are compatibility gates, not reproduced failures.
