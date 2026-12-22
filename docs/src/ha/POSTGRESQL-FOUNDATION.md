# Phase 1 PostgreSQL foundation

**Experimental, for isolated evaluation only.** This implements database initialization and compatibility checks. It cannot yet keep independent reverse proxies, sessions or certificates synchronized. Never attach these replicas to production ingress.

## Select a mode

Without `NPM_HA_ENABLED`, or with `false`, the existing JSON → MySQL/MariaDB → PostgreSQL → SQLite selection and per-process startup migrations remain. Standalone creates no HA tables. Only the literal strings `true` and `false` are accepted for the flag. The following settings apply to HA mode.

Use an environment like this for a runtime task. Names are examples. Mount secret files read-only for the application UID.

```ini
NODE_ENV=production
NPM_HA_ENABLED=true
DB_POSTGRES_HOST=writer.example.invalid
DB_POSTGRES_PORT=5432
DB_POSTGRES_NAME=npm
DB_POSTGRES_USER=npm_runtime
DB_POSTGRES_PASSWORD__FILE=/run/secrets/runtime_password
DB_POSTGRES_SSL=true
DB_POSTGRES_SSL_CA__FILE=/run/secrets/database_ca
DB_POSTGRES_POOL_MIN=0
DB_POSTGRES_POOL_MAX=5
```

- Use the same database name for the release job with a separate endpoint, role and secret. Set HOST, USER, PASSWORD and NAME explicitly. HOST is a hostname or IP, never a URL. PORT defaults to 5432. Unset DB_MYSQL_*, DB_MARIADB_* and DB_SQLITE_* variables, including empty ones, and DEBUG and NODE_DEBUG. The selected JSON config must be absent. In the source checkout, NODE_ENV=production avoids config/default.json. Invalid settings stop backend initialization without fallback.
- The s6 secret loader expands __FILE at container preparation. The HA Node entry points can also read these paths directly. Use one source per value. Direct invocation rejects mismatched duplicate values. Do not mix an inline secret and a file in s6, which materializes the file value first. Use single-line passwords and PEM for CA certificates. Protect the s6 environment and never enable shell tracing.
- TLS defaults on with certificate and hostname verification by node-postgres. Without a custom CA, Node uses its normal trust roots. A custom PEM replaces those roots. Match the DNS name to the server certificate SAN. SSL=false explicitly disables encryption with a warning and cannot accompany a CA. Reserve that for isolated fixtures. With HAProxy passthrough validate the terminating endpoint. With TLS termination protect and verify every subsequent connection independently, including PgBouncer to PostgreSQL. No client certificate authentication was added.

## Three replicas and connection budgets

| Variable | Default | Meaning |
| --- | --- | --- |
| DB_POSTGRES_POOL_MIN | 0 | Idle floor per process |
| DB_POSTGRES_POOL_MAX | 5 | Concurrent connections per process, 1 to 100 |
| DB_POSTGRES_ACQUIRE_TIMEOUT_MS | 10000 | Knex pool acquisition deadline |
| DB_POSTGRES_CONNECT_TIMEOUT_MS | 5000 | Initial pg connection deadline |
| DB_POSTGRES_IDLE_TIMEOUT_MS | 30000 | Idle eviction threshold above floor |

Timeouts are positive integer milliseconds. Start with these defaults for three replicas. Budget 15 application clients plus five per overlapping task, a separate job pool and monitoring and recovery headroom. Check both pooler client and server limits. Tune using acquisition latency and server load. Acquisition timeouts do not bound an already running query. Set appropriate server statement, idle transaction and network failure detection limits.

Runtime checks use one transaction per check. There is no persistent session state, named prepared statement requirement, temporary table or LISTEN dependency. Knex and pg use unnamed parameterized statements here. Session and transaction pooling work with the tested pooler. Avoid statement pooling. Never direct runtime traffic to a read-only load-balancing endpoint.

## Release job and roles

1. Back up and restore-test the source first. Fence old writers and stop all competing standalone processes. Provision a dedicated database with public as the application schema. Use separate LOGIN roles without superuser, role administration or replication privileges. Let the migrator own the application tables and schemas and create the HA schema. Revoke public schema CREATE from PUBLIC on older installations. Ensure the search path contains only trusted schemas.
2. From the matching checkout's backend directory run `node scripts/ha-migrate.js` once with the above HA settings and the following **replacements**. In the image override the normal entrypoint and run the same command from /app. Do not start s6, expose ports or mount production Nginx paths for this job.

```ini
DB_POSTGRES_HOST=direct-writer.example.invalid
DB_POSTGRES_USER=npm_migrator
DB_POSTGRES_PASSWORD__FILE=/run/secrets/migration_password
INITIAL_ADMIN_EMAIL=admin@example.invalid
INITIAL_ADMIN_PASSWORD__FILE=/run/secrets/bootstrap_password
```

3. Supply initial admin values only when no active user exists. The job requires an existing user or explicit bootstrap. It reuses Objection password hashing and creates the initial permissions and default setting in the same transaction. No first-user wizard runs across replicas. Remove bootstrap secrets after success. A zero exit and the schema verification message indicate a committed job. Re-run grants after schema changes. Example grants for this read-only evaluation on a dedicated database follow.

```sql
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT CONNECT ON DATABASE npm TO npm_runtime;
GRANT USAGE ON SCHEMA public, npm_ha TO npm_runtime;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO npm_runtime;
GRANT SELECT ON npm_ha.cluster, npm_ha.history TO npm_runtime;
```

4. Never grant the runtime ownership or membership in the migrator role. The gate rejects CREATE on either schema or UPDATE on cluster. These checks supplement a privilege review. Limit reads to necessary tables on databases with unrelated objects. The CRUD tests grant extra DML on fixture tables only. Start replicas with `node index.js` from backend or the normal container command. Require an HTTP 200 with status OK and setup true from each admin /api/ before evaluation.

## Coordination and recovery

backend/lib/ha-schema.js takes transaction advisory lock (982401, 1) before Knex creates its own history and lock tables. Lock waits are limited to 10 seconds and individual job statements to 60 seconds. Use a release-job deadline as well. Concurrent jobs serialize or fail and exit. The implementation uses transaction scope instead of the Phase 0 session-lock proposal. A direct writer job is recommended for privilege separation. It uses the same DB_POSTGRES_* interface in a separate process.

Knex applies upstream migrations and then backend/ha-migrations into npm_ha.history. The singleton npm_ha.cluster stores generated UUID, recovery epoch 1, schema version and reader range 1 through 1, creation time and initializing role. Epoch management is deferred. Both histories must match the release filenames exactly. No automatic downgrade. Never edit historical migrations. Review new upstream migrations for external effects or transaction incompatibility before upgrading. The 20211108145214 migration has no default row on a clean install. For existing setting tables without that history entry the job refuses to run. Upgrade those installations in an isolated standalone copy first.

A terminated connection rolls back uncommitted DDL and bootstrap and releases the advisory lock. For interrupted or unknown commit outcomes, verify the writer and termination of the old job, inspect pg_stat_activity, pg_locks, public.migrations, npm_ha.history and the cluster row, then explicitly rerun the same release job. Do not clear locks or replay user writes automatically. Block rollout on incompatible history. For rollback drain all replicas, retain backups, revert only to a compatible image or restore the isolated pre-upgrade backup after reconciling any subsequent changes. Disabling HA alone re-enables local migrations and jobs and is unsafe across replicas.

## Startup, outage and deferred work

API startup retries database checks with randomized delay from 0.5–1 second initially, doubling to a 15–30 second window. Each API request rechecks writer status, history, compatibility and runtime privileges. On failure the API returns 503 or remains offline while starting. Recovering connections are acquired on subsequent checks. No automatic transaction replay or infrastructure fencing. A writer change can still race a check. Protect the cluster at the database layer.

Management mutations are deliberately blocked with 503 except token login. This also restricts interactive setup and second-factor completion. Certificate timers, IP range refresh, plugin installation and setup log rotation are skipped. The Docker HA health check tests the local Nginx PID independently of SQL. It does not certify application readiness. s6 still launches Nginx separately. See the [deployment proposal](./DEPLOYMENT.md) for future admission control.

Local JWT keys, logs, ACLs, Nginx files, Certbot state and certificates remain as described in the [inventory](./FILESYSTEM-INVENTORY.md). These can be lost on replacement. No new application volume is required. There is no failover guarantee for proxy traffic, session portability, configuration reconstruction or acknowledged database writes.

## Reproducing validation

Use a disposable Linux runner with Docker, Bash, OpenSSL, Node 24 and Yarn Classic. Install from the frozen lockfiles in backend, frontend and docs. In backend run `yarn lint && yarn validate-schema && yarn test`. Node 22 and 24 reject the old directory argument, so the script now uses built-in discovery. In frontend run `yarn lint && yarn test --run && yarn locale-compile && yarn build`. In docs run `yarn build`.

Run these executables from the repository root. They create private Docker networks, disposable databases and random test credentials. They do not consume the operator's PostgreSQL connection variables. The fixtures use plaintext connections inside isolated networks except the explicit direct TLS cases. Do not copy their settings into deployments.

| Command | Coverage |
| --- | --- |
| scripts/ci/ha-foundation | PostgreSQL 15 clean, 17 with upstream history, three migration contenders, interrupted and repeated jobs, restricted role, version rejection, TLS trust and hostname failures, JSONB, timestamps, integer flags, generated IDs, FK fixture, unique errors, CRUD, rollback, saturation, direct disconnects and restarts, PgBouncer 1.26.2 transaction and session mode with restart on each |
| scripts/ci/ha-recovery | Three backend processes on independent tmpfs start before PostgreSQL 15, wait for a non-superuser owner job and runtime grants, reject changes, lose the writer, reject a read-only physical standby and recover on promotion with the same identity |
| scripts/ci/ha-standalone | SQLite, MySQL 8.4, MariaDB 11 and PostgreSQL 17 migrations and Objection JSON smoke tests without HA. MySQL uses a local socket login first to warm caching_sha2 authentication without enabling unverified public key retrieval |

These scripts extend the upstream scripts/ci convention. No workflow was added. StationIQ and Imperium workflows use the shared-ci group. Keep **all untrusted changes** on isolated disposable hosted runners with read-only repository access, no secrets and no internal route. Docker control is privileged. Only reviewed protected commits may enter a restricted shared-ci job with separate disposable workers and no publishing credentials. Never run PR code via pull_request_target or reuse its artifacts in trusted jobs. See [CI boundaries](./UPSTREAM-SYNC.md).

### Physical validation still required

Use a staging clone and separate credentials. Record server timeline and synchronous replication settings, PgBouncer version, pool capacities, TLS peer identity and HAProxy writer selection. Start three tasks with empty application storage. Confirm one identity, one seed user, one default setting, identical schema decisions and no DDL by runtime accounts. Terminate the release job in staging and inspect locks before rerunning. Fail the primary under controlled load, prove fencing, monitor connection saturation and API 503s, and confirm automatic reconnection and unchanged identity. Check Nginx worker continuity separately. Rehearse restore and rollback before any production decision. The container promotion test cannot establish infrastructure durability or lossless failover.
