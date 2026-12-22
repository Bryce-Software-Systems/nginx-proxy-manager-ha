# Deployment and health proposal

> Phase 1 status and operating instructions are in the [PostgreSQL foundation](./POSTGRESQL-FOUNDATION.md). The original plan below includes future work.

Support plain Docker with a reachable PostgreSQL 15 writer and externally supplied keys. For the target use one global service task on each of three Swarm nodes. Use host-published proxy ports and node-aware routing so an ingress probe tests the actual local instance. Protect the admin listener separately. Keep stream port reservations consistent across nodes. Confirm host port availability and firewall policy before activation. No persistent application mounts, NFS, SMB or distributed storage. PostgreSQL durability is managed outside the application.

Use s6 preparation to create disposable paths, then check compatible schema and key access, reconstruct, validate and start Nginx behind an admission gate. Do not expose a fallback listener to customers while bootstrapping. Verify plain Docker tmpfs and Swarm task mount behavior including the image volume declaration. Restarting from empty storage requires the database.

## Health contract

Current docker/rootfs/usr/bin/check-health requests the local admin /api/ and checks status OK. It cannot establish route revision or certificate readiness. Proposed probes return 200 or 503 with minimal public output.

| Probe | Success condition | Failure action |
| --- | --- | --- |
| /live | Supervisor and local processes responsive for their startup state, independent of SQL | Restart failed component locally, reserve task replacement for persistent local failure |
| /ready/proxy | Admitted generation, responsive Nginx worker and real route probe, usable matching TLS material | Withdraw local traffic before restart or drain |
| /ready/admin | API responsive, current authorization and signing keys, compatible schema and reachable writable primary | Route management elsewhere or fail with retryable 503 |
| /diagnostics | Protected detailed view | Report API and master/worker status, database latency and role, desired/applied epoch and age, TLS versions and expiry, last validation error code, lease progress and probe results |

Use a local health responder independent of SQL startup. Keep an already serving proxy ready during temporary database loss while probes pass. Mark sync unknown and alert on age or approaching expiry. Freeze promotion, renewal and administrative writes. Empty replacements stay unready. On reconnect discard stale leases, verify epoch and writer, reread snapshots and reconcile. Quarantine unexpected history regression. Define a security withdrawal threshold for known revoked or invalid material.

## Infrastructure adapters

Patroni must fence the old primary. HAProxy must route to the current writer and PgBouncer must drop obsolete connections. Verify the actual proxy ordering, TLS names, pool mode, timeouts and synchronous replication policy with operators. Without confirmed fencing and durability, pause external jobs and investigate possible lost commits. Direct PostgreSQL remains supported.

For Tailscale Services use an external node-local controller or health-aware upstream proxy to probe /ready/proxy and explicitly withdraw or restore service advertisement or backend membership. Proposed cadence one second, withdraw after two failures, restore after three successes. Validate supported control mechanism and node-loss detection physically. Docker health alone conveys no such guarantee. Keep an independent admin readiness path. Existing TCP connections to failed nodes may break.

Roll one node at a time, withdraw and drain before stop, then wait for catch-up and readmission. Host ports can preclude start-first updates. Pause on schema mismatch or unexpected lag, revert to previous compatible digest and keep expanded schema. See [tests](./TEST-PLAN.md).
