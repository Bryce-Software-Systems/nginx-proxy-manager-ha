# Acceptance plan

> Phase 1 status and operating instructions are in the [PostgreSQL foundation](./POSTGRESQL-FOUNDATION.md). The original plan below includes future work.

**Planned only.** No HA scenario, physical hardware or production deployment is certified by this document. Each row requires an automated isolated run and the corresponding staging exercise on three real nodes. Use synthetic data and disposable accounts. Never inject faults into production.

Run PostgreSQL 15 direct and transaction-pooled variants with a controllable CA, DNS fixture, deterministic clients and per-node probes. Repeat on physical Swarm with Patroni, HAProxy, PgBouncer and the actual ingress adapter. Use a staging CA and delegated test zone there. Capture monotonic client times, request IDs, revisions, TLS fingerprints, upstream responses, database timeline, lease transitions, restart counts and CA order counts. Redact artifacts. Restore baseline between faults.

Proposed gates subject to owner approval. Normal load means 100 hosts, 100 requests/second and one edit/second for 15 minutes with no injected failures. Measure commit acknowledgment to matching fresh connection on every healthy node, p99 at most five seconds and no sample above ten. Call this gate **sync**. Require zero unauthorized successes, mismatched keys or lost acknowledged writes under the agreed synchronous durability policy. Repeat fault cases ten times and report worst recovery. No averaging away security failures.

| ID | Automated stimulus | Physical exercise | Required result |
| --- | --- | --- | --- |
| 1 | Barrier-start three empty instances | Deploy global service simultaneously | One bootstrap identity and schema, all three ready within 120 s, zero early admissions |
| 2 | POST distinct proxy through each API | Pin clients to each node | All nine source/destination combinations route correctly within sync |
| 3 | Edit then delete all host types and ACLs | Probe HTTP, TLS and stream ports | Sync, zero stale routes on new connections |
| 4 | Race 50 edits with same ETag | Simultaneous admin clients | Exactly one commit, 49 explicit conflicts, no silent loss |
| 5 | Kill one task | Force task termination | Survivors serve continuously, replacement ready within 120 s |
| 6 | Remove simulated node | Power off one staging node | New requests recover within 15 s, two surviving nodes remain ready |
| 7 | Replace with empty tmpfs | Reschedule and inspect mounts | No persistent app volume, matching routes and serials before admission within 120 s |
| 8 | Switch writer under writes | Patroni switchover then primary loss | One writable primary, no duplicate request IDs, admin recovery within 60 s |
| 9 | Block SQL for ten minutes | Isolate pool endpoint | Zero proxy errors or restarts on running nodes, no new jobs or writes, cold node unready, sync within 15 s of restore for warm nodes |
| 10 | Partition worker past lease TTL | Isolate one node from writer | No stale publication or overlapping CA action, converge within 30 s after heal or flag uncertain job |
| 11 | Drop all notification hints | Disconnect listener | Polling alone meets sync including repeated and reordered hints |
| 12 | Submit syntactically invalid candidate | Exercise bad custom include | Zero replacements or reloads of invalid tree, diagnostic within 5 s, correction meets sync |
| 13 | Race identical ACME requests | Stage one issuance through three APIs | One CA order, one bundle, all serials match within sync after commit |
| 14 | Advance renewal clock and race manual renew | Stage due lineage | One renewal, no TLS failures, all nodes present new serial within sync |
| 15 | Route HTTP challenges round-robin | Force each ingress path | Exact proof on all nodes before validation, no unrelated token, removal within 60 s of completion |
| 16 | Race DNS orders sharing TXT owner | Delegated zone with existing TXT | Preserve unrelated records, one owner at a time, owned values removed within two provider TTLs |
| 17 | Kill worker before and after CA acceptance | Stop task mid-renewal | Zero duplicate orders or stale commits, resume or explicit quarantine within two lease periods |
| 18 | Rotate JWT and replay reset, logout and OTP | Sign in on each node and switch APIs | All nine valid combinations pass, zero revoked accepts after commit, one recovery-code use |
| 19 | Mix adjacent versions | Roll then revert one node at a time | At least two ready, no dropped acknowledged writes, incompatible task stays out |
| 20 | Race migrators and interrupt backfill | Restart release job during deploy | One history entry per migration, no duplicate seeds, restart reaches expected schema |
| 21 | Import fixtures for all source engines twice | Restore sanitized backups and roll back | Equal counts, mappings, hashes and serials, zero new orders, identical second result |
| 22 | Simulate membership withdrawal | Remove Tailscale advertiser and fail readiness separately | Shared address routes new traffic to healthy nodes within 15 s and never admits cold node |
| 23 | Sustain normal load plus long streams | Replay load through global service | Sync, zero reload-attributed resets, TLS errors or 5xx, report latency percentiles |
| 24 | Skip history and rotate keys while offline | Rejoin node after 24 h and snapshot GC | Full rebuild within 120 s after connectivity, current ACLs and serials before admission |

Also inject corrupted ciphertext, wrong CA, expiry, disk exhaustion, failed reload after successful test, forced database history regression and CA rate limiting. Require explicit diagnostic, no unsafe promotion and no secret in captured logs. Test custom upload mismatch, revocation failure, every DNS adapter contract and optional OpenBao outage. Record blocked provider tests separately.

## Phase 1 local results

The following evidence applies only to the database foundation. The complete 24-scenario production plan above remains open.

- All three [isolated Docker suites](./POSTGRESQL-FOUNDATION.md) exited successfully. PostgreSQL 15.20 and 17.12 with PgBouncer 1.26.2 passed 48 Node integration cases across direct, session and transaction paths. The migration termination and race checks are additional shell assertions. Intentional job failures are expected in the termination test.
- Three separate API processes waited for a PostgreSQL 15 migration, saw a single bootstrap, returned 503 through an outage and while attached to a standby, and recovered after promotion. This was a controlled stop and Docker DNS alias change. Patroni, HAProxy, Swarm, real ingress and physical hardware remain untested.
- Standalone migration and model smoke checks passed on SQLite, MySQL 8.4, MariaDB 11 and PostgreSQL 17. Backend discovery passed all 102 tests on Node 22 and 24. Frontend passed 60 tests. Both lints, schema validation, locale compilation and frontend build passed.
- The local image passed all 42 cases in test/host-header-smoke.py including HTTP, HTTPS and custom locations. BuildKit mounted the cloud CA only during dependency downloads using a temporary Dockerfile. The full Cypress stack and remote CI were not run locally.
