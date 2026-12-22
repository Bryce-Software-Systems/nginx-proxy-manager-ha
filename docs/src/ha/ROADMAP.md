# Implementation roadmap

> Phase 1 status and operating instructions are in the [PostgreSQL foundation](./POSTGRESQL-FOUNDATION.md). The original plan below includes future work.

Phase 0 asks for design review only. Each subsequent phase depends on approval and the preceding gates. Numbers refer to [acceptance scenarios](./TEST-PLAN.md). Use component fixtures for early gates, then repeat end-to-end when dependencies land. Physical checks are planned. Carry standalone regression and disclosure review through every phase.

| Phase and prerequisites | Scope and implementation | Automated exit criteria | Physical gate | Rollback and security |
| --- | --- | --- | --- | --- |
| 0 · selected fork | Trace stable and develop, inventory storage, review design and unresolved decisions | Build docs, resolve links, lint, unit and schema checks, docs-only diff | None | Revert docs alone, screen for sensitive values |
| 1 · approved baseline | Introduce disabled-by-default mode, pg 15 TLS, bounded pool, schema gate and serialized migration job | 1 and 20 on direct and pooled pg, 17 and standalone regression, one bootstrap | Rehearse writer routing and migrator interruption | Keep additive schema, revert compatible binary, separate DDL role |
| 2 · 1 and key policy | Implement versioned secret store, manifests, encrypted import primitives and rewrap | Empty reconstruction of all artifact types, tamper rejection and backup restore | Restore with separately held keys | Retain old wrapping keys until verified, deny plaintext fallback |
| 3 · 1–2 | Transactional versions, snapshots, polling, isolated render and graceful activation | 2–4, 11–12 and 23 meet sync with no invalid activation | Measure reloads on target hardware | Promote previous approved inputs as a new revision, constrain includes |
| 4 · 2–3 and staging CA | Lease executor, account recovery, HTTP and DNS hooks, upload and revoke | 13–17 and custom bundle and cleanup gates | Staging CA and delegated DNS on every ingress | Pause queue, resolve uncertain orders, retain valid nonrevoked bundles only |
| 5 · 1–4 | Shared signing ring, authorization epochs, rate limits and UI conflict handling | 4 and 18 including skew and emergency rotation | Switch clients between physical nodes | Revert compatible verifier, force reauthentication on doubt, never restore compromised keys |
| 6 · 3–5 and ingress adapter | Global tasks, tmpfs, readiness and withdrawal controller | 1, 5–7 and 22 simulated, no early traffic | Verify host ports, power loss and real ingress withdrawal | Drain global service, restore fenced prior deployment, isolate admin network |
| 7 · 6 and durability contract | Epoch checks, retry budgets, partition recovery and mixed-version rollout | 8–11, 17, 19, 20, 24 with measured recovery | Patroni failover, partition and extended rejoin | Halt rollout and jobs on uncertainty, revert digest while preserving schema |
| 8 · 2–7 and source fixtures | Offline importer, reports, restore proof and delta policy | 21 for SQLite, MySQL, MariaDB and pg, fail closed on unresolved files | Timed migration and rollback rehearsal | Keep encrypted originals fenced, reconcile post-cutover writes |
| 9 · 1–8 | Hardening, supply-chain controls, capacity and fault testing | Full matrix, sync budget, zero unapproved critical findings or secret leaks | All 24 on three nodes with signed evidence | Block release on failures, revoke test access and purge scratch |
| 10 · 9 and owner release approval | Protected release automation, provenance, runbooks and upstream tracking | Reproduce build inputs, verify signed digest and release rollback, pass parity matrix | Staged rollout and recovery sign-off before production | Pin prior compatible digest, preserve backups, monitor advisories and rotate release credentials |

The highest uncertainty lies in safe ACME recovery, complete file reconstruction and activation across mixed versions. Estimate implementation effort after the phase 1 compatibility spike and phase 3 render benchmarks.
