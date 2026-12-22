# Optional active-active mode

> Phase 1 status and operating instructions are in the [PostgreSQL foundation](./POSTGRESQL-FOUNDATION.md). The original plan below includes future work.

**Proposal for review.** Start with the [verified baseline](./ARCHITECTURE-AUDIT.md). Keep Express, Objection, React, Liquid, Nginx and Certbot. Add a storage interface for secrets and files, a transaction boundary around mutations and a local reconciliation worker. Keep existing standalone behavior and all its databases when NPM_HA_ENABLED is absent or false. Follow lib/config.js and s6 __FILE conventions. Fail closed on invalid mode, missing keys or non-PostgreSQL HA configuration. Never silently create a local database.

## One write, independent activation

1. Any authenticated replica authorizes the operation against the writer database. Require an observed version for changes. Commit desired data, audit and revision together. Return the existing resource shape with version and revision headers. Expose pending or failed application through an additive status resource. An accepted mutation does not imply every worker has reloaded.
2. Every replica reads the same immutable desired snapshot and builds a private generation including ACLs, default site and TLS. [Reconciliation](./CONFIGURATION-SYNC.md) tests it, switches it and records local proof of serving. Disposable reports never modify desired data.
3. Keep a durable approved snapshot in PostgreSQL for cold recovery even if the newest proposal fails. Pin all referenced material until superseded and safe to collect. Coordinate [certificate jobs](./CERTIFICATE-MANAGEMENT.md) separately from request handling. No permanent manager or session affinity.
4. On connection loss freeze promotion and jobs. Existing Nginx workers continue with local configuration. Reject management operations needing state. On reconnect verify database lineage, authorization and head before resuming. A fresh replica waits for synchronization. See [deployment gates](./DEPLOYMENT.md).

## Boundaries

PostgreSQL holds application truth including history needed for reconstruction. Deployment secrets supply trust roots and connectivity. Image contents supply code and verified tooling. Runtime directories are disposable. External upstreams, DNS and ACME still have their own availability limits. A disconnected proxy can temporarily serve stale routes or ACLs. Emergency removal requires ingress isolation. Synchronous database durability and fencing are assumptions for lossless failover.

Review [decisions](./DECISIONS.md), [migration](./MIGRATION.md), [acceptance tests](./TEST-PLAN.md) and [phased delivery](./ROADMAP.md) before implementation.
