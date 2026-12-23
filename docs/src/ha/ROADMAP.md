# HA implementation checklist

Target three Swarm nodes, PostgreSQL 15 with Patroni and a verified writer endpoint on port 6432 through HAProxy and PgBouncer. Reuse the NPM UI, models, Nginx templates and Certbot. Standalone remains the default.

## 1. PostgreSQL-backed application state

- [x] Persist encrypted signing keys, certificate files, authentication metadata, settings and custom configuration. Reconstruct task-local files from empty tmpfs.
- [x] Keep the state key outside the database. Document backup, import and recovery.
- [ ] Rehearse restoring the owner's backup and escrowed key on isolated hardware.

## 2. Active-active operation

- [x] Accept edits on each replica. Serialize changes on the writer, validate Nginx before activation, poll revisions and retain working traffic through database loss.
- [x] Coordinate renewal and issuance with transaction locks, durable operation ownership and shared HTTP challenges.
- [ ] Exercise real staging ACME orders, PgBouncer reconnects, Patroni fencing and a failed node.

## 3. Deployment and delivery

- [x] Provide the development image build, Portainer stack, Docker secrets, separate liveness and management checks, rolling updates and post-merge Nexus automation.
- [ ] Deploy to physical Swarm, confirm ingress withdrawal and recovery, and configure the protected Nexus destination.

Use targeted local checks and practical staging observations. Existing tests are available manually. No automated testing or mandatory CI gate controls implementation or merge. Owner approval is required to merge. See [operations](./POSTGRESQL-FOUNDATION.md).
