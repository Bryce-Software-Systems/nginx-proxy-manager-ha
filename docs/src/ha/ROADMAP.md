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

## 4. Independent hosts and web application firewall

Status words: **Local** = checked on one VM with containers. Nothing below has run on separate or physical hosts.

| Item | Implemented | Local | Physical |
| --- | --- | --- | --- |
| Compose deployment for independent and standalone hosts | yes | yes (two instances, one database) | no |
| open-appsec inspection, fail closed, policy in PostgreSQL | yes | yes | no |
| Policy changes replicated and enforced without restart | yes | yes | no |
| Health endpoints for load balancers | yes | yes | no |
| Cloudflare Tunnel withdrawal | yes | yes, with a stand-in connector | no |
| Learning data in PostgreSQL | yes | adapter only | no |
| Upstream synchronisation ([process](./UPSTREAM.md)) | yes | yes | n/a |

Outstanding:

- [ ] Single-image WAF, waiting for a decision on the cloud dependency ([audit](./WAF.md))
- [ ] Security tab, profiles, exceptions, per-host modes, security dashboard and event storage
- [ ] Rate and connection limits, geographic and IP restrictions, security headers, upstream TLS and mutual TLS controls
- [ ] WAF in the Swarm stack
- [ ] Migration from an existing open-appsec NPM installation (policy and learning import exist, untested; no SQLite import)
- [ ] With the WAF enabled: certificate issuance and renewal, database restore, latency and partitions, writer failover,
  2 vCPU / 2 GB load

Use targeted local checks and practical staging observations. Existing tests are available manually. No automated testing or mandatory CI gate controls implementation or merge. Owner approval is required to merge. See [operations](./POSTGRESQL-FOUNDATION.md).
