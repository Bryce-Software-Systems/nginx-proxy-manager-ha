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

One image holds NPM, OpenResty and the open-appsec agent ([design and limits](./WAF.md)). Status words: **Local** =
checked on one VM with containers. Nothing has run on separate or physical hosts.

| Item | Implemented | Local | Physical |
| --- | --- | --- | --- |
| Compose deployment for independent and standalone hosts | yes | yes | no |
| Swarm stack with the WAF | yes | single-node Swarm | no |
| Inspection, fail closed, policy and events in PostgreSQL | yes | yes | no |
| Security tab, profiles, exceptions, dashboard | yes | yes | no |
| Wanted versus applied policy per replica | yes | yes | no |
| Rate, connection, address, size, header, backend TLS and client certificate controls | yes | yes | no |
| Forwarding headers trusted only from named proxies | yes | yes | no |
| PostgreSQL 15 through PgBouncer (transaction) and HAProxy, Patroni switchover and primary loss | yes | yes | no |
| Certificate issuance and renewal with the WAF enabled | yes | Pebble test CA | no |
| 2 vCPU / 2 GiB load | n/a | yes, 25 minutes | no |
| Learning data written by the agent and read back after replacement | yes | yes | no |
| Import of SQLite and open-appsec NPM installations | yes | yes, generated source data | no |
| Cloudflare Tunnel withdrawal | yes | stand-in connector | no |
| Upstream synchronisation ([process](./UPSTREAM.md)) | yes | yes | n/a |

Not implemented: geographic restrictions, IP reputation feeds.

Outstanding before production:

- [ ] Staging on the real hosts: WAN latency and partitions, Tailscale, host loss, real tunnel and load balancer
- [ ] A real CA (staging first) and a DNS challenge
- [ ] Import rehearsal with a copy of the real installation, including its policy file and any learning data
- [ ] Restore of a real deployment's backup with its escrowed key (rehearsed once in the sandbox with staging data)
- [ ] Vendor cloud outages of hours or days, and a soak of several days
- [ ] Publication to Nexus and owner approval

Use targeted local checks and practical staging observations. Existing tests are available manually. No automated testing or mandatory CI gate controls implementation or merge. Owner approval is required to merge. See [operations](./POSTGRESQL-FOUNDATION.md).
