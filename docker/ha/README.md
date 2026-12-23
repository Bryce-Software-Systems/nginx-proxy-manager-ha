# Nginx Proxy Manager HA development deployment

Use an isolated three-node Swarm first. This image keeps the existing NPM UI. PostgreSQL 15 holds the application tables and encrypted files. Each task uses private tmpfs. No shared filesystem or persistent application volume is needed.

## First deployment

1. Restrict TCP 81 on **every node** to the management network. Terminate admin TLS at a trusted ingress. Allow TCP 80 and 443 to the proxy nodes. Add host ports for any TCP/UDP streams in `stack.yml`. Reserve one task per node and allow at least 512 MiB of tmpfs headroom plus process memory per task.
2. Load the development archive on all three nodes with `docker load -i npm-ha-dev.tar.gz`. Alternatively set `NPM_IMAGE` to a reviewed Nexus digest. Never run mixed image contents under a mutable tag. Set `NPM_DB_HOST` to the DNS name in the certificate for the writer endpoint. Port 6432 must reach only the current Patroni primary through HAProxy and PgBouncer. Check Patroni's primary endpoint and close sessions on demotion. Verify certificates on each TLS hop and configure fencing and synchronous durability before failover trials.
3. Create an empty database and two distinct roles as a PostgreSQL administrator. Set passwords interactively with psql's `\password`. Allow both roles in PgBouncer, without forcing a common server role. Reserve at least 15 runtime connections across the three replicas plus migration and maintenance capacity. Allow a second connection during certificate work and avoid pool timeouts that interrupt Certbot.

   ```sql
   CREATE ROLE npm_migrator LOGIN;
   CREATE ROLE npm_runtime LOGIN;
   CREATE DATABASE npm OWNER npm_migrator;
   ```

4. Create external Swarm secrets from protected files with `docker secret create NAME FILE`. Use `npm_database_ca` (PEM trust chain), `npm_runtime_password`, `npm_migrator_password`, `npm_admin_email`, `npm_admin_password` and `npm_state_key`. Generate the last one once with `umask 077; openssl rand -hex 32 > state-key` in a private directory outside the repository. Back it up independently **before** migration. OpenBao can supply the same value through an operator-managed secret provisioning process. No OpenBao service is required.
5. From this directory on a manager, run the migration and wait for `Complete` and the bootstrap confirmation. If the pool disallows DDL, point the job at a verified direct writer with `NPM_DB_HOST` and `NPM_MIGRATION_PORT`. Keep the original pooled address for the stack.

   ```sh
   export NPM_DB_HOST=writer.example.internal
   export NPM_IMAGE=npm-ha:dev
   job=$(bash migrate.sh)
   docker service ps --no-trunc "$job"
   docker service logs "$job"
   ```

6. As the database owner, apply `psql -v ON_ERROR_STOP=1 -d npm -f runtime.sql` against the writer using verified TLS. Remove the completed service with `docker service rm "$job"`. Keep migration and bootstrap secrets off the runtime service.
7. In Portainer create a Swarm stack from `stack.yml`, setting the two variables above. For preloaded images disable registry resolution, or use the manager CLI below. For Nexus use the registry digest and add `--with-registry-auth` after authenticating on the manager.

   ```sh
   docker stack deploy --resolve-image never -c stack.yml npm
   docker service ps npm_npm
   ```

## Practical checks

On each node run `docker exec CONTAINER /usr/bin/check-ready`. Confirm the UI and `/api/` on port 81, log in on one node, add a disposable proxy, then compare its response and TLS fingerprint on all three. Check the `X-NPM-Revision` response header through each admin API. Restart one task and verify reconstruction. Test ACME with a staging CA before using production.

Use separate proxy and admin health policies. During a controlled Patroni switchover confirm exactly one writer, old sessions closed, no acknowledged changes lost and unchanged cluster identity. Expect warm proxies to serve the previous generation during SQL loss, management to return 503 and cold tasks to stay out. A database outage must not cause the load balancer to withdraw healthy warm proxy traffic. Verify reconnection and a new edit after recovery. Only test destructive faults in staging.

## Import and recovery

- Stop writes and renewal on the source. Keep the old deployment fenced. Back up its database, `/data` and `/etc/letsencrypt` with file modes and relative symlinks intact. For PostgreSQL, restore a matching upstream schema to an isolated copy owned by the migrator. Upgrade older schemas in standalone isolation first. For other engines convert and verify the database separately before import. Do not point HA at a live standalone database.
- For the first migration only, prepare a private directory containing `keys.json`, `nginx/`, `access/`, `custom_ssl/` and `letsencrypt/` from the same backup. Review all custom directives, renewal hooks and paths as executable configuration. Set `NPM_IMPORT_NODE` to the node hostname and `NPM_IMPORT_DIR` to its absolute staging directory when invoking `bash migrate.sh`. The job mounts it read-only. Check every route, ACL and certificate before cutover. This is a one-time seed, never a shared runtime mount.
- Back up PostgreSQL including the public and npm_ha schemas together. Protect database backups and WAL as sensitive data. Restore to a fenced writer with the **original state key**, grants, CA chain and matching image. Start empty tasks only after checking the database timeline and fencing all old writers. Never regenerate a missing key. Keep historical keys until corresponding backups expire. No online key rotation is included.
- If an ACME operation is interrupted, inspect `SELECT * FROM npm_ha.acme`. Fence its worker and reconcile orders, DNS records and certificates with the CA before clearing the exact operation and its challenges in an owner transaction. An unresolved reservation intentionally blocks further CA calls. Never blindly repeat a failed write.
- Roll back to a compatible image digest one node at a time. To return to standalone restore the pre-conversion backup separately and reconcile later changes. Never disable HA on the encrypted database.

## Development limits

Configuration changes serialize on the writer. Each changed file set is encrypted as one authenticated snapshot, limited to 32 MiB of source files. Logs are local and transient. Keep custom configuration in the imported tree or use NPM's advanced settings. Editing a task's tmpfs directly is unsupported. Admission and fencing of physical nodes remain infrastructure responsibilities. This development build has no production certification.
