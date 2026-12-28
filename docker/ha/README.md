# Nginx Proxy Manager HA on a three-node Swarm

Development build. Use a staging database and a staging CA first. PostgreSQL holds the application tables and the
encrypted files. Each task uses private tmpfs, so there are no persistent application volumes.

The examples use the nodes `static`, `static0` and `static1`, and a writer endpoint on port 6432 behind HAProxy and
PgBouncer.

## What you need

Swarm secrets (all external, created once on a manager):

| Secret | Contents | Used by |
| --- | --- | --- |
| `npm_database_ca` | PEM CA chain that signed the certificate served on 6432 | stack, migration |
| `npm_runtime_password` | Password of `npm_runtime` | stack |
| `npm_migrator_password` | Password of `npm_migrator` | migration |
| `npm_admin_email` | First administrator, in lower case | migration |
| `npm_admin_password` | First administrator password | migration |
| `npm_state_key` | 64 hex characters (32 random bytes) | stack, migration |

Stack environment variables:

| Variable | Required | Value |
| --- | --- | --- |
| `NPM_IMAGE` | yes | Image reference, preferably `registry/path@sha256:...` |
| `NPM_DB_HOST` | yes | DNS name in the certificate of the writer endpoint |
| `NPM_HTTP_PORT` | no (80) | Published HTTP port |
| `NPM_HTTPS_PORT` | no (443) | Published HTTPS port |
| `NPM_ADMIN_PUBLISHED_PORT` | no (81) | Published management port |
| `LE_STAGING` | no | `1` issues from the Let's Encrypt staging CA |

The database name is `npm`, the port is 6432 and the roles are `npm_migrator` and `npm_runtime`.

## 1. Publish the image

On a Docker host with a checkout of the commit to deploy and access to Nexus:

```bash
docker login REGISTRY
```

```bash
NEXUS_IMAGE=REGISTRY/PATH/nginx-proxy-manager-ha bash docker/ha/publish.sh --push
```

It builds the committed `HEAD`, tags it `sha-<commit>`, refuses to overwrite an existing tag and prints the digest for
`NPM_IMAGE`. Without `--push` it only builds. Enable tag immutability on the Nexus repository.

## 2. Prepare the database

As a PostgreSQL administrator on the writer. Set the two passwords with psql's `\password`.

```sql
CREATE ROLE npm_migrator LOGIN;
CREATE ROLE npm_runtime LOGIN;
CREATE DATABASE npm OWNER npm_migrator;
```

Add database `npm` and both roles to PgBouncer. Do not force a shared server role. Transaction and session pooling both
work. Allow at least 15 runtime connections plus room for migration and maintenance. PgBouncer must require TLS from
clients, and HAProxy must send only to the current Patroni primary (health check `/primary`, close sessions on demote).

## 3. Create the secrets

In a private directory outside any repository. Generate the state key **once**:

```bash
umask 077; openssl rand -hex 32 > npm_state_key
```

**Copy it to your secret store now, separately from database backups.** Without it the database cannot be read. Never
regenerate it after deployment. Write each other value to a file of the same name, then on a manager:

```bash
for s in npm_database_ca npm_runtime_password npm_migrator_password npm_admin_email npm_admin_password npm_state_key; do docker secret create "$s" "$s"; done
```

## 4. Check each node

On `static`, `static0` and `static1`:

```bash
NPM_DB_HOST=writer.example.internal bash preflight.sh npm_database_ca
```

The stack publishes 80, 443 and 81 in host mode. A node where one of them is taken, for example by an existing Nginx
Proxy Manager or another reverse proxy, leaves its task `Pending`. Do not stop a live proxy to make room. Set the three
port variables to unused ports for staging. HTTP-01 certificates need public port 80 to reach these tasks, so they
cannot be tested on an alternate port unless something forwards to it.

Restrict the management port on every node to the management network. Published Docker ports bypass `ufw`, so use the
`DOCKER-USER` iptables chain or the network firewall. Admin logins use plain HTTP on this port, so reach it through a
trusted TLS ingress or VPN.

## 5. Migrate once

From `docker/ha` on a manager that has run `docker login`:

```bash
export NPM_DB_HOST=writer.example.internal NPM_IMAGE=REGISTRY/PATH/nginx-proxy-manager-ha@sha256:DIGEST
job=$(bash migrate.sh)
```

```bash
docker service ps --no-trunc "$job"; docker service logs "$job"
```

Wait for `HA schema and bootstrap verified`. A failure prints a code, for example
`ERR_TLS_CERT_ALTNAME_INVALID`, `SELF_SIGNED_CERT_IN_CHAIN`, `28P01` (password) or `42501` (permission). If the pooler
refuses DDL, set `NPM_DB_HOST` and `NPM_MIGRATION_PORT` to a direct writer whose certificate the same CA signed.

Then grant the runtime role, as `npm_migrator`, and remove the job:

```bash
psql "host=$NPM_DB_HOST port=6432 dbname=npm user=npm_migrator sslmode=verify-full sslrootcert=npm_database_ca" -v ON_ERROR_STOP=1 -f runtime.sql
docker service rm "$job"
```

Run the job and then `runtime.sql` again after an upgrade that adds migrations.

## 6. Deploy in Portainer

Add the Nexus registry under **Registries** if it needs authentication. Under **Stacks > Add stack**, paste `stack.yml`,
set the variables from the table above and deploy. Without Portainer:

```bash
docker stack deploy --with-registry-auth -c stack.yml npm
```

`docker service ps npm_npm` must show one running task on each of the three nodes. Every node needs 768 MiB of tmpfs
headroom in addition to process memory.

## 7. Verify on the three nodes

1. On each node: `docker exec $(docker ps -qf label=com.docker.swarm.service.name=npm_npm) /usr/bin/check-ready && echo ready`
2. Log in on `http://static:81`. Open `static0` and `static1` with the same account.
3. Add a disposable proxy host and a custom certificate on one node. Then from your workstation:
   `for n in static static0 static1; do curl -sk --connect-to HOST:443:$n:443 https://HOST/ -o /dev/null -w "$n %{http_code} %{certs}\n" | grep -m3 -E "$n|Serial"; done`
4. `docker service update --force npm_npm`, then repeat step 3. Each new task rebuilds from PostgreSQL.
5. With `LE_STAGING=1` and public port 80 reaching the nodes, request a certificate.
6. During a controlled Patroni switchover, proxied traffic keeps serving, the management API returns 503 and then
   recovers without restarts.

## Operating notes

- **Rejected edits.** If Nginx rejects a configuration, the UI shows `Operation unavailable` and nothing changes.
- **Unresolved certificate operation.** A failed or interrupted Certbot run keeps a lock, and later certificate actions
  report it. This is deliberate, because the CA may have acted. Check the logs and, if needed, the CA and DNS records.
  Confirm no task is still running Certbot. Then, as `npm_migrator`:

  ```sql
  BEGIN;
  SELECT * FROM npm_ha.acme;
  DELETE FROM npm_ha.challenge;
  DELETE FROM npm_ha.acme;
  COMMIT;
  ```

- **Logs** are local to each task, rotated by size and lost when the task is replaced.
- **Backups.** Back up the `public` and `npm_ha` schemas together and keep the state key separately. Restore to a fenced
  writer with the original key, grants, CA and matching image before starting empty tasks. There is no online key
  rotation.
- **Rollback.** Roll back to a compatible image digest. To return to standalone, restore the pre-conversion backup
  separately. Never disable HA against the encrypted database.
- **Limits.** Encrypted configuration and certificate files are capped at 32 MiB in total. Editing files inside a task
  is not supported.

## Importing an existing installation

Not needed for staging. Stop writes and renewals on the source and keep it fenced. Back up its database, `/data` and
`/etc/letsencrypt` with modes and relative symlinks intact. For PostgreSQL, restore a matching upstream schema into the
empty `npm` database, owned by the migrator. Convert other engines and verify them first. Put `keys.json`, `nginx/`,
`access/`, `custom_ssl/` and `letsencrypt/` from the same backup in a private directory on one node. Review custom
directives and renewal hooks, because they run as code. Set `NPM_IMPORT_NODE` and `NPM_IMPORT_DIR` when running
`migrate.sh`. Check every host, access list and certificate before cutover.

## Independent hosts with Docker Compose

`compose.yml` runs one instance on any Docker host: one container holding NPM, OpenResty and the open-appsec agent.
Instances never connect to each other. Read the [limitations](../../docs/src/ha/WAF.md) first: a starting agent needs
outbound HTTPS to the vendor cloud, and policy changes apply only while it is reachable.

Build the image from the repository root (after building the frontend). The second image is only for tunnels:

```bash
docker build -f docker/Dockerfile --build-arg TARGETPLATFORM=linux/amd64 -t npm-ha:dev .
```

```bash
docker build -t npm-tunnel:dev docker/cloudflared
```

Create the database and the roles `npm_migrator` and `npm_runtime` as above. In `docker/ha`, run
`./init-secrets.sh secrets admin@example.com`, then copy the database CA to `secrets/npm_database_ca`, replace the
generated database passwords with the real ones and use the **same `npm_state_key` on every host**. Set `NPM_DB_HOST`
and `NPM_NODE_NAME`, then migrate once from one host:

```bash
docker compose --profile migrate run --rm migrate
```

```bash
docker compose --profile migrate run --rm grant
```

```bash
docker compose up -d
```

For one self-contained host, create the secrets with `./init-secrets.sh secrets admin@example.com standalone`, set
`NPM_DB_HOST=postgres` and `NPM_DB_PORT=5432`, and add `-f compose.yml -f compose.standalone.yml` to each command above.

Protect a host on the Security tab of the proxy host editor. Defaults, custom policies, instance health and events are
on the Security page. `NPM_APPSEC=false` runs without the agent.

Point load balancers at `http://<host>:8089/health/traffic`. Other checks: `/health/nginx`, `waf`, `api`, `database`,
`replication` and `upstreams`. Traffic health does not depend on the database. Publish ports 81 and 8089 only on private
addresses (`NPM_ADMIN_BIND`, `NPM_HEALTH_BIND`).

**Client addresses.** In HA mode no forwarding header is trusted by default, and incoming `X-Forwarded-For` and
`X-Real-IP` are removed. Behind a proxy or load balancer, set `NPM_TRUSTED_PROXIES` to its address ranges (`cdn` adds
the Cloudflare and CloudFront lists). Upstream NPM trusts every private network instead.

For Cloudflare Tunnel, put the tunnel token in `secrets/tunnel_token`, set `NPM_REAL_IP_HEADER=CF-Connecting-IP` and
`NPM_TRUSTED_PROXIES` to the subnet of the Compose network the connector is on (`docker network inspect`), and
start with `--profile tunnel`. Run the same tunnel on several hosts for replicas. Each connector stops while its own
instance fails traffic health. The connector stops while its instance is unhealthy.

