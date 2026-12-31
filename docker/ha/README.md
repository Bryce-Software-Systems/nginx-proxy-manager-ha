# Nginx Proxy Manager HA deployment

Development build. Use a staging database and a staging CA first. PostgreSQL holds the application tables and the
encrypted files. Each task uses private tmpfs, so there are no persistent application volumes.

The examples use the nodes `static`, `static0` and `static1`, and a writer endpoint on port 6432 behind HAProxy and
PgBouncer.

## What you need

Swarm secrets (all external, created once on a manager):

| Secret | Contents | Used by |
| --- | --- | --- |
| `npm_database_ca` | Optional: PEM CA chain for a privately signed database certificate | TLS overlays, migration |
| `npm_runtime_password` | Password of `npm_runtime` | stack |
| `npm_migrator_password` | Password of `npm_migrator` | migration |
| `npm_admin_email` | First administrator, in lower case | migration |
| `npm_admin_password` | First administrator password | migration |
| `npm_state_key` | 64 hex characters (32 random bytes) | stack, migration |

Stack environment variables:

| Variable | Required | Value |
| --- | --- | --- |
| `NPM_IMAGE` | yes | Image reference, preferably `registry/path@sha256:...` |
| `NPM_DB_HOST` | yes | Writer endpoint hostname or IP (must match its certificate when TLS is enabled) |
| `NPM_DB_SSL` | no (true) | `true` verifies the database server certificate; `false` disables PostgreSQL TLS explicitly |
| `NPM_DB_CA_SECRET` | migration only, optional | Name of the Swarm secret containing a private database CA, normally `npm_database_ca` |
| `NPM_HTTP_PORT` | no (80) | Published HTTP port |
| `NPM_HTTPS_PORT` | no (443) | Published HTTPS port |
| `NPM_ADMIN_PUBLISHED_PORT` | no (81) | Published management port |
| `LE_STAGING` | no | `1` issues from the Let's Encrypt staging CA |
| `NPM_APPSEC_TUNING_DB` | no | Set by `stack.tuning.yml`: second database for [learning levels](../../docs/src/ha/WAF.md#learning-statistics-and-readiness) |

The database name is `npm`, the port is 6432 and the roles are `npm_migrator` and `npm_runtime`.

## Database transport security

TLS is enabled and certificate verification is required by default. With a public CA, the base `stack.yml` and
`compose.yml` use trusted roots. With a private CA, create `npm_database_ca`, use `stack.tls.yml` or `compose.tls.yml`
alongside the base file, and set `NPM_DB_CA_SECRET=npm_database_ca` for the Swarm migration. There is no insecure
certificate-verification mode or automatic fallback to plaintext.

**Tailscale-only deployments:** set `NPM_DB_SSL=false` for both migration and runtime. Use the base file alone and do
not create a CA secret. This disables PostgreSQL's own TLS, not HTTPS on the proxy. Only do this when the entire
path to the database is protected, including the pooler-to-writer hop if applicable. Restrict database access to the
approved private network and never publish the database or pooler to the internet. Unencrypted local/LAN hops are
not protected by Tailscale unless routed through the tunnel.

If upgrading an existing private-CA deployment, add the TLS overlay (or its secret and environment entries) to your
stack/Compose configuration; the CA is no longer automatically mounted by the base files. The bundled standalone
PostgreSQL staging configuration continues to use its generated private CA and must run with TLS enabled.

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
clients when TLS is enabled (or accept private non-TLS clients for an explicitly opted-out deployment). HAProxy must send
only to the current Patroni primary (health check `/primary`, close sessions on demote).

## 3. Create the secrets

In a private directory outside any repository. Generate the state key **once**:

```bash
umask 077; openssl rand -hex 32 > npm_state_key
```

**Copy it to your secret store now, separately from database backups.** Without it the database cannot be read. Never
regenerate it after deployment. Write each other value to a file of the same name, then on a manager:

```bash
for s in npm_runtime_password npm_migrator_password npm_admin_email npm_admin_password npm_state_key; do docker secret create "$s" "$s"; done
```

For a private database CA only, also run `docker secret create npm_database_ca npm_database_ca`.

## 4. Check each node

On `static`, `static0` and `static1`:

```bash
NPM_DB_HOST=writer.example.internal bash preflight.sh npm_database_ca
```

For a publicly trusted certificate, omit the CA filename. For Tailscale-only database transport, run
`NPM_DB_SSL=false NPM_DB_HOST=writer.example.internal bash preflight.sh` (TCP reachability, not authentication).

The stack publishes 80, 443 and 81 in host mode. A node where one of them is taken, for example by an existing Nginx
Proxy Manager or another reverse proxy, leaves its task `Pending`. Do not stop a live proxy to make room. Set the three
port variables to unused ports for staging. HTTP-01 certificates need public port 80 to reach these tasks, so they
cannot be tested on an alternate port unless something forwards to it.

Restrict the management port on every node to the management network. Published Docker ports bypass `ufw`, so use the
`DOCKER-USER` iptables chain or the network firewall. Admin logins use plain HTTP on this port, so reach it through a
trusted TLS ingress or VPN.

## 5. Migrate once

From `docker/ha` on a manager that has run `docker login`. Before running the job, export `NPM_DB_SSL=false`
for Tailscale-only transport, or export `NPM_DB_CA_SECRET=npm_database_ca` for privately signed TLS. Use the same
`NPM_DB_SSL` value for migration and runtime.

```bash
export NPM_DB_HOST=writer.example.internal NPM_IMAGE=REGISTRY/PATH/nginx-proxy-manager-ha@sha256:DIGEST
job=$(bash migrate.sh)
```

```bash
docker service ps --no-trunc "$job"; docker service logs "$job"
```

Wait for `HA schema and bootstrap verified`. A failure prints a code, for example
`ERR_TLS_CERT_ALTNAME_INVALID`, `SELF_SIGNED_CERT_IN_CHAIN`, `28P01` (password) or `42501` (permission). If the pooler
refuses DDL, set `NPM_DB_HOST` and `NPM_MIGRATION_PORT` to reach a direct writer with compatible transport security.

The job also grants `npm_runtime` what it needs, in the same transaction, and fails if it cannot: there is no separate
grant step. Remove the completed job with `docker service rm "$job"`.

For a database or runtime role with other names, export `NPM_DB_NAME` (also set it on the stack) and
`NPM_DB_RUNTIME_USER`.

## Upgrading a running Swarm deployment

Back up the database first. Then on a manager, from `docker/ha` of the release you are upgrading to:

```bash
NPM_IMAGE=REGISTRY/PATH/nginx-proxy-manager-ha@sha256:DIGEST bash upgrade.sh npm_npm
```

It reads the database host, port, name (for example `npm_import`), runtime role, TLS setting, CA secret, state key
secret, networks and placement from the running service, and needs the `npm_migrator_password` secret
(`NPM_MIGRATOR_SECRET` and `NPM_MIGRATOR_USER` override the names). It runs the migration job and **stops without
touching the service if the job fails**. Only then does it replace the tasks one at a time, changing nothing but the
image. Afterwards set `NPM_IMAGE` to the same digest wherever the stack is defined (for example Portainer), or a later
redeploy puts the old image back.

**Upgrading to database schema 5 (ML model management) is not fully rolling.** Releases before it require the exact
schema and migration history they know. From the moment the job commits until a node's task is replaced, that node:

- keeps serving proxied traffic with its last configuration;
- refuses management requests (503);
- **cannot start again** if its container restarts. Do not reboot nodes during the upgrade.

Each node is unreachable while its own task is replaced, about a minute or more; a load balancer that uses
`/health/traffic` sends requests to the others. If the update pauses, fix the cause and run the command again. Do not
roll back to the old image: it cannot start on schema 5. Going back means restoring the backup.

**Database schema 6 (learning statistics)** is additive: coming from schema 5, instances of the previous release keep
working while the tasks are replaced. The [learning levels](../../docs/src/ha/WAF.md#learning-statistics-and-readiness)
need one more database, role and secret and the `stack.tuning.yml` overlay; `upgrade.sh` changes only the image.

**Later releases** can upgrade without this window when their migrations are additive: schema 5 and later accept a newer
schema that raises `schema_version` and `maximum_reader` and leaves `minimum_reader` at a value they satisfy. A migration
that older instances cannot live with must raise `minimum_reader`, and every release that adds an upstream or HA
migration must raise `schema_version`.

## 6. Deploy in Portainer

Add the Nexus registry under **Registries** if it needs authentication. Under **Stacks > Add stack**, paste `stack.yml`,
set the variables from the table above and deploy. Without Portainer:

```bash
docker stack deploy --with-registry-auth -c stack.yml npm
```

If using a private CA, deploy with `-c stack.yml -c stack.tls.yml` instead. In Portainer, merge the overlay's
`npm` environment and secrets entries and top-level `secrets` entry into the pasted stack. For Tailscale use the base
stack and set `NPM_DB_SSL=false` in the stack environment variables.

`docker service ps npm_npm` must show one running task on each of the three nodes. Every node needs about 1.6 GiB of tmpfs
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

- **Rejected edits.** The complete compiled HA candidate is tested before the database commit, not the default
  standalone nginx.conf. The candidate test is limited to 30 seconds; on failure, the transaction rolls back and
  the previous generation continues serving. The UI shows `Operation unavailable`.
- **Write timeouts.** Ordinary configuration changes have a two-minute backend watchdog and a PostgreSQL idle
  transaction timeout of two minutes and 30 seconds. During Certbot execution, the process timeout is ten minutes,
  the backend watchdog is ten minutes and 30 seconds, and the database idle transaction timeout is eleven minutes.
  Choose DNS propagation delays that fit within that budget. If a write stalls, the backend restarts and releases
  the transaction; the last active Nginx generation is retained. Other writers may return unavailable while the
  certificate operation is in progress.
- **Unresolved certificate operation.** A failed or interrupted Certbot run retains a durable ACME reservation,
  not an indefinitely held database transaction lock. Later certificate actions report it. This is deliberate,
  because the CA may have acted. Check the logs and, if needed, the CA and DNS records. Stop the NPM HA tasks and
  confirm no task is still running Certbot before reconciling an abandoned order. As `npm_migrator`, inspect:

  ```sql
  SELECT operation, started_at FROM npm_ha.acme;
  ```

  Only after confirming that the specific reservation is abandoned, use its actual operation UUID in both statements:

  ```sql
  BEGIN;
  DELETE FROM npm_ha.challenge WHERE operation = 'REPLACE_WITH_OPERATION_UUID';
  DELETE FROM npm_ha.acme WHERE operation = 'REPLACE_WITH_OPERATION_UUID';
  COMMIT;
  ```

  The CA may have issued a certificate that is not present in the database. Do not blindly retry the order.
- **Logs** are local to each task, rotated by size and lost when the task is replaced.
- **Backups.** Back up the `public` and `npm_ha` schemas together and keep the state key separately. Restore to a fenced
  writer with the original key, grants, CA (if used) and matching image before starting empty tasks. There is no online key
  rotation. Uploaded ML models are part of the backup.
- **ML model.** Upload and activate it on the Security page. Read the
  [memory needs and limits](../../docs/src/ha/WAF.md#machine-learning-model) before activating: none of it was tested
  with a genuine advanced model or on a Swarm.
- **Rollback.** Roll back to a compatible image digest. To return to standalone, restore the pre-conversion backup
  separately. Never disable HA against the encrypted database.
- **Limits.** Encrypted configuration and certificate files are capped at 32 MiB in total. Editing files inside a task
  is not supported.

## Isolated staging on one host

A first deployment with its own database, no production traffic and no real certificates. Use a throwaway host that can
reach the open-appsec cloud over HTTPS. No image is in a registry, so build it there from a checkout of the commit to
test:

```bash
NEXUS_IMAGE=local/npm-ha bash docker/ha/publish.sh
```

This prints the tag, `local/npm-ha:sha-<commit>`, and pushes nothing. Then, in `docker/ha`, create the secrets (once):

```bash
./init-secrets.sh secrets admin@example.com standalone
```

Write the settings:

```bash
printf '%s\n' "NPM_IMAGE=local/npm-ha:sha-$(git rev-parse HEAD)" NPM_DB_HOST=postgres NPM_DB_PORT=5432 NPM_NODE_NAME=staging-1 LE_STAGING=1 > staging.env
```

Define a short command for this deployment:

```bash
dc() { docker compose --env-file staging.env -p npm-staging -f compose.yml -f compose.standalone.yml "$@"; }
```

Initialise the database and start:

```bash
dc --profile migrate run --rm migrate && dc up -d
```

The UI is on `127.0.0.1:81` and health on `127.0.0.1:8089`. Reach them over SSH, or set `NPM_ADMIN_BIND` and
`NPM_HEALTH_BIND` to a private address. The first login is the address above and the password in
`secrets/npm_admin_password`.

| Secret file in `secrets/` | Purpose |
| --- | --- |
| `npm_state_key` | Encrypts stored configuration. Copy it elsewhere: backups are unreadable without it |
| `npm_admin_email`, `npm_admin_password` | First administrator |
| `npm_migrator_password`, `npm_runtime_password` | Database roles |
| `db_superuser_password` | Bundled database only |
| `db_server_key`, `db_server_cert`, `npm_database_ca` | Database TLS |
| `db_ca_key` | Only to renew the database certificate. Move it offline |

Checklist:

- [ ] Ports 81 and 8089 are not reachable from the internet
- [ ] `/health/traffic`, `waf`, `database`, `replication` and `policy` on port 8089 return 200
- [ ] Enable the firewall on a test host. It shows as active, and `?id=1' UNION SELECT username,password FROM users`
  gets 403
- [ ] Add an exception and watch it go from pending to active, then remove it
- [ ] `dc exec npm /command/s6-svc -d /run/service/appsec`: requests are refused and `/health/traffic` fails. The same
  command with `-u` restores it
- [ ] `dc up -d --force-recreate npm`: everything comes back from the database
- [ ] Request a certificate from the Let's Encrypt staging CA (needs public port 80)
- [ ] With the advanced model: upload and activate it, check that every instance shows its version and the test attack
  still gets 403, then recreate the container and check again
- [ ] `dc stop postgres`: traffic continues and changes are refused. `dc start postgres` recovers
- [ ] Back up the database, restore it into an empty one and start with the same key
- [ ] Watch memory for several days

To back up the bundled staging database:

```bash
dc exec -T postgres pg_dump -U postgres -d npm -Fc > npm.dump
```

To restore it, start only the database of a new, empty deployment that uses the same `secrets` directory:

```bash
dc up -d postgres
```

Once it is healthy, load the dump and start the proxy. Do not run the migration first:

```bash
dc exec -T postgres pg_restore -U postgres -d npm --exit-on-error < npm.dump && dc up -d npm
```

With a different state key the instance stays unhealthy and serves nothing.

## Importing an existing installation

This covers upstream Nginx Proxy Manager and the open-appsec-integrated one. Not needed for staging. The import runs
once, as part of the first migration into an **empty** database, in a single transaction: if anything fails, nothing is
written.

1. Stop the old installation, or at least all its edits and certificate renewals, and keep a full backup of it. It is
   your rollback.
2. Put these, from the same backup, in one private directory on the node that runs the migration:

   | Entry | From the old installation | Needed for |
   | --- | --- | --- |
   | `keys.json` | `/data/keys.json` | always |
   | `nginx/`, `access/`, `custom_ssl/` | `/data/` (those that exist) | hosts, access lists, custom certificates |
   | `letsencrypt/` | `/etc/letsencrypt`, with relative symlinks intact | Let's Encrypt certificates |
   | `database.sqlite` | `/data/database.sqlite` | only for SQLite installations |
   | `local_policy.yaml` | the open-appsec local policy volume | WAF policies |
   | `appsec-storage/` | the `/db` directory of the smartsync-shared-files volume | learning data (not verified) |

3. **SQLite** installations (the default) are converted during the import; columns that only a fork added are left out.
   **PostgreSQL** installations restore their database into the empty `npm` database first, owned by the migrator, with
   no `database.sqlite` in the directory. MySQL and MariaDB are not converted.
4. Run the migration with `NPM_HA_IMPORT` pointing at the directory. On Swarm set `NPM_IMPORT_NODE` and
   `NPM_IMPORT_DIR` for `migrate.sh`. With Compose:

   ```bash
   docker compose --profile migrate run --rm -v /path/to/import:/import:ro -e NPM_HA_IMPORT=/import migrate
   ```

5. Start the instances and check every host, access list and certificate
   before moving traffic.

**WAF after an import.** When `local_policy.yaml` is present it becomes the base policy, every imported proxy host is
protected, and new hosts are protected by default. Hosts whose old rule only detected stay in detect mode; hosts whose
old rule was inactive stay off. For protected hosts, the rule the Security settings generate **replaces** the old
per-host rule, so its own practices and exceptions no longer apply: re-enter exceptions on the host's Security tab and
watch for false positives. Only the `v1beta1` policy format is accepted. Policies kept only in the vendor portal, and
rate-limit rules, are not imported. Without `local_policy.yaml` no host is protected until you enable it.

Review custom Nginx directives and renewal hooks before importing, because they run as code. To roll back, stop the new
instances and start the old installation from its untouched backup; changes made after cutover are not carried back.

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
`./init-secrets.sh secrets admin@example.com`, replace the generated database passwords with the real ones and use the
**same `npm_state_key` on every host**. For a private CA, copy it to `secrets/npm_database_ca` and add
`-f compose.yml -f compose.tls.yml` to each Compose command. For Tailscale-only transport, set `NPM_DB_SSL=false`
(in the shell or Compose `.env` file) and use only `compose.yml`; no CA file is required. Set `NPM_DB_HOST` and
`NPM_NODE_NAME`, then migrate once from one host:

```bash
docker compose --profile migrate run --rm migrate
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

Behind a load balancer that passes TCP through, such as HAProxy or Tailscale, use [PROXY protocol](#proxy-protocol)
instead.

For Cloudflare Tunnel, put the tunnel token in `secrets/tunnel_token`, set `NPM_REAL_IP_HEADER=CF-Connecting-IP` and
`NPM_TRUSTED_PROXIES` to the subnet of the Compose network the connector is on (`docker network inspect`), and
start with `--profile tunnel`. Run the same tunnel on several hosts for replicas. Each connector stops while its own
instance fails traffic health.

## PROXY protocol

Optional, HA mode only. A load balancer passes the TCP connection through, TLS still ends at NPM, and the PROXY
protocol header tells NPM the client address. Ports 80 and 443 keep working as before; extra listeners, by default
**8080** (HTTP) and **8443** (HTTPS), accept only connections that start with the header. Access lists, IP rules, rate
limits, WAF exceptions and events, and access logs use the address from it. No database migration is involved, and
hosts do not need to be saved again.

| Variable | Default | Value |
| --- | --- | --- |
| `NPM_PROXY_PROTOCOL_TRUSTED` | empty (off) | Load balancer addresses, comma separated CIDRs. A `/0` is refused |
| `NPM_PROXY_PROTOCOL_HTTP_PORT` | 8080 | Plain HTTP listener |
| `NPM_PROXY_PROTOCOL_HTTPS_PORT` | 8443 | HTTPS listener |

A connection to these ports from any other address is closed without a response. Forwarding headers sent by clients
on them (`X-Forwarded-For`, `X-Real-IP` and `NPM_REAL_IP_HEADER`) are removed. `NPM_TRUSTED_PROXIES` keeps applying
to 80 and 443 only, so both kinds of load balancer can run side by side while you move over.

Trust the narrowest addresses possible, and also firewall the two ports so that only the load balancers reach them:
a trusted peer chooses the client address. **Trust the address as NPM sees it.** A connection made from the Docker host
itself, or relayed by Docker's userland proxy (for example IPv6 to an IPv4-only network), arrives from a Docker gateway
address. If you have to trust that gateway, anything that can open such a connection is trusted too.

### Enable

Compose, adding `compose.proxy-protocol.yml`:

```bash
NPM_PROXY_PROTOCOL_TRUSTED=10.0.0.5/32,10.0.0.6/32 docker compose -f compose.yml -f compose.proxy-protocol.yml up -d
```

Swarm, adding `stack.proxy-protocol.yml`:

```bash
NPM_PROXY_PROTOCOL_TRUSTED=10.0.0.5/32,10.0.0.6/32 docker stack deploy --with-registry-auth -c stack.yml -c stack.proxy-protocol.yml npm
```

In Portainer, merge the overlay's `environment` and `ports` entries into the pasted stack. Every node replaces its
task, one at a time.

The listeners are refused, and the node does not activate a configuration, if a variable is invalid or a port is
already used by a stream or a custom `listen` directive. The backend log says which. A server block with its own
`real_ip_header` in its advanced configuration cannot be combined with PROXY protocol: Nginx rejects the duplicate.

### HAProxy

```
frontend https
    mode tcp
    bind :443
    default_backend npm_https

frontend http
    mode tcp
    bind :80
    default_backend npm_http

backend npm_https
    mode tcp
    balance source
    option httpchk GET /health/traffic
    option redispatch
    default-server check port 8089 inter 2s fall 2 rise 2 send-proxy-v2
    server static  static:8443
    server static0 static0:8443
    server static1 static1:8443

backend npm_http
    mode tcp
    balance source
    option httpchk GET /health/traffic
    option redispatch
    default-server check port 8089 inter 2s fall 2 rise 2 send-proxy-v2
    server static  static:8080
    server static0 static0:8080
    server static1 static1:8080
```

Health checks go to port 8089 without a PROXY header, so HAProxy must be able to reach that port. Do not add
`ssl` to the `bind` or `server` lines: that would terminate TLS at HAProxy.

### Tailscale

On the node, forward the tailnet port to the listener and keep TLS passing through (do not use
`--tls-terminated-tcp`):

```bash
tailscale serve --bg --tcp=443 --proxy-protocol=2 tcp://127.0.0.1:8443
```

This needs a Tailscale release that has `--proxy-protocol`. NPM then sees the connection coming from a Docker gateway
address, so read the warning above before trusting it. This setup has not been tested.

### Limits

- Nginx accepts PROXY protocol version 1 as well as 2 on these listeners, from trusted addresses only.
- Streams and the management port have no PROXY protocol listeners.
- Server blocks you add yourself in `custom/http.conf` are not copied to the new ports.
- Rate and connection limits are still counted per instance.

### Check

From a machine that is not a load balancer, this must fail without an HTTP status:

```bash
curl -v --haproxy-protocol https://HOST:8443/ --resolve HOST:8443:static
```

Through the load balancer, the host's access log in `/data/logs` must show your own address.
