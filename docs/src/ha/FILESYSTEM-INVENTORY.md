# Filesystem inventory

Observed paths are inside the production container. Owners and writes describe current code. The final column is proposed. Boot means a directory or input needed for preparation, API initialization or the indicated feature before serving. Sync means replicas need equivalent inputs, never shared writable files. Treat even public chains bundled with private keys as sensitive.

| Path | Owner and write mechanism | Regenerable | Sensitive | Boot | Sync | HA disposition |
| --- | --- | --- | --- | --- | --- | --- |
| /data and /etc/letsencrypt | s6 prepare/20-paths.sh checks existence, 30-ownership.sh changes ownership | Yes, directories only | Yes | Both | No | Create private tmpfs roots. docker/Dockerfile declares VOLUME /data, explicitly override with tmpfs and check mounts |
| /data/database.sqlite or DB_SQLITE_FILE, journal, WAL and SHM | Knex SQLite writes | No | Yes | SQLite | Migrate | Consistent database export to pg |
| NODE_CONFIG_DIR or ./config, NODE_ENV or default.json | Operator JSON read by lib/config.js | From deployment | Yes | If selected | Policy | Reject conflicting settings, supply verified connection secrets |
| /data/keys.json | getKeys and generateKeys create RSA JSON mode 0600 | Replacement invalidates sessions | Yes | API | Yes | Encrypted versioned signing ring in pg |
| /data/nginx/{proxy_host,redirection_host,stream,dead_host}/ID.conf and default_host/site.conf | internal/nginx.js getConfigName, generateConfig and deleteConfig | From models and templates | Yes | Enabled sites | Yes | Immutable per-revision render |
| Same files ending .err | renameConfigAsError on validation failure | Disposable | Yes | No | No | Restricted short-lived diagnostics |
| /data/nginx/default_www/index.html | internal/setting.js writes setting meta.html | From setting | Potential | Default HTML | Yes | Render with matching default host |
| /data/nginx/custom/*.conf and referenced assets | Operator files included by nginx.conf and host templates | No | Yes | If used | Yes | Import approved text and dependencies as encrypted versioned artifacts |
| /data/access/ID | internal/access-list.js rewrites htpasswd via openssl passwd -apr1 | From stored credentials | Yes | Protected hosts | Yes | Store protected verifier once per change and render locally, avoid randomized hash churn |
| /data/custom_ssl/npm-ID/{fullchain,privkey}.pem | internal/certificate.js writeCustomCert writes separately | From complete meta or import | Yes | Custom TLS | Yes | Encrypted paired bundle |
| /etc/letsencrypt/live/npm-ID and archive/npm-ID | Certbot links current cert, chain, fullchain and key to numbered versions | No | Yes | ACME TLS | Yes | Preserve lineage and restore validated relative links in isolated worker, serve pinned bundle |
| /etc/letsencrypt/accounts and renewal/npm-ID.conf | Certbot registration, issuance and renew | No | Yes | Worker | Worker | Encrypted account, registration, directory URL, options and paths |
| /etc/letsencrypt/credentials/credentials-ID | DNS methods write 0600 and unlink, legacy copies possible | From meta if present | Yes | DNS jobs | Worker | Secret reference and just-in-time file |
| /etc/letsencrypt/{cli.ini,renewal-hooks,keys,csr} if present | Operator or Certbot version dependent, inspect during import | Varies | Yes | If referenced | Review | Quarantine hooks and legacy material, import required options only |
| /data/nginx/temp/letsencrypt_ID.conf and /data/letsencrypt-acme-challenge/.well-known/acme-challenge/ | Nginx request helper and Certbot webroot or reachability test | Per order | Temporary proof | HTTP validation | Yes | Permanent constrained route and pg challenge rows |
| /etc/letsencrypt.ini, /opt/certbot/bin and lib | Image defaults and lib/certbot.js plugin installation | From pinned packages | Executable | Worker | Versions | Verified image or isolated plugin environment |
| /tmp/letsencrypt-lib, Certbot locks, OS tempWrite files and /tmp/npm-*.zip | Certbot work, key validation and download | Yes | Yes | Jobs | No | Private bounded scratch, remove on exit and reap after crashes |
| /data/logs including backend.log, letsencrypt.log, host access/error and rotations | logger.js, Certbot and Nginx append, logrotate rotates, internal/log-viewer.js reads | History lost | Yes | Writable paths | Local | Preserve viewer with replica identity, bounded local logs and optional redacted forwarding. Durable audit in pg |
| /etc/nginx/nginx.conf, conf.d, include/resolvers.conf and production.conf | Image and prepare/40-dynamic.sh, 45-admin-port.sh, 50-ipv6.sh derive from resolv.conf and env | Yes | Topology | Yes | Policy | Disposable image copy, normalize node-dependent differences |
| /etc/nginx/conf.d/include/ip_ranges.conf | internal/ip_ranges.js fetch and render | Remote changes | Trust input | If used | Yes | Version last trusted ranges in pg |
| /var/run/s6/container_environment and __FILE targets | prepare/60-secrets.sh reads secret files and writes s6 environment | External | Yes | Required secrets | Yes | Use restricted secret mounts, read arbitrary bytes safely, avoid shell formatting |
| /run/nginx/nginx.pid, /tmp/nginx/body, /var/cache/nginx/proxy_temp, /var/lib/nginx/cache/{public,private} | prepare creates paths, Nginx writes pid, buffers and cache | Yes | Request data | Paths | No | Bounded ephemeral storage with restrictive ownership |
| /var/log/nginx/error.log, /var/lib/logrotate, /tmp/npmuserhome | prepare, runtime tools and rotation state | Yes | Potential | Tool paths | No | Recreate locally with least privilege |

Custom include stems observed are root_top, root, events, http_top, http, stream, server_proxy, server_redirect, server_dead, server_stream, server_stream_tcp and server_stream_udp. Resolve nested includes, auth files, trust stores, static roots and upstream client keys during migration. Block unknown absolute paths until mapped. Arbitrary mounts cannot be inferred from source. Image assets such as /var/www/html/index.html and templates are reproducible unless locally overridden. Browser token storage stays client-side.
