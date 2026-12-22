# Phase 0 source audit

## Evidence and recommendation

Use upstream develop **04832b3f30fecdcf1d866deab894a8c0936831b7**, identical to the fork's develop at inspection. Pin this SHA for reproducibility. It includes the recent DNS provider and custom certificate subject merges and host field validation (66ab4b24). Review subsequent security fixes before release. The file .version alone cannot identify the tree. Upstream stable **v2.17.1** (89c43f564422a78bd0732046b636cbcd5e566b03) already selects pg in backend/lib/config.js, declares pg in backend/package.json and uses JSONB in backend/internal/access-list.js. PostgreSQL is implemented in stable. Exhaustive compatibility, especially with version 15 and transaction pooling, remains unverified. See [database analysis](./DATABASE-DESIGN.md).

These findings come from static inspection. Paths below start at backend/ unless stated otherwise. Upstream issue #2330 discusses HA. No corresponding open fork PR was visible. This audit makes no claim about installations with external scripts or modified base images.

## Write path and cold start

- routes/nginx/proxy_hosts.js dispatches to internal/proxy-host.js. create and update persist through Objection, then configure enabled hosts. Disable and delete remove files and reload. Enable renders again. Follow internal/redirection-host.js, dead-host.js and stream.js for sibling paths. internal/access-list.js also regenerates location consumers. internal/setting.js writes default HTML and configures the catch-all.
- internal/nginx.js configure first tests the current tree, removes old output, then calls generateConfig. loadRenderRelations and renderLocations supply template input. templates/{proxy_host,redirection_host,dead_host,stream,default}.conf and partials including _location, _access and _certificates use Liquid. lib/nginx-values.js protects structured inputs. Preserve the render-time checks.
- Unsafe values can mark the host offline. A failed second test patches meta.nginx_online and nginx_err and moves failed output aside via renameConfigAsError. deleteConfig and bulk helpers mutate live paths. reload tests again before sending nginx -s reload. Neither a transaction covering SQL and disk nor a cluster lock protects the sequence. Even success records only one replica's result. Concurrent meta patches risk losing changes.
- index.js appStart runs migrateUp, setup, schema compilation and optional range fetch before timers and API listen on 3000. Startup errors retry after one second. setup.js initializes user, settings, plugins and log rotation. scripts/regenerate-config manually iterates four host classes. It uses configure and omits full key, ACL, default and lineage restoration. The normal boot chain has no complete rebuild. In docker/rootfs/etc/s6-overlay/s6-rc.d both nginx and backend depend on prepare, so Nginx can start independently.

## Work ownership

| Observed work | Proposed execution |
| --- | --- |
| migrate.js and setupDefaultUser / setupDefaultSettings read then initialize | Single coordinated migrator, transactional bootstrap with unique constraints including first interactive setup |
| setupCertbotPlugins and lib/certbot.js installPlugins | Local verified installation from pinned artifacts before jobs, serialize local changes |
| internal/certificate.js initTimer starts immediately and hourly, intervalProcessing and sequential renewals protect one process | All may discover due jobs, deduplicate in SQL and elect one leased executor per conflicting resource |
| internal/ip_ranges.js fetch at startup and every six hours unless disabled, local interval_processing guard | One leased fetcher validates CloudFront and Cloudflare ranges and commits versioned trust input, all render it |
| setupLogrotation runs now and every two days | Each instance rotates its own logs |
| lib/express/rate-limit.js cleans process memory every two minutes | Keep local cleanup, add shared transactionally incremented login limits and leased expiry cleanup |
| index.js retry and SIGTERM, certificate validation watchdogs and route timeouts | Per process with backoff, cancellation and drain. The empty five-second timeout in certificate creation provides no barrier |

No separate queue daemon appears in this startup chain. See [authentication](./SECURITY.md), [disk inventory](./FILESYSTEM-INVENTORY.md), [Certbot](./CERTIFICATE-MANAGEMENT.md) and [CI](./UPSTREAM-SYNC.md).
