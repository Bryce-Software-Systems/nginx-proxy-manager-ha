# Configuration synchronization proposal

## Delivery options

| Approach | Benefit | Failure mode |
| --- | --- | --- |
| LISTEN/NOTIFY alone | Low idle latency | A disconnected session misses events. LISTEN cannot follow transaction pooling |
| Poll committed head | Simple, durable, works through PgBouncer | Adds read traffic and one interval of delay |
| Hybrid | Hints reduce latency with polling as repair | Additional direct or session-pooled connection and reconnect logic |

Require polling every second with bounded jitter (maximum 1.25 seconds). With three replicas expect roughly three head reads per second at idle. Optionally issue transactional pg_notify with revision only and use a dedicated listener. Subscribe before reading head and reread after reconnect. Ignore duplicates and old hints. No listener, session locks or session variables required on transaction-pooled traffic.

## State machine

1. GET supplies ETag. Require If-Match on edit/delete in HA, reject missing with 428 and stale with 412. Return 409 for conflicting claims. Update React request wrappers and conflict feedback minimally. Preserve standalone API. Enforce constraints across transactions including shared ACLs, locations and certificate references. Recheck dependency versions. Never silently replay stale user input.
2. Snapshot all enabled objects with deterministic ordering and explicit deletions by omission. Load one immutable revision in a consistent read. Use [database ordering](./DATABASE-DESIGN.md). One local worker coalesces hints, detects stale epochs and compares manifest plus renderer version and actual local files. Repair drift even at equal head. A missing history range triggers full reconstruction.
3. Extract pure rendering from internal/nginx.js generateConfig, renderLocations and loadRenderRelations. Supply preloaded relations, explicit output root and the existing Liquid templates. Keep fail-closed ACL checks. Do not invoke configure or bulk deletion on live paths. Generate a complete empty-to-full directory with secrets, custom files and default HTML. Pin every absolute include, auth and certificate path to that generation. A prefix override alone cannot redirect absolute paths.
4. Test the exact candidate main config with nginx -t -c using the same modules, identity and permissions. Record sanitized failure and retain previous pointer. Check desired head again. A connected validator can mark the candidate eligible using compare-and-set. A superseded candidate cannot advance the pointer. Require an initial successful serving probe before recording durable approval.
5. Locally lock activation. Atomically rename a temporary symlink over the stable main config link on one filesystem. Start Nginx using that stable path or gracefully signal the existing master. Verify a new worker via a private revision endpoint, fresh HTTP route and SNI fingerprint probes. A successful signal alone proves nothing. On failure restore the prior pointer and reload, drain if recovery cannot be proved. Keep previous files until old workers and long-lived streams drain.
6. Report only after proof. On restart recheck the head before ingress admission. If the head is rejected, preserve the previous approved snapshot for recovery and keep new replicas out until repaired. Running nodes flag divergence. Roll back desired state by committing a new revision referencing known-good inputs. Revalidate on every node.

Measure commit to last healthy serving probe. Budget 1.25 seconds for discovery, 2.5 for rendering and test and 1.25 for activation. Target p99 within five seconds under [defined load](./TEST-PLAN.md). Measure full rebuild cost before adding incremental rendering. Different local validation outcomes require alerts and withdrawal of a replica that fails a cluster-approved security update.
