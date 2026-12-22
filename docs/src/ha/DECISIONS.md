# Decisions awaiting review

> Phase 1 status and operating instructions are in the [PostgreSQL foundation](./POSTGRESQL-FOUNDATION.md). The original plan below includes future work.

These are proposals. No design choice authorizes implementation or deployment.

| Question | Recommendation and trade-off | Owner decision or evidence needed |
| --- | --- | --- |
| Fork baseline | Pin audited develop SHA from [audit](./ARCHITECTURE-AUDIT.md) for current fixes. Stable reduces change but omits later merges | Confirm baseline and support window |
| Authority | PostgreSQL plus external root keys allows blank replacement. Shared volumes violate requirements and a second database complicates recovery | Approve backup, key escrow and retention policy |
| Coordination | Transactional versions and fenced leases work through transaction pooling. A permanent leader simplifies ordering but restricts recovery | Confirm writer fencing, synchronous durability, direct migration access and recovery objectives |
| Propagation | Poll first, optional hints. Full snapshots simplify deletion and repair at a storage and render cost | Approve benchmark load, five-second percentile target and maximum snapshot size |
| Bad revisions | Keep last working traffic and block cold admission until repair. This trades capacity for consistent startup | Set stale ACL withdrawal and emergency isolation policy |
| Concurrent edits | HA preconditions require small UI and API client changes. Last-writer-wins loses updates | Approve mandatory preconditions and status API |
| ACME | Retain Certbot where hooks permit, quarantine unknown orders. A native ACME client improves control at higher maintenance cost | Prove durable order recovery, choose fallback, approve provider test coverage |
| Secrets | Local authenticated envelope encryption by default, optional Transit. Managed custody adds availability requirements | Approve key source, rotation schedule and legacy session handling |
| Operations | External readiness controller avoids binding core to Tailscale. Local logs avoid a large SQL write load | Verify service withdrawal API, log viewer expectations and alert thresholds |
| CI | Protected post-merge internal jobs separate public code from release secrets | Confirm organizational policy, group restrictions and Nexus and signing conventions before enabling anything |

Proceed next only with the [phase 1 gates](./ROADMAP.md) after approval. See the [system overview](./ARCHITECTURE.md).
