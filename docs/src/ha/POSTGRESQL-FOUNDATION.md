# PostgreSQL-backed HA development build

Use the [Swarm installation guide](https://github.com/Bryce-Software-Systems/nginx-proxy-manager-ha/tree/feature/phase-1-postgresql-foundation/docker/ha) and the matching image from this checkout. HA is opt-in with `NPM_HA_ENABLED=true`. Standalone retains upstream storage and startup.

The one-shot release job runs the upstream and HA migrations, encrypted state initialization and administrator bootstrap under a PostgreSQL transaction lock. Use a separate runtime account with the grants in `docker/ha/runtime.sql`. Verify the writer DNS name and CA on port 6432. Never use the migrator as a runtime login.

Each replica reads the encrypted snapshot into tmpfs, checks the signing keys, and runs `nginx -t` before starting Nginx. The management API serializes mutations on the writer. A validated file change and its database updates commit together. Other replicas poll every two seconds. They switch a symlink to a complete generation and signal a graceful reload. Existing proxy workers can keep serving while management returns 503. A cold task needs the writer.

The application uses AES-256-GCM with a fresh nonce and a cluster-specific key derived from the external secret. Back up the entire database and escrow that secret separately. Treat database backups as confidential even with field encryption. OpenBao can supply the key to the operator provisioning Docker secrets.

Certbot work leaves a durable reservation if the result is uncertain. Inspect the CA and fence the worker before operator recovery. Real ACME, failover and Swarm behavior need staging validation. The [checklist](./ROADMAP.md) distinguishes delivered behavior from these exercises.
