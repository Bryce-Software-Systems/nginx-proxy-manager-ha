#!/usr/bin/env bash
# Run from a Swarm manager. This is a one-shot job, separate from the runtime stack.
set -euo pipefail
: "${NPM_DB_HOST:?Set the PostgreSQL writer DNS name}"
inputs=()
ssl=${NPM_DB_SSL:-true}
case "$ssl" in
  true)
    if [[ -n ${NPM_DB_CA_SECRET:-} ]]; then
      inputs+=(--secret "source=$NPM_DB_CA_SECRET,target=npm_database_ca"
        -e DB_POSTGRES_SSL_CA__FILE=/run/secrets/npm_database_ca)
    fi
    ;;
  false)
    [[ -z ${NPM_DB_CA_SECRET:-} ]] || { echo "A database CA requires TLS" >&2; exit 2; }
    ;;
  *) echo "NPM_DB_SSL must be true or false" >&2; exit 2 ;;
esac
if [[ -n ${NPM_IMPORT_DIR:-} ]]; then
  : "${NPM_IMPORT_NODE:?Set the node hostname for the one-time import}"
  [[ $NPM_IMPORT_DIR == /* && $NPM_IMPORT_DIR != *,* ]] || exit 2
  inputs+=(--constraint "node.hostname==$NPM_IMPORT_NODE" --mount "type=bind,src=$NPM_IMPORT_DIR,dst=/import,readonly" -e NPM_HA_IMPORT=/import)
fi
docker service create "${inputs[@]}" --name "npm-migrate-$(date +%s)" \
  --restart-condition none --no-resolve-image --with-registry-auth --detach \
  --entrypoint node --workdir /app --mount type=tmpfs,destination=/data \
  --secret npm_state_key --secret npm_migrator_password \
  --secret npm_admin_email --secret npm_admin_password \
  -e NPM_HA_ENABLED=true -e NPM_HA_KEY__FILE=/run/secrets/npm_state_key \
  -e DB_POSTGRES_HOST="$NPM_DB_HOST" -e DB_POSTGRES_PORT="${NPM_MIGRATION_PORT:-6432}" \
  -e DB_POSTGRES_NAME="${NPM_DB_NAME:-npm}" -e DB_POSTGRES_USER=npm_migrator \
  -e DB_POSTGRES_PASSWORD__FILE=/run/secrets/npm_migrator_password \
  -e DB_POSTGRES_SSL="$ssl" \
  -e NPM_DB_RUNTIME_USER="${NPM_DB_RUNTIME_USER:-npm_runtime}" \
  -e INITIAL_ADMIN_EMAIL__FILE=/run/secrets/npm_admin_email \
  -e INITIAL_ADMIN_PASSWORD__FILE=/run/secrets/npm_admin_password \
  "${NPM_IMAGE:-npm-ha:dev}" scripts/ha-migrate.js
