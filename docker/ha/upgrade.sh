#!/usr/bin/env bash
# Upgrade a running Swarm service to NPM_IMAGE: migrate the database (which also grants the runtime role), and only if
# that succeeds, replace the tasks one at a time. Run on a manager:
#
#   NPM_IMAGE=registry/path@sha256:... bash upgrade.sh [service]      (default: npm_npm)
#
# The database, its TLS settings, the secrets and the networks are read from the running service. Only its image
# changes: ports, environment and everything else stay as they are.
set -euo pipefail
: "${NPM_IMAGE:?Set the image to upgrade to}"
service=${1:-npm_npm}
timeout=${NPM_MIGRATION_TIMEOUT:-600}
die() { echo "$*" >&2; exit 1; }
inspect() { docker service inspect "$service" --format "$1"; }

inspect '{{.ID}}' >/dev/null || die "Service $service not found. Pass its name as the first argument."
env=$(inspect '{{range .Spec.TaskTemplate.ContainerSpec.Env}}{{println .}}{{end}}')
setting() { sed -n "s/^$1=//p" <<<"$env" | tail -1; }
host=$(setting DB_POSTGRES_HOST)
name=$(setting DB_POSTGRES_NAME)
runtime=$(setting DB_POSTGRES_USER)
ssl=$(setting DB_POSTGRES_SSL)
[[ -n $host && -n $name && -n $runtime ]] || die "$service is not a database-backed NPM service"

# Secret names as they are in this installation, by the file name the containers see
secrets=$(inspect '{{range .Spec.TaskTemplate.ContainerSpec.Secrets}}{{.File.Name}} {{println .SecretName}}{{end}}')
secret() { awk -v target="$1" '$1 == target { print $2 }' <<<"$secrets"; }
key=$(secret npm_state_key)
[[ -n $key ]] || die "$service has no npm_state_key secret"
migrator=${NPM_MIGRATOR_SECRET:-npm_migrator_password}
docker secret inspect "$migrator" >/dev/null 2>&1 || die "Secret $migrator not found. Set NPM_MIGRATOR_SECRET."

job=npm-upgrade-$(date +%s)
args=(--name "$job" --detach --restart-condition none --no-resolve-image --with-registry-auth
  --entrypoint node --workdir /app --mount type=tmpfs,destination=/data
  --secret "source=$key,target=npm_state_key" --secret "source=$migrator,target=npm_migrator_password"
  -e NPM_HA_ENABLED=true -e NPM_HA_KEY__FILE=/run/secrets/npm_state_key
  -e DB_POSTGRES_HOST="$host" -e DB_POSTGRES_PORT="${NPM_MIGRATION_PORT:-$(setting DB_POSTGRES_PORT)}"
  -e DB_POSTGRES_NAME="$name" -e DB_POSTGRES_SSL="${ssl:-true}"
  -e DB_POSTGRES_USER="${NPM_MIGRATOR_USER:-npm_migrator}"
  -e DB_POSTGRES_PASSWORD__FILE=/run/secrets/npm_migrator_password
  -e NPM_DB_RUNTIME_USER="$runtime")
ca=$(secret npm_database_ca)
if [[ -n $ca ]]; then
  args+=(--secret "source=$ca,target=npm_database_ca" -e DB_POSTGRES_SSL_CA__FILE=/run/secrets/npm_database_ca)
fi
# The job has to reach the database the same way the service does, from the same nodes
while read -r network; do
  [[ -z $network ]] || args+=(--network "$network")
done <<<"$(inspect '{{range .Spec.TaskTemplate.Networks}}{{println .Target}}{{end}}')"
while read -r constraint; do
  [[ -z $constraint ]] || args+=(--constraint "$constraint")
done <<<"$(inspect '{{with .Spec.TaskTemplate.Placement}}{{range .Constraints}}{{println .}}{{end}}{{end}}')"
while read -r ip hostname; do
  [[ -z $hostname ]] || args+=(--host "$hostname:$ip")
done <<<"$(inspect '{{range .Spec.TaskTemplate.ContainerSpec.Hosts}}{{println .}}{{end}}')"

echo "Migrating database $name on $host. Nothing is replaced unless this succeeds."
docker service create "${args[@]}" "$NPM_IMAGE" scripts/ha-migrate.js >/dev/null
trap 'docker service rm "$job" >/dev/null 2>&1 || true' EXIT
state=
for ((waited = 0; waited < timeout; waited += 3)); do
  state=$(docker service ps "$job" --no-trunc --format '{{.CurrentState}}' | head -1)
  case $state in Complete* | Failed* | Rejected*) break ;; esac
  sleep 3
done
docker service logs --raw "$job" 2>&1 | tail -20 || true
[[ $state == Complete* ]] || die "Migration did not succeed (${state:-no task}). $service was not changed."

echo "Updating $service, one task at a time."
# Never roll back by itself: an older image may be unable to use the migrated database
previous=$(inspect '{{with .Spec.UpdateConfig}}{{.FailureAction}}{{end}}')
docker service update --image "$NPM_IMAGE" --with-registry-auth --update-parallelism 1 --update-order stop-first \
  --update-failure-action pause "$service"
status=$(inspect '{{with .UpdateStatus}}{{.State}}{{end}}')
[[ $status == completed || -z $status ]] ||
  die "Update is $status. Do not roll back to the old image. See: docker service ps --no-trunc $service"
[[ -z $previous || $previous == pause ]] ||
  docker service update --detach --update-failure-action "$previous" "$service" >/dev/null
echo "Upgraded $service."
