#!/usr/bin/env bash
# Throwaway PostgreSQL, PgBouncer, backend and NPM-HA on a network of their own. Publishes no port, pushes no image.
set -euo pipefail
p=npmlive-${GITHUB_RUN_ID:?}-${GITHUB_RUN_ATTEMPT:-1}
export NEXUS_IMAGE=localtest/$p
image=$NEXUS_IMAGE:sha-$(git rev-parse HEAD)
work=$(mktemp -d)
cleanup() {
	kill "${sampler:-}" 2>/dev/null || true
	docker rm -f "$p-npm" "$p-pg" "$p-pgb" "$p-backend" "$p-driver" >/dev/null 2>&1 || true
	docker network rm "$p" >/dev/null 2>&1 || true
	docker image rm "$image" "$p-pgbouncer" >/dev/null 2>&1 || true
	rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# The first run was cancelled before it could clean up: remove exactly what it created, if it ran on this host
old=npmlive-52872505004-1
for name in "$old-npm" "$old-pg" "$old-pgb" "$old-backend" "$old-driver"; do
	docker rm -f "$name" >/dev/null 2>&1 && echo "Removed leftover $name" || true
done
docker network rm "$old" >/dev/null 2>&1 && echo "Removed leftover network $old" || true
docker image rm "localtest/$old:sha-ad9d7121405c8710842adc7edd50da89461ef1e9" "$old-pgbouncer" >/dev/null 2>&1 || true
echo "Runner: $(hostname)"
secret() { openssl rand -hex 24; }
su=$(secret) mig=$(secret) run=$(secret) tune=$(secret) key=$(openssl rand -hex 32) admin=$(secret)

echo "::group::Build"
bash docker/ha/publish.sh
cat >"$work/Dockerfile" <<'D'
FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends pgbouncer
COPY pgbouncer.ini users.txt /etc/pgbouncer/
RUN chmod 644 /etc/pgbouncer/pgbouncer.ini /etc/pgbouncer/users.txt
USER postgres
ENTRYPOINT ["/usr/sbin/pgbouncer", "/etc/pgbouncer/pgbouncer.ini"]
D
cat >"$work/pgbouncer.ini" <<'D'
[databases]
npm = host=pg port=5432 pool_mode=transaction
npm_appsec = host=pg port=5432 pool_mode=session
[pgbouncer]
listen_addr = 0.0.0.0
listen_port = 6432
auth_type = scram-sha-256
auth_file = /etc/pgbouncer/users.txt
default_pool_size = 20
max_client_conn = 200
ignore_startup_parameters = extra_float_digits
D
printf '"npm_migrator" "%s"\n"npm_runtime" "%s"\n"npm_tuning" "%s"\n' "$mig" "$run" "$tune" >"$work/users.txt"
docker build -q -t "$p-pgbouncer" "$work"
echo "::endgroup::"

docker network create "$p" >/dev/null
subnet=$(docker network inspect "$p" -f '{{(index .IPAM.Config 0).Subnet}}')
docker run -d --name "$p-pg" --network "$p" --network-alias pg -e POSTGRES_PASSWORD="$su" postgres:17 >/dev/null
for _ in $(seq 60); do docker exec "$p-pg" pg_isready -q -h 127.0.0.1 && break; sleep 2; done
docker exec -i "$p-pg" psql -U postgres -q -v ON_ERROR_STOP=1 <<SQL
CREATE ROLE npm_migrator LOGIN PASSWORD '$mig';
CREATE ROLE npm_runtime LOGIN PASSWORD '$run';
CREATE ROLE npm_tuning LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD '$tune';
CREATE DATABASE npm OWNER npm_migrator;
CREATE DATABASE npm_appsec OWNER npm_tuning;
REVOKE CONNECT ON DATABASE npm FROM PUBLIC;
GRANT CONNECT ON DATABASE npm TO npm_runtime;
REVOKE CONNECT ON DATABASE npm_appsec FROM PUBLIC;
SQL
docker run -d --name "$p-pgb" --network "$p" --network-alias pgb "$p-pgbouncer" >/dev/null
docker run -d --name "$p-backend" --network "$p" --entrypoint node "$image" \
	-e 'require("http").createServer((q,r)=>{q.resume();q.on("end",()=>r.end("backend-ok"))}).listen(3000)' >/dev/null
backend=$(docker inspect "$p-backend" -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}')

common=(-e NPM_HA_ENABLED=true -e NPM_HA_KEY="$key" -e DB_POSTGRES_HOST=pgb -e DB_POSTGRES_PORT=6432
	-e DB_POSTGRES_NAME=npm -e DB_POSTGRES_SSL=false -e DISABLE_IPV6=true -e LE_STAGING=1)
docker run --rm --network "$p" --tmpfs /data "${common[@]}" -e DB_POSTGRES_USER=npm_migrator \
	-e DB_POSTGRES_PASSWORD="$mig" -e NPM_DB_RUNTIME_USER=npm_runtime -e INITIAL_ADMIN_EMAIL=admin@example.com \
	-e INITIAL_ADMIN_PASSWORD="$admin" --entrypoint node --workdir /app "$image" scripts/ha-migrate.js | tail -1
docker run -d --name "$p-npm" --network "$p" --network-alias npm --memory 6g --cpus 4 "${common[@]}" \
	-e NODE_ENV=production -e NPM_APPSEC=true -e NPM_NODE_NAME=live-test -e PUID=1000 -e PGID=1000 \
	-e NPM_TRUSTED_PROXIES="$subnet" -e NPM_REAL_IP_HEADER=X-Forwarded-For \
	-e DB_POSTGRES_USER=npm_runtime -e DB_POSTGRES_PASSWORD="$run" \
	-e NPM_APPSEC_TUNING_DB=npm_appsec -e NPM_APPSEC_TUNING_USER=npm_tuning -e NPM_APPSEC_TUNING_PASSWORD="$tune" \
	--tmpfs /data:size=512m --tmpfs /data/logs:size=256m --tmpfs /etc/cp:exec,size=384m \
	--tmpfs /var/log/nano_agent:size=128m --tmpfs /ext/appsec:size=4m --shm-size 256m "$image" >/dev/null

# Which addresses the tuning service (uid 65534) listens on whenever it runs
(while :; do
	docker exec "$p-npm" sh -c 'cat /proc/net/tcp /proc/net/tcp6 2>/dev/null' 2>/dev/null |
		awk '$4 == "0A" && $8 == 65534 { split($2, a, ":"); print a[1] }' >>"$work/bound" || true
	sleep 0.5
done) &
sampler=$!

result=0
docker run --rm -i --name "$p-driver" --network "$p" -e ADMIN="$admin" -e BACKEND="$backend" -e PGPASSWORD="$su" \
	--workdir /app --entrypoint node "$image" - <.github/live-test/driver.js || result=$?

echo "Tuning service listen addresses (hex, /proc/net): $(sort -u "$work/bound" 2>/dev/null | tr '\n' ' ')"
echo "Sidecar log:"
docker logs "$p-npm" 2>&1 | grep '\[npm-appsec\]' | tail -30 || true
docker exec "$p-npm" grep -E '"(Registration status|Last policy update|Last update status)"' \
	/etc/cp/conf/orchestration_status.json || true
exit "$result"
