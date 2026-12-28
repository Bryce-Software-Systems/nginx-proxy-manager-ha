#!/bin/bash
# Start the open-appsec standalone agent next to the PostgreSQL sidecar. Unlike the upstream entrypoint, the
# attachment registration service starts only after a policy is loaded, so that Nginx cannot send traffic to an agent
# that would accept everything.
set -eu

log() { echo "[npm-appsec] $*"; }
installers=/nano-service-installers
status=/etc/cp/conf/orchestration_status.json
watchdog=/etc/cp/watchdog/cp-nano-watchdog
pids=()

stop() {
	trap - TERM INT
	[ ! -x /usr/sbin/cpnano ] || timeout 20 cpnano --stop >/dev/null 2>&1 || true
	kill "${pids[@]}" 2>/dev/null || true
	exit "${1:-0}"
}
trap stop TERM INT

# Left in shared memory by a previous agent: Nginx workers must register with this one
rm -f /dev/shm/check-point/cp-nano-attachment-registration* /dev/shm/cp_nano_http_attachment_conf /tmp/npm-appsec-ready

(cd /app && exec node appsec/agent.js) &
pids+=($!)
while [ ! -e /tmp/npm-appsec-ready ]; do
	kill -0 "${pids[0]}" 2>/dev/null || stop 1
	sleep 1
done

(cd /smartsync && APPSEC_MODE=standalone SHARED_STORAGE_HOST=127.0.0.1 exec ./app) &
pids+=($!)

export SHARED_STORAGE_HOST=127.0.0.1 LEARNING_HOST=127.0.0.1 autoPolicyLoad=true nginxproxymanager=true
"$installers/install-cp-nano-agent.sh" --install --container_mode --skip_registration --hybrid_mode
# The agent's Redis cache is not installed: it is only used by rate limiting, which the policy validation rejects
"$installers/install-cp-nano-service-http-transaction-handler.sh" --install

# Refuse requests that cannot be inspected
conf=/etc/cp/conf/cp-nano-http-transaction-handler-conf.json
sed -i 's/"Container mode": \[/"Fail Open Mode state": [{"value": false}], "Container mode": [/' "$conf"
grep -q '"Fail Open Mode state"' "$conf" || { log "Unable to set fail-closed mode"; stop 1; }

model=/advanced-model/open-appsec-advanced-model.tgz
[ ! -f "$model" ] || tar -xzf "$model" -C /etc/cp/conf/waap

touch /etc/cp/watchdog/wd.startup
"$watchdog" >/dev/null 2>&1 &
pids+=($!)

log "Waiting for the first policy to load"
until [ -f "$status" ] && grep -q '"Last policy update"' "$status" && ! grep -q '"Last policy update": *"None"' "$status"; do
	sleep 2
done
log "Policy loaded. Accepting attachment registrations."
"$installers/install-cp-nano-attachment-registration-manager.sh" --install

# Restart the container if the sidecar or smartsync dies. The watchdog restarts agent services itself.
while kill -0 "${pids[0]}" 2>/dev/null && kill -0 "${pids[1]}" 2>/dev/null; do
	if [ -e /tmp/restart_watchdog ] || ! kill -0 "${pids[2]}" 2>/dev/null; then
		rm -f /tmp/restart_watchdog
		kill -9 "${pids[2]}" 2>/dev/null || true
		"$watchdog" >/dev/null 2>&1 &
		pids[2]=$!
	fi
	sleep 5 &
	wait $!
done
log "A required process exited"
stop 1
