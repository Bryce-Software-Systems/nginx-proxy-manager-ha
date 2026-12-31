#!/bin/bash
# Start the embedded open-appsec standalone agent and its PostgreSQL sidecar. Unlike the upstream entrypoint, the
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

# Agent processes can survive if the previous run was killed outright
if [ -x /usr/sbin/cpnano ]; then
	timeout 20 cpnano --stop >/dev/null 2>&1 || true
fi
for process in /proc/[0-9]*; do
	case "$(tr '\0' ' ' 2>/dev/null <"$process/cmdline")" in
	*cp-nano-* | *'./app '* | *smartsync-tuning/app* | *appsec/agent.js*) [ "${process#/proc/}" = "$$" ] || kill -9 "${process#/proc/}" 2>/dev/null || true ;;
	esac
done

# Every start is a fresh install. State left by a previous run stops the inspection service from being registered,
# which leaves protected hosts refused until the container is replaced.
[ ! -d /etc/cp ] || find /etc/cp -mindepth 1 -delete

# Left in shared memory by a previous agent: Nginx workers must register with this one
# A previous run's record of a loaded policy must not count for this one
rm -f "$status"
rm -f /dev/shm/check-point/cp-nano-attachment-registration* /dev/shm/cp_nano_http_attachment_conf /tmp/npm-appsec-ready
mkdir -p /ext/appsec /etc/cp /run/npm-appsec
chmod 755 /run/npm-appsec

(cd /app && exec node --max-old-space-size=96 appsec/agent.js) &
pids+=($!)
while [ ! -e /tmp/npm-appsec-ready ]; do
	kill -0 "${pids[0]}" 2>/dev/null || stop 1
	sleep 1
done

(cd /smartsync && APPSEC_MODE=standalone SHARED_STORAGE_HOST=127.0.0.3 exec ./app) &
pids+=($!)

# The agent only speaks port 80: Nginx serves 127.0.0.3:80 and hands it to the sidecar
# TUNING_HOST: the agent posts its traffic and threat counters there, to the sidecar
export SHARED_STORAGE_HOST=127.0.0.3 LEARNING_HOST=127.0.0.3 TUNING_HOST=127.0.0.3 autoPolicyLoad=true nginxproxymanager=true
"$installers/install-cp-nano-agent.sh" --install --container_mode --skip_registration --hybrid_mode
# The agent's Redis cache is not installed: it is only used by rate limiting, which the policy validation rejects
"$installers/install-cp-nano-service-http-transaction-handler.sh" --install

# Refuse requests that cannot be inspected
conf=/etc/cp/conf/cp-nano-http-transaction-handler-conf.json
sed -i 's/"Container mode": \[/"Fail Open Mode state": [{"value": false}], "Container mode": [/' "$conf"
grep -q '"Fail Open Mode state"' "$conf" || { log "Unable to set fail-closed mode"; stop 1; }

# The agent gives up on a request after 3 seconds of inspection, and forgets one that is still arriving after a minute.
# Fail-closed then refuses uploads that are only large or slow, in detect mode too: docker push, backups, media. The
# limits are raised, but stay bounded so that a stuck or hostile request cannot hold resources indefinitely: 10 minutes
# of inspection, an hour to arrive, and 1 second (a worker waits that long) for a single step.
# The defaults allow each step 100 to 150 ms (request headers, response headers, a chunk of the response), so an agent
# that was briefly busy or throttled turned an ordinary GET into a 403. Waiting for the agent to acknowledge a step is
# 50 ms times the number of retries, which has to cover the same second.
cat >/etc/cp/conf/settings.json <<'JSON'
{"agentSettings": [
	{"id": "npm-1", "key": "agent.reqProccessingTimeout.nginxModule", "value": "600000"},
	{"id": "npm-2", "key": "agent.resProccessingTimeout.nginxModule", "value": "60000"},
	{"id": "npm-3", "key": "agent.transactionEntryTimeoutMinutes.nginxModule", "value": "60"},
	{"id": "npm-4", "key": "agent.reqBodyThreadTimeout.nginxModule", "value": "1000"},
	{"id": "npm-5", "key": "agent.waitThreadTimeout.nginxModule", "value": "1000"},
	{"id": "npm-6", "key": "agent.reqHeaderThreadTimeout.nginxModule", "value": "1000"},
	{"id": "npm-7", "key": "agent.resHeaderThreadTimeout.nginxModule", "value": "1000"},
	{"id": "npm-8", "key": "agent.resBodyThreadTimeout.nginxModule", "value": "1000"},
	{"id": "npm-9", "key": "agent.minRetriesForVerdict.nginxModule", "value": "20"},
	{"id": "npm-10", "key": "agent.maxRetriesForVerdict.nginxModule", "value": "20"}
]}
JSON

# A model mounted by the operator is used until an administrator chooses one in the interface
model=/advanced-model/open-appsec-advanced-model.tgz
[ ! -f "$model" ] || tar -xzf "$model" -C /etc/cp/conf/waap
# The choice made in the interface, staged by the sidecar from PostgreSQL
(cd /app && exec node --max-old-space-size=64 scripts/appsec-model-boot.js) || { log "Unable to apply the selected ML model"; stop 1; }

# The upstream log forwarder copies events, including matched request contents, to the container log. Events are
# collected from the log files and redacted instead.
/etc/cp/watchdog/cp-nano-watchdog --un-register /etc/cp/HttpTransactionHandler/k8s-log-file-handler.sh >/dev/null

touch /etc/cp/watchdog/wd.startup
"$watchdog" >/dev/null 2>&1 &
pids+=($!)

log "Waiting for the first policy to load"
until [ -f "$status" ] && grep -q '"Last policy update"' "$status" && ! grep -q '"Last policy update": *"None"' "$status"; do
	sleep 2
done
log "Policy loaded. Accepting attachment registrations."
"$installers/install-cp-nano-attachment-registration-manager.sh" --install
"$watchdog" --un-register /etc/cp/HttpTransactionHandler/k8s-log-file-handler.sh >/dev/null 2>&1 || true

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
