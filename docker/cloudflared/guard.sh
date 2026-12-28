#!/bin/sh
# Run a Cloudflare Tunnel connector only while its proxy instance can serve traffic. Stopping the connector withdraws
# this replica; other replicas of the same tunnel are not affected.
set -u
: "${HEALTH_URL:?}" "${TUNNEL_TOKEN_FILE:?}"
interval=${CHECK_INTERVAL:-5}
fail_after=${FAIL_AFTER:-3}
recover_after=${RECOVER_AFTER:-3}
good=0
bad=0
pid=

log() { echo "[tunnel-guard] $*"; }
withdraw() {
	[ -n "$pid" ] || return 0
	kill -TERM "$pid" 2>/dev/null
	wait "$pid" 2>/dev/null
	pid=
}
trap 'withdraw; exit 0' TERM INT

while :; do
	if [ -n "$pid" ] && ! kill -0 "$pid" 2>/dev/null; then
		log "cloudflared exited"
		pid=
		good=0
	fi
	if wget -q -T 4 -O /dev/null "$HEALTH_URL" 2>/dev/null; then
		good=$((good + 1))
		bad=0
	else
		bad=$((bad + 1))
		good=0
	fi
	if [ -n "$pid" ] && [ "$bad" -ge "$fail_after" ]; then
		log "Proxy unhealthy. Withdrawing this connector."
		withdraw
	elif [ -z "$pid" ] && [ "$good" -ge "$recover_after" ]; then
		log "Proxy healthy. Starting the connector."
		cloudflared tunnel --no-autoupdate run --token-file "$TUNNEL_TOKEN_FILE" &
		pid=$!
	fi
	sleep "$interval" &
	wait $!
done
