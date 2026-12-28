#!/bin/sh
# The open-appsec watchdog and installers call `ps -eo pid,cmd`. This image has no procps, so answer with the
# busybox ps of the agent image, which calls that column `args`.
n=$#
while [ "$n" -gt 0 ]; do
	arg=$1
	shift
	case "$arg" in
	pid,cmd | pid,cmd,args | cmd) arg=$(printf '%s' "$arg" | sed 's/cmd/args/') ;;
	esac
	set -- "$@" "$arg"
	n=$((n - 1))
done
exec /opt/openappsec/busybox ps "$@"
