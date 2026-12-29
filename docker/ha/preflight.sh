#!/usr/bin/env bash
# Read-only check. Run on each Swarm node before deploying the stack.
# Usage: NPM_DB_HOST=writer.example.internal bash preflight.sh [database-ca.pem]
set -uo pipefail
: "${NPM_DB_HOST:?Set the PostgreSQL writer DNS name}"
ssl=${NPM_DB_SSL:-true}
ca=${1:-}
tools=(ss docker)
case "$ssl" in
  true) tools+=(openssl);;
  false)
    [[ -z $ca ]] || { echo "A database CA requires TLS" >&2; exit 2; }
    tools+=(timeout)
    ;;
  *) echo "NPM_DB_SSL must be true or false" >&2; exit 2 ;;
esac
for tool in "${tools[@]}"; do
  command -v "$tool" >/dev/null || { echo "$tool is required" >&2; exit 2; }
done
status=0
for port in "${NPM_HTTP_PORT:-80}" "${NPM_HTTPS_PORT:-443}" "${NPM_ADMIN_PUBLISHED_PORT:-81}"; do
  if [[ -n $(ss -Hltn "sport = :$port") ]]; then
    echo "BUSY  port $port"
    status=1
  else
    echo "free  port $port"
  fi
done
docker ps --format 'container {{.Names}} {{.Ports}}' | grep -- '->' || true
if [[ $ssl == true ]]; then
  ca_args=()
  [[ -z $ca ]] || ca_args=(-CAfile "$ca" -no-CApath -no-CAstore)
  check=-verify_hostname
  [[ $NPM_DB_HOST =~ ^[0-9.]+$ || $NPM_DB_HOST == *:* ]] && check=-verify_ip
  endpoint=$NPM_DB_HOST
  [[ $endpoint != *:* ]] || endpoint="[$endpoint]"
  if openssl s_client -starttls postgres -connect "$endpoint:6432" "${ca_args[@]}" \
    -verify_return_error "$check" "$NPM_DB_HOST" </dev/null >/dev/null 2>&1; then
    echo "ok    verified TLS to $NPM_DB_HOST:6432"
  else
    echo "FAIL  verified TLS to $NPM_DB_HOST:6432"
    status=1
  fi
else
  echo "WARN  PostgreSQL TLS disabled; confirm every database hop is protected"
  if timeout 5 bash -c 'exec 3<>"/dev/tcp/$1/6432"' _ "$NPM_DB_HOST" 2>/dev/null; then
    echo "ok    TCP to $NPM_DB_HOST:6432 (authentication not tested)"
  else
    echo "FAIL  TCP to $NPM_DB_HOST:6432"
    status=1
  fi
fi
exit "$status"
