#!/usr/bin/env bash
# Read-only check. Run on each Swarm node before deploying the stack.
# Usage: NPM_DB_HOST=writer.example.internal bash preflight.sh database-ca.pem
set -uo pipefail
: "${NPM_DB_HOST:?Set the PostgreSQL writer DNS name}"
ca=${1:?Pass the database CA file}
for tool in ss openssl; do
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
check=-verify_hostname
[[ $NPM_DB_HOST =~ ^[0-9.]+$ ]] && check=-verify_ip
if openssl s_client -starttls postgres -connect "$NPM_DB_HOST:6432" -CAfile "$ca" -no-CApath -no-CAstore \
  -verify_return_error "$check" "$NPM_DB_HOST" </dev/null >/dev/null 2>&1; then
  echo "ok    verified TLS to $NPM_DB_HOST:6432"
else
  echo "FAIL  verified TLS to $NPM_DB_HOST:6432"
  status=1
fi
exit "$status"
