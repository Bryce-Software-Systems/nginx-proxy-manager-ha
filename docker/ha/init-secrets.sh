#!/usr/bin/env bash
# Generate secrets for one deployment into a new directory. Existing files are never overwritten.
# Usage: init-secrets.sh DIRECTORY ADMIN_EMAIL [standalone]
# With "standalone" it also creates a private CA and a certificate for the bundled database.
set -euo pipefail
dir=${1:?Target directory}
email=${2:?Initial administrator email}
umask 077
mkdir -p "$dir"
chmod 700 "$dir"
# The files are read by unprivileged users inside containers. The directory keeps them private on the host.
new() { [[ -e $dir/$1 ]] || { cat >"$dir/$1" && chmod 444 "$dir/$1"; }; }
openssl rand -hex 32 | new npm_state_key
for name in npm_runtime_password npm_appsec_password npm_migrator_password npm_admin_password; do
	openssl rand -hex 24 | new "$name"
done
echo "$email" | new npm_admin_email
if [[ ${3:-} == standalone ]]; then
	openssl rand -hex 24 | new db_superuser_password
	if [[ ! -e $dir/npm_database_ca ]]; then
		work=$(mktemp -d)
		openssl req -x509 -newkey rsa:3072 -nodes -days 3650 -subj "/CN=npm database CA" \
			-addext basicConstraints=critical,CA:TRUE -keyout "$work/ca.key" -out "$work/ca.crt" 2>/dev/null
		openssl req -newkey rsa:3072 -nodes -subj "/CN=postgres" -keyout "$work/server.key" -out "$work/server.csr" 2>/dev/null
		openssl x509 -req -in "$work/server.csr" -CA "$work/ca.crt" -CAkey "$work/ca.key" -CAcreateserial -days 825 \
			-extfile <(echo subjectAltName=DNS:postgres) -out "$work/server.crt" 2>/dev/null
		new npm_database_ca <"$work/ca.crt"
		new db_server_key <"$work/server.key"
		new db_server_cert <"$work/server.crt"
		# The CA key is kept so the database certificate can be renewed. Move it offline.
		new db_ca_key <"$work/ca.key"
		rm -r "$work"
	fi
fi
echo "Secrets are in $dir. Copy npm_state_key to your secret store now: backups cannot be read without it."
