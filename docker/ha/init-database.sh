#!/bin/bash
# Roles and database for the standalone example. Runs once, when the database volume is first created.
set -euo pipefail
for role in migrator runtime appsec; do
	psql -v ON_ERROR_STOP=1 -v password="$(cat "/run/secrets/npm_${role}_password")" -v role="npm_$role" --username postgres <<<"CREATE ROLE :\"role\" LOGIN PASSWORD :'password';"
done
psql -v ON_ERROR_STOP=1 --username postgres -c "CREATE DATABASE npm OWNER npm_migrator"
