#!/usr/bin/env bash
# Checks that the fork's guarantees survived a merge, then runs the local regression suites.
#   verify.sh                 guards, backend tests, lint and schema
#   verify.sh --guards        guards only
#   verify.sh --integration   also the Docker based HA suites in scripts/ci
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

status=0
node scripts/upstream/guards.mjs || status=1
[[ ${1:-} == --guards ]] && exit "$status"

(cd backend && yarn install --frozen-lockfile --silent && yarn -s test && yarn -s lint --diagnostic-level=error &&
	yarn -s validate-schema) || status=1
# shellcheck source=baseline
. scripts/upstream/baseline
if ! git diff --quiet "$UPSTREAM_COMMIT"^1 "$UPSTREAM_COMMIT" -- frontend 2>/dev/null; then
	(cd frontend && yarn install --frozen-lockfile --silent && yarn locale-compile && yarn test --run && yarn build) ||
		status=1
fi
if [[ ${1:-} == --integration ]]; then
	for suite in ha-foundation ha-recovery ha-standalone; do
		"scripts/ci/$suite" || status=1
	done
fi
((status == 0)) && echo "All checks passed" || echo "CHECKS FAILED" >&2
exit "$status"
