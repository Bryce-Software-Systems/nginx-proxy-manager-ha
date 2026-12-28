#!/command/with-contenv bash
# shellcheck shell=bash

# Load the open-appsec attachment module for every nginx invocation. Inspection stays off except where the generated
# configuration switches it on.
set -e

if [ "${NPM_HA_ENABLED:-false}" = true ] && [ "${NPM_APPSEC:-true}" = true ]; then
	log_info 'open-appsec attachment ...'
	mkdir -p /etc/nginx/modules
	echo 'load_module /usr/lib/nginx/modules/libngx_module.so;' >/etc/nginx/modules/appsec.conf
fi
