#!/command/with-contenv bash
# shellcheck shell=bash

# open-appsec: load the attachment module for every nginx invocation, and exempt the private management interface,
# whose requests legitimately carry configuration that looks like an attack.
set -e

if [ "${NPM_HA_ENABLED:-false}" = true ] && [ "${NPM_APPSEC:-false}" = true ]; then
	log_info 'open-appsec attachment ...'
	mkdir -p /etc/nginx/modules
	echo 'load_module /usr/lib/nginx/modules/libngx_module.so;' >/etc/nginx/modules/appsec.conf
	PRODFILE="/etc/nginx/conf.d/production.conf"
	if ! grep -q 'cp-nano-nginx-attachment off;' "$PRODFILE"; then
		sed -i 's/^server {$/server {\n\tcp-nano-nginx-attachment off;/' "$PRODFILE"
	fi
	grep -q 'cp-nano-nginx-attachment off;' "$PRODFILE" || log_fatal "Unable to configure the management server"
fi
