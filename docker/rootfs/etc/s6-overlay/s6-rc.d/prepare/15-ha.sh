# HA uses empty per-task tmpfs. Never overwrite standalone assets.
if [ "${NPM_HA_ENABLED:-false}" = true ]; then
	umask 077
	mkdir -p /data/.ha/initial/letsencrypt /data/.ha/waf
	if [ ! -L /data/.ha/work ]; then
		ln -s /data/.ha/initial /data/.ha/work
	fi
	for item in nginx custom_ssl access keys.json; do
		if [ ! -L "/data/$item" ]; then
			[ ! -e "/data/$item" ] || log_fatal "HA requires empty /data"
			ln -s "/data/.ha/work/$item" "/data/$item"
		fi
	done
	for item in nginx custom_ssl access; do mkdir -p "/data/.ha/work/$item"; done
	if [ ! -L /etc/letsencrypt ]; then
		if [ -d /etc/letsencrypt ]; then
			rmdir /etc/letsencrypt || log_fatal "HA requires unmounted /etc/letsencrypt"
		fi
		ln -s /data/.ha/work/letsencrypt /etc/letsencrypt
	fi
	# Every replica can answer a proof registered by the one issuing Certbot process.
	sed -i 's|root /data/letsencrypt-acme-challenge;|proxy_set_header Host $host; proxy_pass http://127.0.0.1:3000;|' /etc/nginx/conf.d/include/letsencrypt-acme-challenge.conf
	sed -i '/^webroot-path/d' /etc/letsencrypt.ini
	umask 022
fi

if [ "${NPM_HA_ENABLED:-false}" != true ] && [ -n "${NPM_PROXY_PROTOCOL_TRUSTED:-}" ]; then
	echo "WARNING: NPM_PROXY_PROTOCOL_TRUSTED only works with NPM_HA_ENABLED=true. No PROXY protocol listeners." >&2
fi
