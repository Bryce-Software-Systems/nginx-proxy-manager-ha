# open-appsec agent with policy and learning state kept in PostgreSQL. Build from the repository root.
ARG AGENT_IMAGE=ghcr.io/openappsec/agent@sha256:e8f2ef2b33a6d96ad22a3289bceb44e5364d25691e82a8d881f682c3f015433a
ARG SMARTSYNC_IMAGE=ghcr.io/openappsec/smartsync@sha256:0ba558677417346d539b3a447552b803c232bfaae9a7f968c999376ede9afb2c
FROM $SMARTSYNC_IMAGE AS smartsync
FROM $AGENT_IMAGE

WORKDIR /app
COPY docker/appsec/package.json docker/appsec/package-lock.json ./
RUN --mount=type=secret,id=build_ca \
	if [ -s /run/secrets/build_ca ]; then export SSL_CERT_FILE=/run/secrets/build_ca NODE_EXTRA_CA_CERTS=/run/secrets/build_ca; fi; \
	apk add --no-cache nodejs \
	&& apk add --no-cache --virtual .build npm \
	&& npm ci --omit=dev --no-audit --no-fund \
	&& apk del .build \
	&& rm -rf /root/.npm

COPY backend/appsec ./appsec
COPY backend/lib/ha.js backend/lib/ha-crypto.js ./lib/
COPY --from=smartsync /go/bin/app /smartsync/app
COPY --from=smartsync /configs /smartsync/configs
COPY docker/appsec/smartsync.yaml /smartsync/configs/bootstrapConfig.yaml
COPY docker/appsec/entrypoint.sh /usr/local/bin/npm-appsec-entrypoint

WORKDIR /
CMD ["/usr/local/bin/npm-appsec-entrypoint"]
