# This is a Dockerfile intended to be built using `docker buildx`
# for multi-arch support. Building with `docker build` may have unexpected results.

# This file assumes that the frontend has been built using ./scripts/frontend-build

ARG BASE_IMAGE=nginxproxymanager/nginx-full:certbot-node
FROM nginxproxymanager/testca AS testca
# Official open-appsec 1.1.38 agent, learning synchronisation and tuning services, pinned by digest
FROM ghcr.io/openappsec/agent@sha256:e8f2ef2b33a6d96ad22a3289bceb44e5364d25691e82a8d881f682c3f015433a AS appsec-agent
FROM ghcr.io/openappsec/smartsync@sha256:0ba558677417346d539b3a447552b803c232bfaae9a7f968c999376ede9afb2c AS smartsync
FROM ghcr.io/openappsec/smartsync-tuning@sha256:d67c2fc73e6847af3b03888c67ba7f726bf52633a802be0cbdd77a4f6bcfc2cf AS smartsync-tuning

# open-appsec attachment module, built from source for the bundled nginx. It is only loaded when NPM_APPSEC=true.
FROM $BASE_IMAGE AS appsec-module
ARG OPENRESTY_SHA256=71d49935bdc186dafc1f4b0a8ba44dba1bf4abc8ca52d4621f2039ec8fdcc95f
ARG ATTACHMENT_REF=4c88f6389e301fd1958b0448f0e0ce01888a20c5
RUN apt-get update \
	&& apt-get install -y --no-install-recommends cmake g++ make pkg-config libbrotli-dev libpcre2-dev zlib1g-dev libssl-dev
COPY docker/openappsec/build-module.sh /tmp/build-module.sh
COPY docker/openappsec/attachment-fail-closed.patch /tmp/fail-closed.patch
RUN --mount=type=secret,id=build_ca \
	if [ -s /run/secrets/build_ca ]; then export CURL_CA_BUNDLE=/run/secrets/build_ca; fi; \
	bash /tmp/build-module.sh
# Keeps the tuning service's unauthenticated API on loopback
COPY docker/openappsec/loopback-only.c /tmp/loopback-only.c
RUN gcc -O2 -Wall -Wextra -Werror -D_GNU_SOURCE -o /out/loopback-only /tmp/loopback-only.c

FROM $BASE_IMAGE

ARG TARGETPLATFORM
ARG BUILD_VERSION
ARG BUILD_COMMIT
ARG BUILD_DATE

# See: https://github.com/just-containers/s6-overlay/blob/master/README.md
ENV SUPPRESS_NO_CONFIG_WARNING=1 \
	S6_BEHAVIOUR_IF_STAGE2_FAILS=1 \
	S6_CMD_WAIT_FOR_SERVICES_MAXTIME=0 \
	S6_FIX_ATTRS_HIDDEN=1 \
	S6_KILL_FINISH_MAXTIME=10000 \
	S6_VERBOSITY=1 \
	NODE_ENV=production \
	NPM_BUILD_VERSION="${BUILD_VERSION}" \
	NPM_BUILD_COMMIT="${BUILD_COMMIT}" \
	NPM_BUILD_DATE="${BUILD_DATE}" \
	NODE_OPTIONS="--openssl-legacy-provider"

RUN echo "fs.file-max = 65535" > /etc/sysctl.conf \
	&& apt-get update \
	&& apt-get install -y --no-install-recommends jq logrotate \
	&& apt-get clean \
	&& rm -rf /var/lib/apt/lists/*

# s6 overlay
COPY docker/scripts/install-s6 /tmp/install-s6
RUN --mount=type=secret,id=build_ca \
	if [ -s /run/secrets/build_ca ]; then export CURL_CA_BUNDLE=/run/secrets/build_ca; fi; \
	/tmp/install-s6 "${TARGETPLATFORM}" && rm -f /tmp/install-s6

EXPOSE 80 81 443

COPY backend       /app
COPY frontend/dist /app/frontend
COPY docker/rootfs /

COPY --from=appsec-module /out/modules/ /usr/lib/nginx/modules/
COPY --from=appsec-module /out/lib/ /usr/lib/
COPY --from=appsec-module /out/loopback-only /usr/local/bin/loopback-only

# The agent is built for musl. Its loader and libraries live in their own directory, away from the Debian ones.
COPY --from=appsec-agent /lib/ld-musl-x86_64.so.1 /lib/ld-musl-x86_64.so.1
COPY --from=appsec-agent /usr/lib /opt/openappsec/musl
COPY --from=appsec-agent /bin/busybox /opt/openappsec/busybox
COPY --from=appsec-agent /nano-service-installers /nano-service-installers
COPY --from=smartsync /go/bin/app /smartsync/app
COPY --from=smartsync /configs /smartsync/configs
# Computes learning levels and recommendations. Run briefly by the sidecar, only when a tuning database is set.
COPY --from=smartsync-tuning /go/bin/app /smartsync-tuning/app
COPY --from=smartsync-tuning /configs /smartsync-tuning/configs
COPY docker/openappsec/smartsync.yaml /smartsync/configs/bootstrapConfig.yaml
COPY docker/openappsec/start-agent.sh /usr/local/bin/npm-appsec-start
COPY docker/openappsec/ps.sh /usr/local/bin/ps
# The basic model as shipped, to return to after an advanced one
RUN sh /nano-service-installers/install-cp-nano-service-http-transaction-handler.sh --noexec --keep --target /tmp/hth >/dev/null \
	&& install -D -m 644 /tmp/hth/resources/waap.data /opt/openappsec/basic-model/waap.data \
	&& rm -rf /tmp/hth
RUN printf '/opt/openappsec/musl\n/usr/lib/cpnano\n/etc/cp/lib\n' > /etc/ld-musl-x86_64.path \
	&& chmod 755 /usr/local/bin/npm-appsec-start /usr/local/bin/ps

# Copy test CA cert for use in container and add to trusted certs from a self-signed CA
COPY --from=testca /home/step/certs/root_ca.crt /etc/ssl/certs/NginxProxyManager.crt
WORKDIR /etc/ssl/certs
RUN ln -s NginxProxyManager.crt 1d0e3f10.0 && update-ca-certificates

WORKDIR /app
RUN --mount=type=secret,id=build_ca \
	if [ -s /run/secrets/build_ca ]; then export NODE_EXTRA_CA_CERTS=/run/secrets/build_ca; fi; \
	yarn install --frozen-lockfile \
	&& yarn cache clean

# Remove frontend service not required for prod, dev nginx config as well
RUN rm -rf /etc/s6-overlay/s6-rc.d/user/contents.d/frontend /etc/nginx/conf.d/dev.conf \
	&& chmod 644 /etc/logrotate.d/nginx-proxy-manager

VOLUME [ "/data" ]
ENTRYPOINT [ "/init" ]

LABEL org.label-schema.schema-version="1.0" \
	org.label-schema.license="MIT" \
	org.label-schema.name="nginx-proxy-manager" \
	org.label-schema.description="Docker container for managing Nginx proxy hosts with a simple, powerful interface " \
	org.label-schema.url="https://github.com/jc21/nginx-proxy-manager" \
	org.label-schema.vcs-url="https://github.com/jc21/nginx-proxy-manager.git" \
	org.label-schema.cmd="docker run --rm -ti jc21/nginx-proxy-manager:latest"
