# Cloudflare Tunnel connector guarded by the proxy's traffic health check. Build from this directory.
ARG CLOUDFLARED_IMAGE=cloudflare/cloudflared@sha256:1984c699f48667554b8249e4f4953bf3d217ec20a9f6974a3770fb79712087e4
FROM $CLOUDFLARED_IMAGE AS cloudflared
FROM alpine:3.22
COPY --from=cloudflared /usr/local/bin/cloudflared /usr/local/bin/cloudflared
COPY --chmod=755 guard.sh /usr/local/bin/tunnel-guard
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/tunnel-guard"]
