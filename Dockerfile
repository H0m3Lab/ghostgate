# GhostGate - Tor SOCKS5 gateway
# update.sh passes BASE as debian:trixie-slim@sha256:<digest> so the exact base is a build input and is recorded
ARG BASE=debian:trixie-slim
FROM ${BASE}
ARG BASE
ARG VERSION=0.5.0
LABEL org.opencontainers.image.title="GhostGate" org.opencontainers.image.version="${VERSION}" io.h0m3lab.app="ghostgate"       io.h0m3lab.base="${BASE}"
RUN apt-get update \
 && apt-get install -y --no-install-recommends tor tor-geoipdb curl ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /var/lib/tor /run/ghostgate \
 && chown debian-tor:debian-tor /var/lib/tor /run/ghostgate && chmod 700 /var/lib/tor
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
COPY gg /usr/local/bin/gg
RUN chmod 755 /usr/local/bin/entrypoint.sh /usr/local/bin/gg && echo "${VERSION}" > /etc/ghostgate-version
USER debian-tor
EXPOSE 9050
HEALTHCHECK --interval=30s --timeout=10s --start-period=120s --retries=3 CMD ["/usr/local/bin/gg", "health"]
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
