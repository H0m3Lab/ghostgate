# GhostGate whole-device gateway (optional): Tor + nftables. Build context = this folder.
ARG BASE=debian:trixie-slim
FROM ${BASE}
ARG BASE
ARG VERSION=0.5.0
LABEL org.opencontainers.image.title="GhostGate gateway" org.opencontainers.image.version="${VERSION}" io.h0m3lab.app="ghostgate" io.h0m3lab.base="${BASE}"
RUN apt-get update \
 && apt-get install -y --no-install-recommends tor nftables ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /var/lib/tor /run/ggtor && chown debian-tor:debian-tor /var/lib/tor /run/ggtor && chmod 700 /var/lib/tor
COPY gateway.sh /usr/local/bin/gateway
RUN chmod 755 /usr/local/bin/gateway && echo "${VERSION}" > /etc/ghostgate-version
# Starts as root only to load the firewall; Tor itself runs as debian-tor without any rights (see gateway.sh).
HEALTHCHECK --interval=15s --timeout=10s --start-period=120s --retries=3 CMD ["/usr/local/bin/gateway", "health"]
ENTRYPOINT ["/usr/local/bin/gateway"]
CMD ["run"]
