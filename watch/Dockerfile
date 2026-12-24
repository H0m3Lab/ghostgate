# GhostGate leak watch (optional): Python standard library only. Build context = this folder.
ARG BASE=debian:trixie-slim
FROM ${BASE}
ARG BASE
ARG VERSION=0.5.0
LABEL org.opencontainers.image.title="GhostGate leak watch" org.opencontainers.image.version="${VERSION}" io.h0m3lab.app="ghostgate" io.h0m3lab.base="${BASE}"
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 tzdata \
 && rm -rf /var/lib/apt/lists/*
COPY watch.py /app/watch.py
RUN chmod -R a+rX /app
USER 1000:1000
HEALTHCHECK --interval=60s --timeout=10s --start-period=90s --retries=2 CMD ["python3", "-I", "/app/watch.py", "health"]
CMD ["python3", "-I", "/app/watch.py"]
