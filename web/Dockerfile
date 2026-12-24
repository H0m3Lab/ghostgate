# GhostGate dashboard - Python standard library only, no pip packages.
# openssl (already pulled in by ca-certificates) creates the self-signed HTTPS certificate on first start.
ARG BASE=debian:trixie-slim
FROM ${BASE}
ARG BASE
LABEL org.opencontainers.image.title="GhostGate dashboard" io.h0m3lab.app="ghostgate" io.h0m3lab.base="${BASE}"
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 ca-certificates openssl tzdata \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd -g 1000 ggweb && useradd -u 1000 -g 1000 -M -s /usr/sbin/nologin ggweb \
 && printf '#!/bin/sh\n# Set or reset the GhostGate admin passphrase: docker exec -it ghostgate-web passphrase\nexec python3 -I /app/app.py set-passphrase\n' > /usr/local/bin/passphrase \
 && printf '#!/bin/sh\n# Make a new self-signed dashboard certificate: docker exec ghostgate-web new-certificate\nexec python3 -I /app/app.py new-certificate\n' > /usr/local/bin/new-certificate \
 && chmod 755 /usr/local/bin/passphrase /usr/local/bin/new-certificate
COPY --chown=root:root . /app
RUN chmod -R a+rX /app
USER 1000:1000
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
  CMD ["python3", "-c", "import ssl,sys,urllib.request as u; c=ssl._create_unverified_context(); sys.exit(0 if u.urlopen('https://127.0.0.1:8080/healthz', timeout=4, context=c).status==200 else 1)"]
CMD ["python3", "-I", "/app/app.py"]
