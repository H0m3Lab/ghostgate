#!/bin/bash
# GhostGate verification - ONE check for both ./update.sh and ./rollback.sh, and for a manual check at any time.
#   ./verify.sh                                  check what is running now (nothing is compared with an earlier copy)
#   ./verify.sh <label> <version> [config-copy]  used by update.sh / rollback.sh
# Container health is only the first step: it then checks the running version, that settings, passphrase and
# certificate are the ones from before, that Tor runs exactly the saved access limit + exit setting, that the
# dashboard serves its page but refuses requests without a login and refuses outside addresses, that the dashboard
# network stays isolated, that Tor will not connect into the LAN, and one real request through Tor.
# On success it writes a release manifest (.release/manifest-<version>-<time>.txt): what exactly is running.
# Exit 0 = verified. Prints no settings values or addresses.
set -uo pipefail
cd "$(dirname "$0")"
# ./verify.sh --source-hash   prints the hash of the build inputs (compare with a release's git commit)
if [ "${1:-}" = "--source-hash" ]; then
  { printf '%s
' Dockerfile entrypoint.sh gg web/Dockerfile web/VERSION web/app.py; find web/static -type f | LC_ALL=C sort; } |
    while read -r f; do cat "$f"; done | sha256sum | cut -c1-16; exit 0
fi
LABEL=${1:-manual} WANT=${2:-} COPY=${3:-}
envval() { { grep -E "^$1=" .env || true; } | tail -1 | cut -d= -f2-; }
BIND=$(envval GG_BIND_IP); PORT=$(envval GG_SOCKS_PORT); PORT=${PORT:-9050}; CFG=$(envval GG_CONFIG_DIR)
fails=0
pass() { echo "PASS $1"; }
fail() { echo "FAIL $1"; fails=$((fails+1)); }
echo "== GhostGate verification ($LABEL)"

# 1. both containers healthy (necessary, not sufficient)
for i in $(seq 1 60); do
  t=$(docker inspect -f '{{.State.Health.Status}}' ghostgate 2>/dev/null || true)
  w=$(docker inspect -f '{{.State.Health.Status}}' ghostgate-web 2>/dev/null || true)
  [ "$t" = healthy ] && [ "$w" = healthy ] && break
  sleep 3
done
if [ "$t" = healthy ] && [ "$w" = healthy ]; then pass "containers healthy"
else fail "containers not healthy (tor=$t web=$w) - stopping here"; echo "NOT VERIFIED"; exit 1; fi

# 2. the expected version is the one running
if [ -n "$WANT" ]; then
  for svc in ghostgate ghostgate-web; do
    img=$(docker inspect -f '{{.Config.Image}}' "$svc")
    [ "$img" = "$svc:$WANT" ] && pass "$svc runs $WANT" || fail "$svc runs $img, expected $svc:$WANT"
  done
fi

# 3. passphrase + certificate unchanged (byte-identical to the copy taken before)
if [ -n "$COPY" ]; then
  for f in auth.json tls/cert.pem tls/key.pem; do
    [ -e "$COPY/$f" ] || continue
    cmp -s "$COPY/$f" "$CFG/$f" && pass "$f unchanged" || fail "$f CHANGED or missing"
  done
fi

# 4. dashboard network: no NAT option, and the effect - it cannot reach the LAN router
opt=$(docker network inspect ghostgate-web -f '{{index .Options "com.docker.network.bridge.enable_ip_masquerade"}}' 2>/dev/null || true)
[ "$opt" = false ] && pass "dashboard network has no NAT" || fail "dashboard network has NAT (masquerade) - check docker-compose.yml"
gw=$(ip -4 route show default 2>/dev/null | awk '{print $3; exit}')
if [ -n "$gw" ]; then
  rc=0
  docker exec ghostgate-web python3 -c "
import socket,sys
s=socket.socket(); s.settimeout(3)
try: s.connect(('$gw',53)); sys.exit(10)
except ConnectionRefusedError: sys.exit(10)
except OSError: sys.exit(20)" 2>/dev/null || rc=$?
  case $rc in
    20) pass "dashboard cannot reach the LAN router" ;;
    10) fail "the dashboard can open connections to the LAN router - its isolation is NOT in effect" ;;
    *)  fail "could not run the dashboard isolation check (exit $rc)" ;;
  esac
else
  echo "SKIP no default route - dashboard isolation not checked"
fi

# 5. the published SOCKS port answers on the LAN address
if timeout 5 bash -c "exec 3<>/dev/tcp/$BIND/$PORT" 2>/dev/null; then pass "SOCKS port answers on the LAN address"
else fail "SOCKS port does not answer on the LAN address"; fi

# 6. settings kept, Tor runs exactly them, dashboard login + access limit, no LAN through Tor (inside the dashboard)
saved=""
[ -n "$COPY" ] && [ -f "$COPY/settings.json" ] && saved=$(base64 -w0 < "$COPY/settings.json")
inside=$(docker exec -i ghostgate-web python3 - "$gw" "$saved" < tools/verify_inside.py 2>&1); irc=$?
echo "$inside" | grep -E '^(PASS|FAIL|SKIP) ' || echo "$inside" | tail -3
[ $irc = 0 ] || fails=$((fails+1))

# 7. one real request through Tor (3 tries); if the check site is down but Tor is healthy, warn and continue
tor_ok=0
for i in 1 2 3; do
  r=$(docker exec ghostgate curl -s --max-time 60 --socks5-hostname "127.0.0.1:$PORT" https://check.torproject.org/api/ip || true)
  if grep -q '"IsTor":true' <<<"$r"; then tor_ok=1; break; fi
  [ $i = 3 ] || sleep 20
done
if [ $tor_ok = 1 ]; then pass "a real request went out through Tor"
elif docker exec ghostgate gg health >/dev/null; then echo "WARN check.torproject.org did not answer, but Tor is healthy"
else fail "test request through Tor failed"; fi

if [ $fails -gt 0 ]; then echo "NOT VERIFIED ($fails failed)"; exit 1; fi

# 8. release manifest: exactly what was verified (ids and hashes only - no settings values, addresses or secrets)
mkdir -p .release
ver=${WANT:-$(docker inspect -f '{{index .Config.Labels "org.opencontainers.image.version"}}' ghostgate)}
M=".release/manifest-$ver-$(date +%Y%m%d-%H%M%S).txt"
h() { [ -f "$1" ] && sha256sum "$1" | cut -c1-16 || echo absent; }
{
  echo "ghostgate-version: $ver"
  echo "verified: $(date -Iseconds) ($LABEL)"
  if c=$(git rev-parse HEAD 2>/dev/null); then
    echo "git-commit: $c$(git diff --quiet HEAD 2>/dev/null || echo ' (uncommitted changes)')"
  else
    echo "git-commit: n/a (not a git checkout - source-sha256 identifies the source)"
  fi
  if [ -z "$WANT" ] || [ "$WANT" = "$(cat web/VERSION 2>/dev/null)" ]; then
    echo "source-sha256: $(./verify.sh --source-hash)"
  else
    echo "source-sha256: n/a (this folder holds the source of $(cat web/VERSION); the image IDs identify what runs)"
  fi
  for svc in ghostgate ghostgate-web; do
    echo "$svc-image-id: $(docker inspect -f '{{.Image}}' $svc)"
    echo "$svc-base: $(docker image inspect -f '{{index .Config.Labels "io.h0m3lab.base"}}' "$(docker inspect -f '{{.Image}}' $svc)" 2>/dev/null | sed 's/^<no value>$/not recorded (built before 0.3.3)/')"
  done
  echo "tor-runtime: $(docker exec ghostgate gg status 2>/dev/null | sed -n 's/^version=//p' | head -1)"
  echo "tor-packages: $(docker exec ghostgate dpkg-query -W -f '${Package} ${Version}, ' tor tor-geoipdb curl openssl base-files 2>/dev/null)"
  echo "web-packages: $(docker exec ghostgate-web dpkg-query -W -f '${Package} ${Version}, ' python3 openssl base-files 2>/dev/null)"
  echo "config-settings.json: $(h "$CFG/settings.json")"
  echo "config-tor-settings.conf: $(h "$CFG/tor-settings.conf")"
  echo "config-docker-compose.yml: $(h docker-compose.yml)"
  echo "config-env: $(h .env)"
  echo "dashboard-cert-sha256: $(openssl x509 -in "$CFG/tls/cert.pem" -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2 || echo n/a)"
} > "$M"
echo "VERIFIED - manifest $M"
