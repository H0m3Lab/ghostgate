#!/bin/bash
# GhostGate update: rebuild with fresh Debian/Tor packages, restart, verify (./verify.sh), roll back on failure.
# Run on the server from the GhostGate folder (next to docker-compose.yml and .env):   ./update.sh
# Monthly, and whenever Tor publishes a security release. Never run automatically.
# If you replace docker-compose.yml for a new version, first:  cp docker-compose.yml .release/compose.orig
# (rollback.sh then puts that original back).
set -euo pipefail
cd "$(dirname "$0")"
die() { echo "update: $*" >&2; exit 1; }
[ -f .env ] && [ -f docker-compose.yml ] || die "run it next to docker-compose.yml and .env"
envval() { { grep -E "^$1=" .env || true; } | tail -1 | cut -d= -f2-; }
mkdir -p .release && chmod 700 .release      # copies of the passphrase hash and certificate key are kept here
STATE=.release/state
if [ -s "$STATE" ] && [ "$(cat "$STATE")" != verified ]; then
  die "the last update stopped at '$(cat "$STATE")'. Run ./rollback.sh (or check, then: rm $STATE)"
fi
docker compose config -q || die "docker-compose.yml / .env are not valid"

# 0. supported environment? (GhostGate decides access by client IP; setups that hide it are refused, not worked around)
unsupported() { die "UNSUPPORTED ENVIRONMENT - $* (see README, Install). Nothing was changed."; }
sec=$(docker info -f '{{.SecurityOptions}}' 2>/dev/null || true)
osn=$(docker info -f '{{.OperatingSystem}}|{{.OSType}}' 2>/dev/null || true)
[[ $sec == *rootless* ]] && unsupported "rootless Docker hides client addresses, so the access lists cannot work"
[[ $osn == *"Docker Desktop"* || $osn != *"|linux" ]] && unsupported "Docker Desktop / a non-Linux engine hides client addresses"
comps=$(docker version -f '{{range .Server.Components}}{{.Name}} {{end}}' 2>/dev/null || true)
[[ ${comps,,} == *podman* ]] && unsupported "Podman is not supported (hidden client addresses, Docker-specific network options)"
BIND=$(envval GG_BIND_IP)
case "$BIND" in ""|0.0.0.0) unsupported "GG_BIND_IP must be this server's LAN address, not '${BIND:-empty}'";; esac
if command -v ip >/dev/null; then
  addrs=$(ip -4 -o addr show)
  [[ $addrs == *" $BIND/"* ]] || unsupported "GG_BIND_IP=$BIND is not an address of this server"
fi
[ "${1:-}" = "--check" ] && { echo "Environment OK (Linux, rootful Docker, GG_BIND_IP present)."; exit 0; }

NEW=$(cat web/VERSION)
# the version that is RUNNING (image label) - .env may already name the new one
OLD=$(docker inspect -f '{{index .Config.Labels "org.opencontainers.image.version"}}' ghostgate 2>/dev/null || true)
OLD=${OLD:-$(envval GG_VERSION)}
[[ $OLD =~ ^[0-9A-Za-z._-]+$ ]] || die "cannot tell which version is running (is the ghostgate container up?)"
CFG=$(envval GG_CONFIG_DIR); PORT=$(envval GG_SOCKS_PORT); PORT=${PORT:-9050}
[ -n "$CFG" ] && [ -d "$CFG" ] && [ -w "$CFG" ] || die "GG_CONFIG_DIR ($CFG) missing or not writable - run as root"
TS=$(date +%Y%m%d-%H%M%S)
PRE=".release/pre-update-$TS"
echo "GhostGate update $OLD -> $NEW"

# 1. copy everything a rollback needs (a failure here changes nothing)
for svc in ghostgate ghostgate-web; do
  docker inspect -f '{{.Image}}' "$svc" >/dev/null 2>&1 || die "container $svc not found - nothing to update from"
done
mkdir -p "$PRE"
cp -a "$CFG" "$PRE/config"
rm -f "$PRE/config/sessions.json"*     # who is signed in never comes back with a rollback
cp .env docker-compose.yml "$PRE/"
[ -f .release/compose.orig ] && cp .release/compose.orig "$PRE/compose.before"

# 2. build (running containers untouched; on any failure or Ctrl-C put .env back - the last rollback point stays)
echo building > "$STATE"
restore_env() { cp "$PRE/.env" .env; echo verified > "$STATE"; }
trap 'restore_env; echo "update stopped before restart - nothing changed"; exit 1' INT TERM ERR
if grep -q '^GG_VERSION=' .env; then sed -i "s/^GG_VERSION=.*/GG_VERSION=$NEW/" .env; else echo "GG_VERSION=$NEW" >> .env; fi
# the exact base image is a build input (and recorded in the image label + release manifest)
docker pull -q debian:trixie-slim >/dev/null
BASE=$(docker image inspect -f '{{index .RepoDigests 0}}' debian:trixie-slim)
[[ $BASE == debian@sha256:* ]] || { restore_env; die "could not resolve the base image digest - nothing changed"; }
BASE="debian:trixie-slim@${BASE#debian@}"
echo "base image: $BASE"
docker compose build --pull --no-cache --build-arg "BASE=$BASE"
trap - ERR

# 3. NOW record the rollback point (images still running = the old version), then recreate
#    (down/up so network options such as the dashboard's no-NAT setting apply). From here a failure rolls back.
for svc in ghostgate ghostgate-web; do docker tag "$(docker inspect -f '{{.Image}}' "$svc")" "$svc:prev"; done
printf 'ts=%s\nversion=%s\n' "$TS" "$OLD" > .release/prev.tmp && mv .release/prev.tmp .release/prev
trap '' HUP INT TERM
echo starting > "$STATE"
docker compose down || true
ok=1
docker compose up -d || { echo "containers did not start"; ok=0; }

# 4. verify - the same functional check rollback.sh runs (see verify.sh): version, settings/passphrase/certificate
#    kept, Tor runs exactly the saved settings, dashboard login + access limit + isolation, no LAN via Tor, Tor works
if [ $ok = 1 ]; then
  ./verify.sh update "$NEW" "$PRE/config" || ok=0
fi
if [ $ok = 0 ]; then
  echo "UPDATE FAILED - rolling back to $OLD"
  ./rollback.sh
  exit 1
fi

# 5. verify.sh wrote the release manifest; remove only GhostGate's own untagged old images (:prev stays)
docker image prune -f --filter "label=io.h0m3lab.app=ghostgate" >/dev/null || true
echo verified > "$STATE"
rm -f .release/compose.orig        # it now lives in the pre-update copy
echo "Update OK. Rollback (if needed later): ./rollback.sh"
