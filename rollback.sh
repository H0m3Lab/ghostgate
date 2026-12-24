#!/bin/bash
# GhostGate rollback: go back to the images and configuration from before the last ./update.sh.
# Run on the server from the GhostGate folder:   ./rollback.sh
# Restores ONLY the config copy that update.sh made just before updating (never an older backup).
set -euo pipefail
cd "$(dirname "$0")"
die() { echo "rollback: $*" >&2; exit 1; }
[ -f .release/prev ] || die "no previous version recorded (.release/prev) - nothing to roll back to"
ts=$(sed -n 's/^ts=//p' .release/prev); version=$(sed -n 's/^version=//p' .release/prev)      # read as text, never run
[[ $ts =~ ^[0-9-]+$ && $version =~ ^[0-9A-Za-z._-]+$ ]] || die ".release/prev is damaged"
PRE=".release/pre-update-$ts"
[ -d "$PRE/config" ] && [ -f "$PRE/.env" ] || die "the copy $PRE is incomplete"
for svc in ghostgate ghostgate-web; do docker image inspect "$svc:prev" >/dev/null || die "image $svc:prev is missing"; done
envval() { { grep -E "^$1=" "$PRE/.env" || true; } | tail -1 | cut -d= -f2-; }
CFG=$(envval GG_CONFIG_DIR)
[ -n "$CFG" ] && [ -d "$CFG" ] && [ -w "$CFG" ] || die "GG_CONFIG_DIR ($CFG) missing or not writable - run as root"
echo "Rolling back to GhostGate $version (state before the update of $ts)"
trap '' HUP INT TERM
echo rollback > .release/state
docker compose down || true
# old images under the version tag the old compose/.env expect
for svc in ghostgate ghostgate-web; do docker tag "$svc:prev" "$svc:$version"; done
cp "$PRE/.env" .env
if [ -f "$PRE/compose.before" ]; then cp "$PRE/compose.before" docker-compose.yml; else cp "$PRE/docker-compose.yml" docker-compose.yml; fi
# pin the old version explicitly (a .env from before GG_VERSION existed would otherwise pick the compose default)
if grep -q '^GG_VERSION=' .env; then sed -i "s/^GG_VERSION=.*/GG_VERSION=$version/" .env; else echo "GG_VERSION=$version" >> .env; fi
# configuration exactly as it was (settings + tor-settings.conf first, so Tor starts with the old rules)
cp -a "$PRE/config/." "$CFG/"
rm -f "$CFG/sessions.json"*           # the old passphrase is back: everyone signs in again
docker compose up -d --no-build || die "the old version did not start - see: docker compose logs (state stays 'rollback')"
# the same functional verification as an update (not only container health)
if ! ./verify.sh rollback "$version" "$PRE/config"; then
  echo rollback-unverified > .release/state
  die "the old version runs but did NOT pass verification (see FAIL lines above). State: rollback-unverified.
Do not trust GhostGate until this is fixed. When ./verify.sh passes again: echo verified > .release/state"
fi
echo verified > .release/state
echo "Rollback OK and verified: GhostGate $version is running. The source folder still has the newer version - don't"
echo "run ./update.sh again until the problem is understood."
