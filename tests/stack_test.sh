#!/bin/bash
# GhostGate stack tests against a DISPOSABLE test instance (never the live one): it breaks files on purpose.
#   tests/stack_test.sh <config-dir> <backup-dir> <lan-host-to-probe> <test-passphrase>
# The test instance must be running, with GG_CTL_WEB_IP/32 in GG_MGMT_CIDRS (.env; recovery mode uses only that) and GG_WEB_HOSTNAMES=localhost:8080.
set -uo pipefail
CFG=$1 BK=$2 LANHOST=$3 PW=$4
HERE=$(cd "$(dirname "$0")" && pwd)
pass=0 fail=0
ok()  { echo "PASS  $1"; pass=$((pass+1)); }
bad() { echo "FAIL  $1"; fail=$((fail+1)); }
t()   { if eval "$2"; then ok "$1"; else bad "$1"; fi; }
api() { docker exec -i -e GT_PW="$PW" ghostgate-web python3 - "$@" < "$HERE/gtc.py"; }
jget() { python3 -c 'import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1]))' "$1"; }
wait_healthy() { for i in $(seq 1 60); do [ "$(docker inspect -f '{{.State.Health.Status}}' "$1" 2>/dev/null)" = healthy ] && return 0; sleep 3; done; return 1; }
restarts() { docker inspect -f '{{.RestartCount}}' "$1"; }
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
CTL_TOR=$(docker exec ghostgate-web printenv GG_CTL_TOR_IP)
SOCKS=$(docker exec ghostgate-web printenv GG_SOCKS_PORT)
PROBE='import socket,sys
s=socket.socket(); s.settimeout(4)
try:
    s.connect((sys.argv[1], int(sys.argv[2]))); print("open")
except Exception:
    print("blocked")'
SOCKSPY='import socket,sys
s=socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=40); s.sendall(b"\x05\x01\x00"); s.recv(2)
h=sys.argv[3].encode(); s.sendall(b"\x05\x01\x00\x03"+bytes([len(h)])+h+(445).to_bytes(2,"big")); r=s.recv(4)
print("reply", r[1] if len(r)>1 else "none")'
probe() { docker exec ghostgate-web python3 -c "$PROBE" "$1" "$2"; }
check_state() { api GET /api/status | jget "[c['state'] for c in d['checks'] if c['id']=='$1'][0]"; }

echo "== egress (GG-08)"
t "E-1 dashboard cannot reach the internet" '[ "$(probe 1.1.1.1 443)" = blocked ]'
t "E-2 dashboard cannot reach the LAN host" '[ "$(probe "$LANHOST" 445)" = blocked ]'
t "E-3 dashboard still reaches Tor on the internal network" '[ "$(probe "$CTL_TOR" "$SOCKS")" = open ]'
t "E-4 no-NAT option present on the dashboard network" \
  '[ "$(docker network inspect ghostgate-web -f "{{index .Options \"com.docker.network.bridge.enable_ip_masquerade\"}}")" = false ]'
t "E-5 Tor refuses a LAN destination (no pivot to the LAN through Tor)" \
  '! docker exec ghostgate-web python3 -c "$SOCKSPY" "$CTL_TOR" "$SOCKS" "$LANHOST" | grep -q "reply 0$"'

echo "== tor-settings.conf filter (GG-07)"
cp "$CFG/tor-settings.conf" "$TMP/torconf.bak"
printf 'SocksPolicy accept 0.0.0.0/0\nSocksPolicy accept 012.0.0.0/8\nSocksPolicy accept 10.0.0.0/08\nSocksPolicy accept 8.8.8.0/24\nControlPort 0.0.0.0:9999\n%%include /etc/passwd\nGARBAGE line\n' >> "$CFG/tor-settings.conf"
docker restart ghostgate >/dev/null; sleep 8; wait_healthy ghostgate
t "F-1 Tor starts despite junk lines" '[ "$(docker inspect -f "{{.State.Health.Status}}" ghostgate)" = healthy ]'
t "F-2 junk lines logged as ignored" '[ "$(docker logs ghostgate 2>&1 | grep -c "ignored line")" -ge 7 ]'
t "F-3 filtered config has no wide accept / ControlPort / include" \
  '! docker exec ghostgate grep -Eq "0\.0\.0\.0/0|8\.8\.8|012\.|/08|ControlPort|passwd" /run/ghostgate/tor-settings.conf'
t "F-4 fixed reject rules come last" '[ "$(docker exec ghostgate tail -1 /run/ghostgate/tor-settings.conf)" = "SocksPolicy reject6 *6" ]'
cp "$TMP/torconf.bak" "$CFG/tor-settings.conf"; docker restart ghostgate >/dev/null; sleep 8; wait_healthy ghostgate; sleep 20
t "F-5 live Tor policy equals the saved settings (fixed rules defined consistently)" '[ "$(check_state policy)" = ok ]'

echo "== recovery: corrupt settings (GG-04)"
cp "$CFG/settings.json" "$TMP/settings.bak"
tor_hash=$(sha256sum "$CFG/tor-settings.conf" | cut -c1-16)
api POST /api/backups '{}' >/dev/null
r0=$(restarts ghostgate-web)
head -c 40 "$TMP/settings.bak" > "$CFG/settings.json"
t "C-1 corrupt file -> recovery mode, no crash" '[ "$(api GET /api/status | jget "bool(d.get(\"recovery\"))")" = True ]'
sleep 35
t "C-2 dashboard not restarting (no crash loop)" '[ "$(restarts ghostgate-web)" = "$r0" ]'
t "C-3 damaged file kept" 'ls "$CFG"/settings.json.damaged-* >/dev/null 2>&1'
t "C-4 tor-settings.conf untouched" '[ "$(sha256sum "$CFG/tor-settings.conf" | cut -c1-16)" = "$tor_hash" ]'
t "C-5 normal API refused in recovery (409)" '[ "$(api GET /api/settings | jget "d[\"_status\"]")" = 409 ]'
t "C-6 Tor keeps serving" '[ "$(docker inspect -f "{{.State.Health.Status}}" ghostgate)" = healthy ]'
name=$(api GET /api/recovery | jget '[b["name"] for b in d["backups"] if b["valid"]][0]')
t "C-7 restore from a valid backup is verified and ends recovery" \
  '[ "$(api POST /api/recovery/restore "{\"source\":\"backup\",\"name\":\"$name\"}" | jget "d[\"_status\"]")" = 200 ] && [ "$(api GET /api/status | jget "d[\"recovery\"]")" = None ]'

echo "== recovery: newer format + no valid backups"
python3 -c "import json;s=json.load(open('$CFG/settings.json'));s['version']=2;json.dump(s,open('$CFG/settings.json','w'))"
docker restart ghostgate-web >/dev/null; sleep 8; wait_healthy ghostgate-web
t "N-1 settings from a newer version -> recovery mode (reason names it or the set-aside file)" 'api GET /api/status | jget "d[\"recovery\"][\"reason\"]" | grep -Eq "newer GhostGate|set aside"'
mkdir -p "$TMP/bk-aside" && mv "$BK"/ghostgate-*.json "$TMP/bk-aside"/ 2>/dev/null
t "N-2 no backups -> only the .env values are offered" '[ "$(api GET /api/recovery | jget "(len(d[\"backups\"]), bool(d[\"env_settings\"]))")" = "(0, True)" ]'
t "N-3 restore from .env values works" '[ "$(api POST /api/recovery/restore "{\"source\":\"env\"}" | jget "d[\"_status\"]")" = 200 ]'
mv "$TMP/bk-aside"/* "$BK"/ 2>/dev/null
cp "$TMP/settings.bak" "$CFG/settings.json"; rm -f "$CFG"/settings.json.damaged-*
docker restart ghostgate-web >/dev/null; sleep 8; wait_healthy ghostgate-web

echo "== Tor log noise (GG-10) + uid check (GG-21)"
sleep 60
t "G-1 control connections: only Tor's own healthcheck (<= 3/min; v0.2.0 opened one per poll)" '[ "$(docker logs --since 60s ghostgate 2>&1 | grep -c "New control connection")" -le 3 ]'
t "G-2 no 'Denying socks' from the dashboard self-check" '[ "$(docker logs --since 60s ghostgate 2>&1 | grep -c "Denying socks")" = 0 ]'
img=$(docker inspect -f '{{.Config.Image}}' ghostgate)
uidout=$(docker run --rm -e GG_TOR_UID=999 "$img" 2>&1)
t "U-1 wrong GG_TOR_UID refused with a clear message" 'echo "$uidout" | grep -q "GG_TOR_UID=999"'

echo; echo "$pass passed, $fail failed"; [ "$fail" = 0 ]
