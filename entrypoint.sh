#!/bin/bash
# Builds torrc and runs tor in the foreground.
# Settings come from /config/tor-settings.conf (written by the dashboard) when it exists,
# otherwise from env (first start / no dashboard).
# The dashboard's file is NEVER included as-is: only allowlisted lines are copied (GG-07), and the
# fixed SocksPolicy rules (local helper, dashboard exit test, reject everything else) are always
# appended here, so a damaged or tampered file can never open the proxy wider than private home networks.
set -euo pipefail
PORT="${GG_SOCKS_PORT:-9050}"
SETTINGS=/config/tor-settings.conf
CTL=/run/ggctl
RUN=/run/ghostgate
RC=$RUN/torrc
FILTERED=$RUN/tor-settings.conf

# GG-21: the container user must match the uid the host folders were prepared for
if [ -n "${GG_TOR_UID:-}" ] && [ "$(id -u)" != "$GG_TOR_UID" ]; then
  echo "GhostGate: Tor runs as uid $(id -u) but GG_TOR_UID=$GG_TOR_UID - fix GG_TOR_UID/GG_TOR_GID in .env and the owner of GG_DATA_DIR." >&2
  exit 1
fi

# Published on every network card of the server = also on ones that aren't your home network (unset: an older compose file)
case "${GG_BIND_IP-unset}" in ""|0.0.0.0) echo "GhostGate: GG_BIND_IP must be this server's LAN address, not '${GG_BIND_IP}' - refusing to start." >&2; exit 1;; esac

# private IPv4 network with a sane prefix (same rule as the dashboard)
private_net() {
  local ip=${1%/*} pfx=32 a b c d
  [[ $1 == */* ]] && pfx=${1#*/}
  # no leading zeros anywhere (bash would read 012 as octal 10, Tor as 12)
  local o='(0|[1-9][0-9]{0,2})'
  [[ $ip =~ ^$o\.$o\.$o\.$o$ ]] || return 1
  a=${BASH_REMATCH[1]} b=${BASH_REMATCH[2]} c=${BASH_REMATCH[3]} d=${BASH_REMATCH[4]}
  [[ $pfx =~ ^(0|[1-9][0-9]?)$ ]] && (( pfx <= 32 && a <= 255 && b <= 255 && c <= 255 && d <= 255 )) || return 1
  (( a == 10 && pfx >= 8 )) && return 0
  (( a == 172 && b >= 16 && b <= 31 && pfx >= 12 )) && return 0
  (( a == 192 && b == 168 && pfx >= 16 )) && return 0
  return 1
}

# The rules that always apply, after the allowed networks. The dashboard writes the same ones (fixed_policy in
# web/app.py).
fixed_policy() {
  echo "SocksPolicy accept 127.0.0.1"   # gg helper inside the container
  [ -n "${GG_CTL_WEB_IP:-}" ] && echo "SocksPolicy accept ${GG_CTL_WEB_IP}/32"   # dashboard exit test
  echo "SocksPolicy reject *4"
  echo "SocksPolicy reject6 *6"
}

# Copy only the lines GhostGate itself writes; log and drop everything else.
filter_settings() {
  local line n=0 dropped=0
  while IFS= read -r line || [ -n "$line" ]; do
    n=$((n + 1))
    line=${line%$'\r'}
    [[ -z ${line// } || $line == \#* ]] && continue
    if [[ $line =~ ^SocksPolicy\ accept\ ([0-9./]+)$ ]]; then
      local net=${BASH_REMATCH[1]}
      [[ $net == 127.0.0.1 || $net == "${GG_CTL_WEB_IP:-x}/32" ]] && continue   # re-added by fixed_policy
      if private_net "$net"; then echo "$line"; continue; fi
    elif [[ $line =~ ^SocksPolicy\ reject6?\ \*[46]$ ]]; then
      continue                                                                   # re-added by fixed_policy
    elif [[ $line =~ ^ExitNodes\ \{[a-z]{2}\}(,\{[a-z]{2}\})*$ || $line =~ ^StrictNodes\ [01]$ ]]; then
      echo "$line"; continue
    elif [[ $line =~ ^ExcludeExitNodes\ [0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}(,[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2})*$ ]]; then
      echo "$line"; continue                                                     # 0.3.5: excluded exit blocks
    fi
    dropped=$((dropped + 1))
    echo "GhostGate: ignored line $n of tor-settings.conf (not a GhostGate setting): ${line:0:80}" >&2
  done < "$SETTINGS"
  [ "$dropped" -eq 0 ] || echo "GhostGate: $dropped line(s) ignored - save settings in the dashboard to rewrite the file" >&2
}

# First start, before the dashboard has saved anything: the same kind of lines, made from .env. Refuses to start on a
# wrong value.
env_policy() {
  local ALLOWED="${GG_ALLOWED_CIDRS:-}"
  local EXITS n
  EXITS="$(echo "${GG_EXIT_COUNTRIES:-}" | tr -d ' ' | tr '[:upper:]' '[:lower:]')"
  if [ -z "$ALLOWED" ]; then
    echo "GhostGate: GG_ALLOWED_CIDRS is empty and no dashboard settings exist - refusing to start." >&2
    exit 1
  fi
  if [ -n "$EXITS" ] && ! [[ $EXITS =~ ^[a-z]{2}(,[a-z]{2})*$ ]]; then
    echo "GhostGate: GG_EXIT_COUNTRIES must look like us or us,ca - got: $EXITS" >&2; exit 1
  fi
  [[ $ALLOWED != *$'\n'* ]] || { echo "GhostGate: GG_ALLOWED_CIDRS must be one line - refusing to start." >&2; exit 1; }
  IFS=',' read -ra NETS <<< "$ALLOWED"
  for n in "${NETS[@]}"; do
    n="$(echo "$n" | sed 's/^ *//; s/ *$//')"; [ -n "$n" ] || continue
    private_net "$n" || { echo "GhostGate: GG_ALLOWED_CIDRS entry '$n' is not a private IPv4 network - refusing to start." >&2; exit 1; }
    echo "SocksPolicy accept $n"
  done
  if [ -n "$EXITS" ]; then
    echo "ExitNodes $(echo "$EXITS" | sed 's/[a-z][a-z]/{&}/g')"
    echo "StrictNodes 1"
  fi
}

if [ -s "$SETTINGS" ]; then
  SRC="dashboard settings"
  { echo "# Filtered copy of $SETTINGS (GhostGate entrypoint)"; filter_settings; fixed_policy; } > "$FILTERED"
else
  SRC="env"
  { env_policy; fixed_policy; } > "$FILTERED"
fi

{
  echo "DataDirectory /var/lib/tor"
  echo "SocksPort 0.0.0.0:${PORT}"
  if [ -d "$CTL" ]; then
    # Control socket for the dashboard (shared RAM volume, never on a network)
    echo "ControlPort unix:${CTL}/control.sock GroupWritable RelaxDirModeCheck"
    echo "CookieAuthFile ${CTL}/control.cookie"
    echo "CookieAuthFileGroupReadable 1"
  else
    echo "CookieAuthFile /var/lib/tor/control_auth_cookie"
  fi
  echo "ControlPort 127.0.0.1:9051"
  echo "CookieAuthentication 1"
  echo "%include ${FILTERED}"
  echo "ClientOnly 1"
  echo "ExitRelay 0"
  echo "AvoidDiskWrites 1"
  echo "SafeLogging 1"
  echo "Log notice stdout"
} > "$RC"

echo "GhostGate $(cat /etc/ghostgate-version) - Tor $(tor --version | head -1 | awk '{print $3}' | sed 's/\.$//') - SOCKS5 :${PORT} - policy from ${SRC}"
tor --verify-config -f "$RC" >/dev/null
exec tor -f "$RC"
