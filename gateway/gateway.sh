#!/bin/bash
# GhostGate whole-device gateway. A computer that uses this container as its gateway and DNS server reaches the
# internet through Tor, or not at all.
#   gateway run      (PID 1) load the firewall, check it, then become Tor without any rights
#   gateway health   check the firewall again and write the status the dashboard shows
#   gateway rules    print the firewall that would be loaded (for tests)
# This container never routes: forwarding is off. TCP ends in Tor's TransPort and DNS in Tor's DNSPort. So when Tor
# stops, a rule is missing or the container is gone, connections fail. They never go out directly.
set -euo pipefail
export LC_ALL=C
TOR_USER=debian-tor
CTL=/run/ggtor               # Tor's control socket: inside this container only
STATUS=/run/gggw             # RAM volume; the dashboard reads status.json there (read-only)
SEAL=/run/ggseal             # root only: the hash of the rules as they were loaded
TRANS=9040 DNS=9053 REFUSE=9 ONION=198.18.0.0/15
# Every range that is not the public internet. Tor's own traffic may not go there either.
NONPUBLIC="0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.88.99.0/24, 192.168.0.0/16, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/3"  # guard:allow (standard private ranges, not our network)
die() { echo "GhostGate gateway: $*" >&2; exit 1; }

# Only single home addresses or home networks from /16 down. No leading zeros.
private_net() {
  local ip=${1%/*} pfx=32 a b c d o='(0|[1-9][0-9]{0,2})'
  [[ $1 == */* ]] && pfx=${1#*/}
  [[ $ip =~ ^$o\.$o\.$o\.$o$ ]] || return 1
  a=${BASH_REMATCH[1]} b=${BASH_REMATCH[2]} c=${BASH_REMATCH[3]} d=${BASH_REMATCH[4]}
  [[ $pfx =~ ^(1[6-9]|2[0-9]|3[0-2])$ ]] && (( a <= 255 && b <= 255 && c <= 255 && d <= 255 )) || return 1
  (( a == 10 || (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168) ))
}

clients() {
  local n out=
  [[ ${GG_GW_CLIENTS:-} != *$'\n'* ]] || die "GG_GW_CLIENTS must be one line - refusing to start"
  IFS=',' read -ra NETS <<< "${GG_GW_CLIENTS:-}"
  for n in "${NETS[@]}"; do
    n=${n#"${n%%[! ]*}"}; n=${n%"${n##*[! ]}"}; [ -n "$n" ] || continue
    private_net "$n" || die "GG_GW_CLIENTS entry '$n' is not a home address or network - refusing to start"
    out+="${out:+, }$n"
  done
  [ -n "$out" ] || die "GG_GW_CLIENTS is empty (which computers may use the gateway?) - refusing to start"
  echo "$out"
}

# The one network card and its address. More than one would mean another way out.
card() {
  local l; l=$(cd /sys/class/net && ls -d */ 2>/dev/null | tr -d / | grep -vxE 'lo|tunl0|gre0|gretap0|erspan0|ip_vti0|ip6_vti0|sit0|ip6tnl0|ip6gre0' || true)
  [ "$(wc -w <<<"$l")" = 1 ] || die "expected exactly one network card, found: ${l:-none}"
  echo $l
}

rules() {
  local c uid IF=$1; c=$(clients); uid=$(id -u $TOR_USER)
  cat <<NFT
table inet ghostgate {
  chain to_tor {
    type nat hook prerouting priority dstnat; policy accept;
    iifname "$IF" fib daddr type { broadcast, multicast, anycast } return
    iifname "$IF" ip saddr { $c } udp dport 53 redirect to :$DNS
    iifname "$IF" ip saddr { $c } ip daddr $ONION tcp dport != { 53, 853 } redirect to :$TRANS
    iifname "$IF" ip saddr { $c } ip daddr != { $NONPUBLIC } tcp dport != { 53, 853 } redirect to :$TRANS
    # everything else goes to a closed port here, so the computer gets a clear "refused" at once instead of a long wait
    iifname "$IF" ip saddr { $c } meta l4proto { tcp, udp } redirect to :$REFUSE
  }
  chain input {
    type filter hook input priority filter; policy drop;
    ct state invalid drop
    iifname "$IF" ct direction reply ct state established accept
    iifname "$IF" ct direction reply ct state related icmp type { destination-unreachable, time-exceeded } accept
    iifname "$IF" ip saddr { $c } ct status dnat tcp dport $TRANS counter accept
    iifname "$IF" ip saddr { $c } ct status dnat udp dport $DNS counter accept
    iifname "$IF" ip saddr { $c } tcp dport $REFUSE counter reject with tcp reset
    iifname "$IF" ip saddr { $c } udp dport $REFUSE counter reject with icmp port-unreachable
  }
  chain forward {
    type filter hook forward priority filter; policy drop;
    counter drop
  }
  chain output {
    type filter hook output priority filter; policy drop;
    ct state invalid drop
    oifname "$IF" ct direction original meta skuid $uid ip daddr != { $NONPUBLIC } meta l4proto tcp accept
    oifname "$IF" ct direction reply ip daddr { $c } ct status dnat accept
    oifname "$IF" ip daddr { $c } tcp flags & rst == rst accept
    oifname "$IF" ip daddr { $c } icmp type destination-unreachable accept
  }
}
NFT
}

# What is loaded right now, without the counters, as one hash
live_hash() { nft -s list ruleset | sha256sum | cut -c1-32; }

# The kernel settings this container was created with (compose sets them before the network card appears)
kernel_ok() {
  local f
  [ "$(cat /proc/sys/net/ipv4/ip_forward)" = 0 ] || { echo "forwarding is on"; return 1; }
  for f in all default "$1"; do
    [ "$(cat /proc/sys/net/ipv4/conf/$f/forwarding)" = 0 ] || { echo "forwarding is on ($f)"; return 1; }
    [ ! -e /proc/sys/net/ipv6/conf/$f/disable_ipv6 ] || [ "$(cat /proc/sys/net/ipv6/conf/$f/disable_ipv6)" = 1 ] ||
      { echo "IPv6 is on ($f)"; return 1; }
  done
}

run() {
  [ "$(id -u)" = 0 ] || die "must start as root (it gives that up before Tor starts)"
  local IF why; IF=$(card); clients >/dev/null
  rm -f "$STATUS/status.json"
  # Its own hardware address = a macvlan network. On ipvlan it would carry the server's address, and when this container
  # stops, computers would send their traffic to the server, which may pass it on directly.
  [ -n "${GG_GW_MAC:-}" ] && [ "$(cat "/sys/class/net/$IF/address")" = "${GG_GW_MAC,,}" ] ||
    die "the network card does not have the address GG_GW_MAC - the Docker network must be of type macvlan"
  why=$(kernel_ok "$IF") || die "$why - start it with the compose file (sysctls)"
  umask 077
  rules "$IF" > "$SEAL/rules.nft"
  # one transaction: either all of it is loaded or nothing is
  { echo "flush ruleset"; cat "$SEAL/rules.nft"; } | nft -f - || die "the firewall could not be loaded - Tor is not started"
  live_hash > "$SEAL/hash"
  # read back: every closing rule must really be there
  local back want; back=$(nft -s list ruleset)
  for want in "hook input priority filter; policy drop;" "hook output priority filter; policy drop;" \
              "hook forward priority filter; policy drop;" "hook prerouting priority dstnat; policy accept;"; do
    grep -qF "$want" <<<"$back" || die "firewall read-back failed ($want) - Tor is not started"
  done
  cat > "$CTL/torrc" <<RC
DataDirectory /var/lib/tor
SocksPort 0
TransPort 0.0.0.0:$TRANS IsolateClientAddr
DNSPort 0.0.0.0:$DNS IsolateClientAddr
ControlPort unix:$CTL/control.sock RelaxDirModeCheck
CookieAuthentication 0
AutomapHostsOnResolve 1
AutomapHostsSuffixes .onion
VirtualAddrNetworkIPv4 $ONION
ClientOnly 1
ClientUseIPv6 0
ExitRelay 0
AvoidDiskWrites 1
SafeLogging 1
Log notice stdout
RC
  chmod 700 "$CTL"; chown -R $TOR_USER:$TOR_USER "$CTL"
  echo "GhostGate gateway $(cat /etc/ghostgate-version) - firewall loaded and read back - starting Tor without rights"
  # Safety: Tor and everything it starts can't change the firewall (no capabilities, and none can come back)
  exec setpriv --reuid $TOR_USER --regid $TOR_USER --clear-groups --inh-caps=-all --ambient-caps=-all \
    --bounding-set=-all --no-new-privs tor -f "$CTL/torrc"
}

# Runs as root next to Tor (Docker health check). It only reads the firewall. (Whoever may run "docker exec" on the
# server can still change it: that is the server's administrator.) "Healthy" means: the protection is in place and Tor answers.
# Tor being idle or still connecting is shown, but is not unhealthy.
health() {
  local IF rules_ok=true why="" boot="" tor=false; IF=$(card) || exit 1
  [ -s "$SEAL/hash" ] && [ "$(live_hash)" = "$(cat "$SEAL/hash")" ] || { rules_ok=false; why="the firewall is not the one that was loaded"; }
  local k; k=$(kernel_ok "$IF") || { rules_ok=false; why="$k"; }
  # as Tor's user: root has no right to open another user's socket here
  boot=$(setpriv --reuid $TOR_USER --regid $TOR_USER --clear-groups perl -MIO::Socket::UNIX -e '
    alarm 6; my $s = IO::Socket::UNIX->new(Peer => $ARGV[0]) or exit 1;
    print $s "AUTHENTICATE\r\nGETINFO status/bootstrap-phase\r\nQUIT\r\n"; while (<$s>) { print }' "$CTL/control.sock" 2>/dev/null |
    sed -n 's/.*PROGRESS=\([0-9]\{1,3\}\).*/\1/p' | head -1) || true
  [ -n "$boot" ] && tor=true
  # how much came from the computers (all together, numbers only): the leak watch needs to know whether the gateway is in use
  local n web dns; n=$(nft list chain inet ghostgate input 2>/dev/null || true)
  web=$(sed -n "s/.* tcp dport $TRANS counter packets \([0-9]*\) .*/\1/p" <<<"$n" | head -1)
  dns=$(sed -n "s/.* udp dport $DNS counter packets \([0-9]*\) .*/\1/p" <<<"$n" | head -1)
  printf '{"t": %s, "version": "%s", "rules_ok": %s, "why": "%s", "tor": %s, "bootstrap": %s, "address": "%s", "web_packets": %s, "dns_packets": %s}\n' \
    "$(date +%s)" "$(cat /etc/ghostgate-version)" "$rules_ok" "$why" "$tor" "${boot:-0}" \
    "$(ip_of "$IF")" "${web:-null}" "${dns:-null}" > "$STATUS/.new" && chmod 644 "$STATUS/.new" && mv "$STATUS/.new" "$STATUS/status.json"
  [ $rules_ok = true ] && [ $tor = true ]
}
ip_of() { awk '/32 host LOCAL/ { print f } { f = $2 }' /proc/net/fib_trie | grep -v '^127\.' | sort -u | head -1; }

case "${1:-run}" in
  run) run ;;
  health) health ;;
  rules) rules "${2:-eth0}" ;;
  *) echo "usage: gateway run|health|rules"; exit 2 ;;
esac
