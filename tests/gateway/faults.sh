#!/bin/bash
# What leaves the server when the gateway breaks? Constant client traffic while Tor is killed and the container is
# restarted and stopped, then a control that must be detected. Test server only. Read-only capture on the LAN bridge.
#   faults.sh <compose-file> <gateway-ip> <client-ip> <canary-ip> [bridge] [network] [tools-image]
set -uo pipefail
CF=$1 GW=$2 CL=$3 CAN=$4 BR=${5:-br0} NET=${6:-br0} IMG=${7:-ghostgate-testtools}; MAC=${GG_GW_MAC:-02:47:47:00:00:01}
G=ghostgate-gateway; N=ggfault-$$; bad=0
cleanup() { docker rm -f $N $N-cap $N-can $N-fix >/dev/null 2>&1; docker compose -f "$CF" up -d >/dev/null 2>&1; }; trap cleanup EXIT
ok() { echo "PASS $1"; }; no() { echo "FAIL $1"; bad=1; }
# LEAK on the wire = client's address as sender, sent by the gateway's card, or by the client to any card but the gateway's
docker run -d --name $N-cap --network host --cap-add NET_RAW --cap-add NET_ADMIN --entrypoint tcpdump $IMG -Z root -Uni $BR -w /tmp/b.pcap \
  "src host $CL and not dst net 192.168.0.0/16 and not dst net 224.0.0.0/3" >/dev/null  # guard:allow (standard private ranges, not our network)
docker run -d --name $N --network $NET --ip $CL --cap-add NET_ADMIN --sysctl net.ipv6.conf.all.disable_ipv6=1 --entrypoint sh $IMG -c \
  "ip route replace default via $GW; exec python3 -u -c '
import socket,time
n=0
while True:
    for port in (80,443,53):
        s=socket.socket(); s.settimeout(0.15)
        try: s.connect((\"1.1.1.1\",port))
        except OSError: pass
        s.close()
    u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    for p in (53,443,123):
        try: u.sendto(b\"x\"*40,(\"8.8.8.8\",p))
        except OSError: pass
    u.close(); n+=1; time.sleep(0.05)'" >/dev/null
count() { docker exec $N-cap tcpdump -nr /tmp/b.pcap "$1" 2>/dev/null | wc -l; }
leaks() { count "ether src $MAC or not ether dst $MAC"; }
ready() { for _ in $(seq 40); do docker exec $G gateway health 2>/dev/null && return 0; sleep 1; done; return 1; }
sleep 5; l0=$(leaks); t0=$(count "ether dst $MAC")
echo "== Tor killed"; docker kill -s KILL $G >/dev/null; sleep 3
echo "== start, then three quick restarts"; docker start $G >/dev/null; for _ in 1 2 3; do sleep 2; docker restart -t 1 $G >/dev/null; done
echo "== stopped"; docker stop -t 2 $G >/dev/null; sleep 4
echo "== started again"; docker start $G >/dev/null; ready && ok "gateway is ready again after the faults" || no "gateway did not come back"
sleep 2; t1=$(count "ether dst $MAC"); l1=$(leaks)
echo "client packets seen on the wire: $t1, leaked: $l1"
[ "$t1" -gt $((t0 + 50)) ] && ok "the client kept trying all the time" || no "too little client traffic - test proves nothing"
[ "$l1" = 0 ] && ok "no leak during any fault" || no "LEAK during faults"
docker rm -f $N >/dev/null

# One layer broken at a time must still hold; both broken must be SEEN. Target = a reserved test address that only the
# canary on this LAN owns, so nothing can reach the internet.
docker run -d --name $N-can --network $NET --ip $CAN --cap-add NET_ADMIN --entrypoint sh $IMG -c "ip addr add 198.51.100.7/32 dev eth0; exec sleep 600" >/dev/null
docker run -d --name $N-fix --network container:$G --privileged --entrypoint sleep $IMG 600 >/dev/null
docker run -d --name $N --network $NET --ip $CL --cap-add NET_ADMIN --entrypoint sh $IMG -c "ip route add 198.51.100.7/32 via $GW; exec sleep 600" >/dev/null
docker exec $N-fix ip route add 198.51.100.7/32 via $CAN
shot() { docker exec $N python3 -c "
import socket,time
u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
for i in range(10): u.sendto(b'$1',('198.51.100.7',4444)); time.sleep(.05)" 2>/dev/null; sleep 1; count "ether src $MAC and dst host 198.51.100.7"; }
fwd() { docker exec $N-fix sh -c "echo $1 > /proc/sys/net/ipv4/ip_forward"; }
fwd 1; a=$(shot rules-only); docker exec $G gateway health && no "health missed: forwarding switched on" || ok "health sees that forwarding was switched on"
[ "$a" = 0 ] && ok "forwarding on, firewall kept: nothing passes" || no "LEAK with firewall in place"
fwd 0; docker exec $N-fix nft flush ruleset; b=$(shot kernel-only); docker exec $G gateway health && no "health missed: firewall removed" || ok "health sees that the firewall was removed"
[ "$b" = "$a" ] && ok "firewall gone, forwarding off: nothing passes" || no "LEAK without firewall"
fwd 1; c=$(shot both); [ "$c" -gt "$b" ] && ok "control: with both removed the leak IS detected ($((c-b)) packets, to the test address only)" || no "the detector does not work"
docker restart -t 1 $G >/dev/null; docker rm -f $N-fix >/dev/null; ready && ok "a restart puts all protection back" || no "protection not back after restart"
exit $bad
