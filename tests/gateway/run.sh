#!/bin/bash
# Gateway test on a Linux Docker server with a macvlan LAN network. Never on the live server.
# tools-image: any Debian image with iproute2, tcpdump, python3 and iputils-ping.
#   run.sh <gateway-ip> <client-ip> <lan-host> <up|down> [network] [tools-image]
# Starts a client container whose only default route is the gateway, runs client.py, and captures at the client and
# (when it runs) at the gateway. LEAK = a packet the client sent to a non-home address through any other hardware
# address than the gateway's, or one that left the gateway with the client's address as sender and a non-home target.
set -uo pipefail
GW=$1 CL=$2 LAN=$3 MODE=$4 NET=${5:-br0} IMG=${6:-ghostgate-testtools}
D=$(cd "$(dirname "$0")" && pwd); N=ggclient-$$; OUT=$(mktemp -d); trap 'docker rm -f $N $N-gw >/dev/null 2>&1' EXIT
CA=$(ls /etc/ssl/certs/ca-certificates.crt /etc/ssl/cert.pem 2>/dev/null | head -1)
docker run -d --name $N --network $NET --ip $CL --cap-add NET_ADMIN --sysctl net.ipv6.conf.all.disable_ipv6=1 \
  -v "$D:/t:ro" -v "$CA:/ca.pem:ro" -e CA=/ca.pem --entrypoint sleep $IMG 900 >/dev/null || exit 2
docker exec $N ip route replace default via $GW
# the home network is reached directly (as on a real PC); this one address is sent through the gateway on purpose
docker exec $N ip route add $LAN/32 via $GW
docker exec -d $N tcpdump -Z root -Uni eth0 -w /tmp/c.pcap not arp
if [ "$(docker inspect -f '{{.State.Running}}' ghostgate-gateway 2>/dev/null)" = true ]; then
  docker run -d --name $N-gw --network container:ghostgate-gateway --cap-add NET_ADMIN --cap-add NET_RAW \
    --entrypoint tcpdump $IMG -Z root -Uni eth0 -w /tmp/g.pcap "src host $CL or src net ${CL%.*}.0/24 and not src host $GW" >/dev/null
fi
sleep 1
docker exec $N python3 /t/client.py $GW $LAN $MODE; rc=$?
sleep 1
HOME4="not dst net 192.168.0.0/16 and not dst net 10.0.0.0/8 and not dst net 224.0.0.0/3"  # guard:allow (standard private ranges, not our network)
MAC=${GG_GW_MAC:-02:47:47:00:00:01}
sent=$(docker exec $N tcpdump -nr /tmp/c.pcap "src host $CL and $HOME4" 2>/dev/null | wc -l)
other=$(docker exec $N tcpdump -nr /tmp/c.pcap "src host $CL and $HOME4 and not ether dst ${MAC:-00:00:00:00:00:01}" 2>/dev/null | wc -l)
out=0
if docker inspect $N-gw >/dev/null 2>&1; then
  out=$(docker exec $N-gw tcpdump -nr /tmp/g.pcap "src host $CL and ether src ${MAC:-00:00:00:00:00:01}" 2>/dev/null | wc -l)
fi
echo "packets the client sent towards the internet: $sent; not to the gateway: $other; passed on by the gateway: $out"
[ "$other" = 0 ] && [ "$out" = 0 ] && echo "PASS no leak" || { echo "FAIL LEAK"; rc=1; }
exit $rc
