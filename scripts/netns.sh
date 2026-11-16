#!/usr/bin/env bash
# Two network namespaces joined by a veth pair:
#
#   [pq-client] veth-c 10.10.0.1/24  <==== veth ====>  veth-s 10.10.0.2/24 [pq-server]
#
# Offloads (GSO/GRO/TSO) are disabled on both ends so netem sees and drops
# individual packets rather than coalesced super-packets.
#
# usage: sudo scripts/netns.sh up|down|status
set -euo pipefail

NS_C=pq-client; NS_S=pq-server
IF_C=veth-c;    IF_S=veth-s
IP_C=10.10.0.1; IP_S=10.10.0.2
MTU=${MTU:-1500}

[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }

up() {
  down 2>/dev/null || true
  ip netns add $NS_C
  ip netns add $NS_S
  ip link add $IF_C netns $NS_C type veth peer name $IF_S netns $NS_S
  for pair in "$NS_C $IF_C $IP_C" "$NS_S $IF_S $IP_S"; do
    set -- $pair
    ip -n "$1" link set lo up
    ip -n "$1" addr add "$3/24" dev "$2"
    ip -n "$1" link set "$2" mtu "$MTU" up
    ip netns exec "$1" ethtool -K "$2" gso off gro off tso off >/dev/null 2>&1 || true
    ip netns exec "$1" sysctl -qw net.ipv6.conf.all.disable_ipv6=1
  done
  ip netns exec $NS_C ping -c1 -W1 $IP_S >/dev/null
  echo "netns up: $NS_C($IP_C) <-> $NS_S($IP_S), mtu $MTU"
}

down() {
  ip netns del $NS_C 2>/dev/null || true
  ip netns del $NS_S 2>/dev/null || true
}

status() {
  ip netns list
  for ns in $NS_C $NS_S; do
    echo "--- $ns"
    ip -n $ns -br addr 2>/dev/null || echo "(missing)"
    ip netns exec $ns tc qdisc show 2>/dev/null | grep -v noqueue || true
  done
}

case ${1:-} in
  up) up ;; down) down; echo "netns down" ;; status) status ;;
  *) echo "usage: $0 up|down|status" >&2; exit 1 ;;
esac
