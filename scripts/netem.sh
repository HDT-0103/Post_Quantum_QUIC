#!/usr/bin/env bash
# Apply network conditions to the veth pair created by netns.sh.
#
#   set <rtt_ms> <loss_pct>   one-way delay rtt/2 on each egress; loss_pct
#                             applied independently in each direction
#   clear                     remove netem from both ends
#   show                      print current qdiscs
#
# usage: sudo scripts/netem.sh set 100 1
set -euo pipefail

NS_C=pq-client; NS_S=pq-server
IF_C=veth-c;    IF_S=veth-s

[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }

case ${1:-} in
  set)
    rtt=${2:?rtt_ms}; loss=${3:-0}
    one_way=$(awk -v r="$rtt" 'BEGIN{printf "%.3f", r/2}')
    for p in "$NS_C $IF_C" "$NS_S $IF_S"; do
      set -- $p
      # limit: large queue so netem never tail-drops handshake bursts itself
      ip netns exec "$1" tc qdisc replace dev "$2" root netem \
        delay "${one_way}ms" loss "${loss}%" limit 100000
    done
    echo "netem: rtt=${rtt}ms (one-way ${one_way}ms), loss=${loss}% per direction"
    ;;
  clear)
    ip netns exec $NS_C tc qdisc del dev $IF_C root 2>/dev/null || true
    ip netns exec $NS_S tc qdisc del dev $IF_S root 2>/dev/null || true
    echo "netem cleared"
    ;;
  show)
    ip netns exec $NS_C tc qdisc show dev $IF_C
    ip netns exec $NS_S tc qdisc show dev $IF_S
    ;;
  *) echo "usage: $0 set <rtt_ms> <loss_pct> | clear | show" >&2; exit 1 ;;
esac
