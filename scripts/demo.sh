#!/usr/bin/env bash
# Live demo (about 1 minute): the 3x anti-amplification limit costs one RTT.
#
#   sudo scripts/demo.sh [rtt_ms] [loss_pct]      # default: 100 ms, 0 %
#   make demo  (from the Mac, runs this on the VM over ssh)
#
# Four cases, each 5 handshakes: ECDSA-size chain (1,033 B) with K1; an
# ML-DSA-44-size chain (10,572 B) with K1 and K2; the same chain against the
# control server with the 3x limit off. For each case it prints the median
# handshake time, the time in RTTs, and the server's first datagrams from a
# pcap: the server stops at 3 (K1) or 6 (K2) datagrams and waits for the client.
# At rtt > 200 ms the client's first PTO tops up the budget (1 RTT + 200 ms).
set -euo pipefail
cd "$(dirname "$0")/.."
[[ $EUID -eq 0 ]] || { echo "run as root: sudo $0 $*" >&2; exit 1; }
RTT=${1:-100}; LOSS=${2:-0}
export PATH=/usr/local/go/bin:$PATH QUIC_GO_DISABLE_GSO=true QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING=true
NSC="ip netns exec pq-client"; NSS="ip netns exec pq-server"
ADDR=10.10.0.2:4433
TMP=$(mktemp -d); trap 'pkill -f "bin/server" 2>/dev/null || true; rm -rf "$TMP"; scripts/netem.sh clear >/dev/null 2>&1 || true' EXIT

bold() { printf '\033[1m%s\033[0m\n' "$*"; }
scripts/build.sh >/dev/null
scripts/netns.sh up >/dev/null
scripts/netem.sh set "$RTT" "$LOSS" >/dev/null
PING=$($NSC ping -c 10 -i 0.05 -q 10.10.0.2 | awk -F/ '/rtt|round-trip/ {print $5}')
bold "netem: RTT ${RTT} ms (ping ${PING} ms), loss ${LOSS}% per direction"

chain() {  # $1 = target auth bytes -> cert dir (cached)
  local d=certs/demo/auth_$1
  [[ -f $d/sizes.json ]] || bin/certgen -out "$d" -target-auth "$1" >/dev/null
  echo "$d"
}

run_case() {  # $1 label, $2 server binary, $3 auth bytes, $4 group
  local label=$1 srv=$2 auth=$3 group=$4 dir; dir=$(chain "$auth")
  $NSS "bin/$srv" -addr "$ADDR" -certdir "$dir" 2>"$TMP/srv.log" & local spid=$!
  until grep -q listening "$TMP/srv.log" 2>/dev/null; do sleep 0.05; done
  # one captured handshake for the timeline, then 5 timed ones
  $NSS tcpdump -i veth-s --immediate-mode -U -w "$TMP/hs.pcap" udp port 4433 >/dev/null 2>&1 & local tpid=$!
  sleep 0.4
  $NSC bin/client -addr "$ADDR" -ca "$dir/root.pem" -group "$group" -n 1 >/dev/null
  sleep 0.3; kill "$tpid" 2>/dev/null; wait "$tpid" 2>/dev/null || true
  $NSC bin/client -addr "$ADDR" -ca "$dir/root.pem" -group "$group" -n 5 -gap 50ms > "$TMP/runs.jsonl"
  kill "$spid" 2>/dev/null; wait "$spid" 2>/dev/null || true

  echo
  bold "$label"
  python3 - "$TMP/runs.jsonl" "$PING" <<'PY'
import json, statistics, sys
runs = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
ok = [r["handshake_ms"] for r in runs if not r.get("err")]
rtt = float(sys.argv[2])
if ok:
    m = statistics.median(ok)
    print(f"  handshake: median {m:.1f} ms = {m / rtt:.2f} RTT   ({len(ok)}/{len(runs)} ok)")
else:
    print(f"  handshake FAILED: {runs[0].get('err')}")
PY
  # server timeline: time since the client's first packet, direction, UDP payload size
  # The marker is printed where the server had sent exactly 3x what it had received
  # and then went quiet until the client's next datagram (the 3x limit at work).
  tcpdump -r "$TMP/hs.pcap" -n -tt 2>/dev/null > "$TMP/hs.txt"
  awk '
    { split($0, a, "length "); len = a[2] + 0; cli = ($3 ~ /^10\.10\.0\.1/)
      if (!t0) t0 = $1
      ms = ($1 - t0) * 1000
      if (cli) {
        if (srv_burst && !marked && srv >= 3 * cli_before - 64 && srv <= 3 * cli_before) {
          printf "  %7.1f ms  ... server stopped at 3x the %d B it received (%d B sent) and waited\n", ms, cli_before, srv
          marked = 1 }
        cli_bytes += len; srv_burst = 0
      } else {
        if (!srv_burst) cli_before = cli_bytes
        srv += len; srv_burst = 1
      }
      if (NR <= 14) printf "  %7.1f ms  %s %5d B\n", ms, cli ? "client -> server" : "server -> client", len }
    END { if (NR > 14) printf "  ... %d packets in total\n", NR }' "$TMP/hs.txt"
}

run_case "1) ECDSA-size chain (1,033 B), K1 X25519 -> fits the 3x budget"    server       1033  x25519
run_case "2) ML-DSA-44-size chain (10,572 B), K1 X25519 -> over the budget"   server       10572 x25519
run_case "3) ML-DSA-44-size chain, K2 X25519MLKEM768 -> budget doubled, still over" server 10572 mlkem
run_case "4) ML-DSA-44-size chain, K1, control server with the 3x limit off"  server-noamp 10572 x25519
echo
bold "Thresholds (analysis/model.py): K1 3,442 B, K2 6,060 B of Certificate + CertificateVerify."
