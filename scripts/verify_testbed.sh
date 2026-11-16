#!/usr/bin/env bash
# End-to-end check of the testbed before any measurement campaign:
#   1. netem delay accuracy (ping)       4. QUIC handshake works for K1/K2
#   2. netem loss accuracy (ping flood)  5. pcap shows the server stopping at 3x
#   3. no unexpected loss at line rate (iperf3 UDP)
# Exits non-zero if any check fails. Output is also saved to results/verify/.
#
# usage: sudo scripts/verify_testbed.sh
set -uo pipefail

REPO=$(cd "$(dirname "$0")/.." && pwd)
cd "$REPO"
[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }
export PATH=/usr/local/go/bin:$PATH
export QUIC_GO_DISABLE_GSO=true QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING=true

OUT=results/verify; mkdir -p "$OUT"
exec > >(tee "$OUT/verify.log") 2>&1
NSC="ip netns exec pq-client"; NSS="ip netns exec pq-server"
FAIL=0
pass() { echo "  PASS  $*"; }
fail() { echo "  FAIL  $*"; FAIL=1; }
in_range() { awk -v x="$1" -v lo="$2" -v hi="$3" 'BEGIN{exit !(x>=lo && x<=hi)}'; }

cleanup() {
  [[ -n ${SRV:-} ]] && kill "$SRV" 2>/dev/null
  [[ -n ${TCPD:-} ]] && kill "$TCPD" 2>/dev/null
  scripts/netem.sh clear >/dev/null 2>&1
  chown -R "${SUDO_USER:-root}": results bin certs 2>/dev/null
}
trap cleanup EXIT

echo "== 0. environment"
scripts/record_env.sh | tee "$OUT/env.txt"
lsmod | grep -q sch_netem && pass "sch_netem loaded" || fail "sch_netem not loaded"

echo "== build"
# Dependencies are vendored (vendor/): the VMware NAT DNS returns malformed
# replies that Go's resolver rejects, so the VM must build without network.
[[ -d vendor ]] || { fail "vendor/ missing: run 'go mod vendor' on the dev host"; exit 1; }
sudo -u "${SUDO_USER:-root}" env PATH="$PATH" go build -o bin/ ./cmd/... || { fail "go build"; exit 1; }
pass "binaries built"

echo "== 1. netns + delay accuracy"
echo "netem_rtt_ms,ping_avg_ms" > "$OUT/rtt_calibration.csv"
scripts/netns.sh up
for rtt in 0 20 50 100 300; do
  scripts/netem.sh set "$rtt" 0 >/dev/null
  avg=$($NSC ping -c 20 -i 0.05 -q 10.10.0.2 | awk -F/ '/^rtt/{print $5}')
  # netem in this VM adds a constant ~1-2 ms (timer granularity), independent of RTT;
  # accept up to +2.5 ms and record the offset so analysis can use the measured RTT.
  lo=$(awk -v r="$rtt" 'BEGIN{print r - 0.2}'); hi=$(awk -v r="$rtt" 'BEGIN{print r + 2.5}')
  echo "$rtt,$avg" >> "$OUT/rtt_calibration.csv"
  in_range "$avg" "$lo" "$hi" && pass "rtt ${rtt}ms -> measured ${avg}ms" || fail "rtt ${rtt}ms -> measured ${avg}ms (want $lo..$hi)"
done

echo "== 2. loss accuracy (round-trip loss = 1-(1-p)^2)"
for loss in 1 5; do
  scripts/netem.sh set 2 "$loss" >/dev/null
  got=$($NSC ping -c 4000 -i 0.002 -q 10.10.0.2 2>/dev/null | grep -oE '[0-9.]+% packet loss' | cut -d% -f1)
  want=$(awk -v p="$loss" 'BEGIN{printf "%.2f", (1-(1-p/100)^2)*100}')
  lo=$(awk -v w="$want" 'BEGIN{print w*0.7}'); hi=$(awk -v w="$want" 'BEGIN{print w*1.3}')
  in_range "$got" "$lo" "$hi" && pass "loss ${loss}%/dir -> ${got}% rt (expect ~${want}%)" \
                              || fail "loss ${loss}%/dir -> ${got}% rt (expect ~${want}%)"
done

echo "== 3. iperf3 UDP, no netem loss"
scripts/netem.sh set 0 0 >/dev/null
$NSS iperf3 -s -1 -D >/dev/null; sleep 0.5
ul=$($NSC iperf3 -c 10.10.0.2 -u -b 200M -t 3 -J | jq '.end.sum.lost_percent')
in_range "$ul" 0 0.5 && pass "iperf3 UDP 200 Mbit/s loss ${ul}%" || fail "iperf3 UDP loss ${ul}%"

echo "== 4. QUIC handshake (RTT 50 ms): small chain vs 10 KB chain"
scripts/netem.sh set 50 0 >/dev/null
bin/certgen -out certs/verify_small -pad 0 >/dev/null
bin/certgen -out certs/verify_10k -target-auth 10000 >/dev/null
declare -A MED
for c in verify_small verify_10k; do
  $NSS bin/server -addr 10.10.0.2:4433 -certdir certs/$c >/dev/null 2>&1 & SRV=$!; sleep 0.5
  for g in x25519 mlkem; do
    out=$($NSC bin/client -addr 10.10.0.2:4433 -ca certs/$c/root.pem -group $g -n 7)
    rc=$?
    med=$(echo "$out" | jq -s 'map(.handshake_ms) | sort | .[length/2|floor]')
    neg=$(echo "$out" | jq -rs '.[0].negotiated')
    MED[$c.$g]=$med
    [[ $rc -eq 0 ]] && pass "$c $g ($neg): median ${med} ms" || fail "$c $g handshake errors"
  done
  kill $SRV; wait $SRV 2>/dev/null; SRV=
done
# Expectation from the model: small chain = 1 RTT (~50 ms), 10 KB chain exceeds
# both 3x budgets (≈3.8 KB / ≈7.7 KB) -> 2 RTT (~100 ms) for K1 and K2.
for g in x25519 mlkem; do
  in_range "${MED[verify_small.$g]}" 45 80   && pass "small/$g ≈ 1 RTT"  || fail "small/$g not ≈ 1 RTT"
  in_range "${MED[verify_10k.$g]}"   95 130  && pass "10KB/$g ≈ 2 RTT"   || fail "10KB/$g not ≈ 2 RTT"
done

echo "== 5. pcap: server bytes before the client's 2nd datagram vs 3x budget"
for g in x25519 mlkem; do
  pcap="$OUT/handshake_10k_$g.pcap"
  $NSS tcpdump -i veth-s --immediate-mode -U -w "$pcap" udp port 4433 >/dev/null 2>&1 & TCPD=$!; sleep 0.5
  $NSS bin/server -addr 10.10.0.2:4433 -certdir certs/verify_10k >/dev/null 2>&1 & SRV=$!; sleep 0.5
  $NSC bin/client -addr 10.10.0.2:4433 -ca certs/verify_10k/root.pem -group $g -n 1 >/dev/null
  sleep 1.5; kill $SRV $TCPD; wait $SRV $TCPD 2>/dev/null; SRV= TCPD=
  tshark -r "$pcap" -T fields -E separator=, -e frame.time_relative -e ip.src -e udp.length 2>/dev/null \
    | python3 scripts/amp_check.py --client 10.10.0.1 --label "$g" \
    && pass "$g: server respected 3x and stalled before client's next datagram" \
    || fail "$g: unexpected amplification pattern (see above)"
done

echo
[[ $FAIL -eq 0 ]] && echo "ALL CHECKS PASSED" || echo "SOME CHECKS FAILED"
exit $FAIL
