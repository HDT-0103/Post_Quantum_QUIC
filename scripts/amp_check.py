#!/usr/bin/env python3
"""Read "time,src_ip,udp_length" rows (tshark, captured at the server) on stdin and
check the anti-amplification behaviour of the first server flight.

Before the client's first datagram *after* its initial ClientHello flight, the
server may send at most 3x the UDP payload bytes it has received. Exit 0 if the
server sent more than one datagram, stayed within 3x, and actually stalled
(i.e. it was amplification-limited) - the expected pattern for a 10 KB chain.
"""
import argparse
import sys

ap = argparse.ArgumentParser()
ap.add_argument("--client", required=True)
ap.add_argument("--label", default="")
ap.add_argument("--gap-ms", type=float, default=5.0,
                help="client datagrams closer than this belong to the same flight")
a = ap.parse_args()

rows = []
for line in sys.stdin:
    parts = line.strip().split(",")
    if len(parts) != 3 or not parts[2]:
        continue
    t, src, ulen = float(parts[0]), parts[1], int(parts[2]) - 8  # UDP payload
    rows.append((t, src == a.client, ulen))
if not rows:
    print("  no packets captured"); sys.exit(1)

# client's first flight: datagrams within gap-ms of the first one
t0 = next(t for t, c, _ in rows if c)
first_flight = [(t, n) for t, c, n in rows if c and t - t0 <= a.gap_ms / 1000]
flight_end = first_flight[-1][0]
received = sum(n for _, n in first_flight)
next_client = next((t for t, c, _ in rows if c and t > flight_end + a.gap_ms / 1000), None)
if next_client is None:
    print("  no second client flight seen"); sys.exit(1)

sent = [n for t, c, n in rows if not c and t < next_client]
total_server = sum(n for t, c, n in rows if not c)
budget = 3 * received
print(f"  [{a.label}] client 1st flight: {len(first_flight)} datagram(s), {received} B "
      f"-> budget {budget} B")
print(f"  [{a.label}] server before client's next datagram: {len(sent)} datagrams, {sum(sent)} B "
      f"(whole handshake: {total_server} B)")
ok = sum(sent) <= budget and sum(sent) >= budget - 1300 and total_server > sum(sent)
sys.exit(0 if ok else 1)
