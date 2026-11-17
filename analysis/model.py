"""Analytical model of QUIC's 3x anti-amplification limit for one handshake.

Two models are provided:

* naive    - the proposal's model: S = A + SH + EE + Fin <= 3 * 1200 * n_initial
             (no packet overhead, 1200-byte client datagrams)
* refined  - packetisation-aware model of quic-go v0.65.0 (constants below are
             derived from RFC 9000/9001/8446 and checked against qlog):
             client datagrams are padded to 1280 B, every Handshake packet
             carries at most 1244 B of TLS data, and the first server datagram
             carries the Initial packet (ServerHello) plus, if there is room,
             a first Handshake packet.

A = "authentication bytes" = TLS Certificate message + CertificateVerify message.
The handshake needs no extra round trip iff all server TLS bytes fit in the
datagrams the server may send before validating the client address.
"""
from __future__ import annotations

import math
from dataclasses import dataclass

DATAGRAM = 1280            # quic-go InitialPacketSize: client pads Initial datagrams to this
MIN_INITIAL = 1200         # RFC 9000 §14.1 minimum (used by the naive model)
FACTOR = 3                 # RFC 9000 §8.1

# Handshake packet: long header 1 flags + 4 version + 1 DCID len + 0 DCID (quic-go
# client uses zero-length CIDs) + 1 SCID len + 4 SCID + 2 length + 2 packet number
# = 15 B, AEAD tag 16 B, CRYPTO frame header 1 type + 2 offset + 2 length = 5 B.
HS_OVERHEAD = 15 + 16 + 5          # = 36 -> 1244 B of TLS data per full packet
HS_PAYLOAD = DATAGRAM - HS_OVERHEAD
# Initial packet from the server: long header incl. token length (16 B) + AEAD 16 B +
# ACK frame (~4 B) + CRYPTO header (~5 B) = 41 B (qlog: 131 B packet for a 90 B ServerHello).
INIT_OVERHEAD = 41
# quic-go only coalesces a Handshake packet behind the Initial when enough room is
# left; with the 1178 B hybrid ServerHello it pads the Initial instead (seen in qlog).
MIN_COALESCE = 128

# TLS 1.3 message sizes (RFC 8446), key shares per draft-ietf-tls-ecdhe-mlkem.
FINISHED = 4 + 32                  # SHA-256 verify_data
SERVER_HELLO = {
    # 4 hdr + 2 version + 32 random + 1 sid len + 2 suite + 1 compression + 2 ext len
    # + supported_versions (6) + key_share (4 + 2 group + 2 len + key)
    "x25519": 4 + 2 + 32 + 1 + 2 + 1 + 2 + 6 + (4 + 2 + 2 + 32),          # = 90
    "mlkem": 4 + 2 + 32 + 1 + 2 + 1 + 2 + 6 + (4 + 2 + 2 + 1088 + 32),     # = 1178
}
# ClientHello does not fit into one 1280 B Initial with the 1216 B hybrid key share
# (Go sends X25519MLKEM768 and X25519 shares, ClientHello ~1.5 KB) -> 2 datagrams.
CLIENT_DATAGRAMS = {"x25519": 1, "mlkem": 2}
# EncryptedExtensions carries ALPN + QUIC transport parameters; implementation
# dependent, measured from qlog (Handshake CRYPTO bytes - A - Finished). quic-go adds a
# GREASE transport parameter with a random 0-15 B value (transport_parameters.go), so
# EE - and therefore the threshold - varies by ~16 B from one handshake to the next.
ENCRYPTED_EXTENSIONS = 124
EE_JITTER = 16
# quic-go refuses CRYPTO data beyond this offset (protocol.MaxCryptoStreamOffset,
# 16 KiB): larger Handshake flights abort with CRYPTO_BUFFER_EXCEEDED.
MAX_CRYPTO_OFFSET = 16 * 1024


def max_auth_bytes(ee: int = ENCRYPTED_EXTENSIONS) -> int:
    """Largest A a quic-go client accepts at all (EE..Finished must fit in 16 KiB)."""
    return MAX_CRYPTO_OFFSET - ee - FINISHED


@dataclass(frozen=True)
class Prediction:
    group: str
    budget: int            # bytes the server may send before address validation
    capacity: int          # TLS Handshake-level bytes that fit in that budget
    threshold: int         # largest A (auth bytes) that still completes in 1 RTT
    naive_threshold: int   # same, from the naive model


def predict(group: str, ee: int = ENCRYPTED_EXTENSIONS) -> Prediction:
    n_client = CLIENT_DATAGRAMS[group]
    budget = FACTOR * DATAGRAM * n_client
    n_server = budget // DATAGRAM
    sh = SERVER_HELLO[group]
    room = DATAGRAM - (sh + INIT_OVERHEAD)
    first = room - (HS_OVERHEAD - 1) if room >= MIN_COALESCE else 0  # offset 0 -> 1-byte varint
    capacity = first + (n_server - 1) * HS_PAYLOAD
    threshold = capacity - ee - FINISHED
    naive = FACTOR * MIN_INITIAL * n_client - sh - ee - FINISHED
    return Prediction(group, budget, capacity, threshold, naive)


def extra_rtts(auth_bytes: int, group: str, ee: int = ENCRYPTED_EXTENSIONS) -> int:
    """Predicted extra round trips (0 or 1 for chains below the ~40 KB initial cwnd)."""
    return 0 if auth_bytes <= predict(group, ee).threshold else 1


def server_datagrams(auth_bytes: int, group: str, ee: int = ENCRYPTED_EXTENSIONS) -> int:
    sh = SERVER_HELLO[group]
    room = DATAGRAM - (sh + INIT_OVERHEAD)
    first = room - (HS_OVERHEAD - 1) if room >= MIN_COALESCE else 0
    rest = max(0, auth_bytes + ee + FINISHED - first)
    return 1 + math.ceil(rest / HS_PAYLOAD)


def server_bytes(auth_bytes: int, group: str, ee: int = ENCRYPTED_EXTENSIONS) -> int:
    """UDP payload bytes of the server's whole handshake flight (Initial + Handshake).
    The first datagram is always full (coalesced, or padded with the hybrid ServerHello);
    every Handshake packet but the last is full."""
    sh = SERVER_HELLO[group]
    room = DATAGRAM - (sh + INIT_OVERHEAD)
    first = room - (HS_OVERHEAD - 1) if room >= MIN_COALESCE else 0
    rest = max(0, auth_bytes + ee + FINISHED - first)
    full, last = divmod(rest, HS_PAYLOAD)
    return DATAGRAM + full * DATAGRAM + (last + HS_OVERHEAD if last else 0)


def waterfall(group: str, ee: int = ENCRYPTED_EXTENSIONS) -> list[tuple[str, int]]:
    """Why the threshold sits where it does: steps from the proposal's budget to A*.
    The steps add up exactly to predict(group).threshold."""
    n_client = CLIENT_DATAGRAMS[group]
    n_server = FACTOR * n_client
    sh = SERVER_HELLO[group]
    room = DATAGRAM - (sh + INIT_OVERHEAD)
    coalesced = room >= MIN_COALESCE
    n_hs = n_server - 1 + (1 if coalesced else 0)       # Handshake packets that fit
    hs_overhead = n_hs * HS_OVERHEAD - (1 if coalesced else 0)
    steps = [
        ("Proposal budget (3 × 1200 B per client datagram)", FACTOR * MIN_INITIAL * n_client),
        ("Client datagrams padded to 1280 B", FACTOR * (DATAGRAM - MIN_INITIAL) * n_client),
        ("ServerHello", -sh),
        ("EncryptedExtensions + Finished", -(ee + FINISHED)),
        ("Initial packet header, AEAD tag, ACK", -INIT_OVERHEAD),
        ("Handshake packet headers + AEAD tags", -hs_overhead),
        ("Unused space in the first datagram", -(0 if coalesced else room)),
    ]
    assert sum(v for _, v in steps) == predict(group, ee).threshold
    return steps


# --- high RTT: the client's first probe timeout tops up the budget -----------------
# Before it has an RTT sample, quic-go's PTO is 2 x DefaultInitialRTT = 200 ms
# (internal/utils/rtt_stats.go), and on expiry it sends 2 probe packets
# (sent_packet_handler.go: numProbesToSend += 2), each a padded 1280 B Initial datagram.
# When RTT > 200 ms the probes leave before the server's reply arrives and reach the
# server PTO + RTT/2 after the start, raising its budget by 3 x 2 x 1280 B.
# The server's own PTO (armed when it sent its flight at RTT/2, also 200 ms) expires
# at the same moment: if it fires first, the server spends 2 x 1280 B of the new budget
# resending its Initial (ServerHello) - a race decided by microseconds.
PTO_INIT_MS = 200.0
PROBE_DATAGRAMS = 2
TOPUP_ACK = 37             # the server ACKs the probes in a small Initial packet


def handshake_rtts(auth_bytes: int, group: str, rtt_ms: float,
                   ee: int = ENCRYPTED_EXTENSIONS) -> tuple[float, float] | None:
    """Predicted handshake time in RTTs without loss, as (best, worst) over the
    server-PTO race; None if quic-go rejects the chain (16 KiB crypto limit)."""
    if auth_bytes > max_auth_bytes(ee):
        return None
    p = predict(group, ee)
    if auth_bytes <= p.threshold:
        return (1.0, 1.0)
    if rtt_ms <= PTO_INIT_MS:
        return (2.0, 2.0)
    remaining = server_bytes(auth_bytes, group, ee) - p.budget
    topup = FACTOR * PROBE_DATAGRAMS * DATAGRAM - TOPUP_ACK
    early = 1 + PTO_INIT_MS / rtt_ms       # done one RTT/2 after the probes reach the server
    best = early if remaining <= topup else 2.0
    worst = early if remaining <= topup - PROBE_DATAGRAMS * DATAGRAM else 2.0
    return (best, worst)


def topup_thresholds(group: str, ee: int = ENCRYPTED_EXTENSIONS) -> tuple[int, int]:
    """Largest A that still finishes early at high RTT: (server loses race, wins race)."""
    out = []
    for worst in (True, False):
        a = predict(group, ee).threshold
        while True:
            r = handshake_rtts(a + 1, group, 1000.0, ee)
            if r is None or (r[1] if worst else r[0]) == 2.0:
                break
            a += 1
        out.append(a)
    return tuple(out)


# --- loss: a stalled server cannot even retransmit -----------------------------------
def p_deaf_stall(loss: float) -> tuple[float, float]:
    """Probability (per amplification-limited handshake) that the stall outlasts one
    RTT because a datagram was lost, and the part that is specific to the 3x limit.
    Two single datagrams decide it: the server datagram carrying the ServerHello
    (without it the client cannot decrypt the rest and stays silent) and the client's
    padded ACK datagram (the only thing that can unblock the server). Either loss
    leaves both sides waiting for the client's PTO. Losing the ServerHello hurts the
    control server too; losing the client's ACK only hurts a stalled server."""
    q = 1 - loss
    return 1 - q * q, loss


if __name__ == "__main__":
    for g in ("x25519", "mlkem"):
        p = predict(g)
        print(f"{g:7s} budget={p.budget} B  capacity={p.capacity} B  "
              f"threshold A*={p.threshold} B (±{EE_JITTER} B GREASE)  (naive model: {p.naive_threshold} B)")
    k1, k2 = predict("x25519").threshold, predict("mlkem").threshold
    print(f"quic-go hard limit: A <= {max_auth_bytes()} B (16 KiB crypto stream)")
    print(f"hybrid shift: +{k2 - k1} B (naive: +{predict('mlkem').naive_threshold - predict('x25519').naive_threshold} B)")
    for g in ("x25519", "mlkem"):
        lose, win = topup_thresholds(g)
        print(f"{g:7s} RTT > {PTO_INIT_MS:.0f} ms: finishes in 1 RTT + {PTO_INIT_MS:.0f} ms up to A = {lose} B "
              f"(server loses PTO race) / {win} B (wins)")
        for name, v in waterfall(g):
            print(f"    {v:+6d}  {name}")
