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


if __name__ == "__main__":
    for g in ("x25519", "mlkem"):
        p = predict(g)
        print(f"{g:7s} budget={p.budget} B  capacity={p.capacity} B  "
              f"threshold A*={p.threshold} B (±{EE_JITTER} B GREASE)  (naive model: {p.naive_threshold} B)")
    k1, k2 = predict("x25519").threshold, predict("mlkem").threshold
    print(f"quic-go hard limit: A <= {max_auth_bytes()} B (16 KiB crypto stream)")
    print(f"hybrid shift: +{k2 - k1} B (naive: +{predict('mlkem').naive_threshold - predict('x25519').naive_threshold} B)")
