# Lab log (Weeks 1–4)

Detailed week-by-week notes, moved from the old README. The final consolidated version is in the
[report](../report/report.pdf) and the [README](../README.md). Some observations from Week 3 (100 runs/point)
were corrected in Week 4 (500 runs/point); those places are noted inline in the text.

## What `verify_testbed.sh` checks

1. netem delay accuracy at RTT 0/20/50/100/300 ms (ping, tolerance −0.2 to +2.5 ms).
2. Accuracy of 1% and 5% loss in each direction (round-trip ≈ 1-(1-p)²).
3. No unintended loss at 200 Mbit/s (iperf3 UDP).
4. QUIC K1/K2 handshakes work; at RTT 50 ms: small chain ≈ 1 RTT, 10 KB chain ≈ 2 RTT.
5. From the server-side pcap: bytes sent by the server before the client's second datagram ≤ 3× bytes received.

## Baseline data already available

Real chain sizes (leaf + intermediate, `results/real_chains/real_chain_sizes.csv`, OpenSSL 3.6.4):

| Algorithm | Certificate msg | CertificateVerify | Total authentication bytes |
|---|---:|---:|---:|
| ECDSA P-256 | 955 | 78 | 1,033 |
| ML-DSA-44 | 8,144 | 2,428 | 10,572 |
| ML-DSA-65 | 11,202 | 3,317 | 14,519 |
| ML-DSA-87 | 15,118 | 4,635 | 19,753 |

Relevant quic-go v0.65.0 constants (read from the source code):
`InitialPacketSize = 1280` (the client pads every Initial datagram to 1280 B → budget K1 ≈ 3,840 B,
K2 ≈ 7,680 B), `amplificationFactor = 3`, initial congestion window 32 × 1280 ≈ 40 KB
(no interference in the 1–20 KB range).

## Testbed verification results (16/11/2026, `results/verify/`)

Kali Rolling, kernel 6.18.9, Go 1.27.3, quic-go v0.65.0; `verify_testbed.sh`: **all checks passed**.

| Check | Result |
|---|---|
| netem RTT 0 / 20 / 50 / 100 / 300 ms | ping measured 0.05 / 21.2 / 51.2 / 101.2 / 301.1 ms (netem adds a fixed ~1.2 ms → the measured RTT is used in the analysis, `rtt_calibration.csv`) |
| 1% / 5% loss in each direction | round-trip 1.7% / 10.7% (theory 2.0% / 9.75%) |
| iperf3 UDP 200 Mbit/s | 0% loss |
| Handshake at RTT 50 ms, small chain (K1 / K2) | 54.4 / 55.2 ms ≈ 1 RTT |
| Handshake at RTT 50 ms, 10 KB (K1 / K2) | 105.9 / 106.6 ms ≈ 2 RTT |
| pcap K1, 10 KB | client sends 1 datagram (1,280 B) → server sends exactly 3 datagrams = 3,840 B, then stops |
| pcap K2, 10 KB | client sends 2 datagrams (2,560 B) → server sends exactly 6 datagrams = 7,680 B, then stops |

Total bytes sent by the server in the 10 KB handshake: K1 10,704 B and K2 11,856 B. The +1,152 B difference
is mostly the ML-KEM ciphertext in the ServerHello: when the budget doubles, what the server has to
send grows as well.

## Week 2 - S1: the 3× threshold (RQ1)

To re-run:

```bash
make sync
ssh chriss@192.168.125.131 'bash -lc "cd pqquic && sudo python3 runner/sweep.py S1 --out results/raw/S1 && .venv/bin/python analysis/parse_qlog.py results/raw/S1"'
rsync -az --exclude qlog chriss@192.168.125.131:pqquic/results/raw/S1/ results/raw/S1/
python3 analysis/plot_s1.py results/raw/S1
```

S1 comprises 2,360 handshakes at RTT 50 ms (measured ping 52 ms), no loss, taking 5 minutes in total:
S1-coarse (1–20 KB, 1 KB steps, ×20), S1-fine (128 B steps around the two thresholds, ×10),
S1-edge (16 B steps, ×20), S1-noamp (server with the 3× limit disabled, ×5).
Data: `results/raw/S1/handshakes.csv`, summary: `results/S1_summary.csv`,
plots: `results/figures/fig_s1_*.png|pdf`.

| | 3× budget | Model threshold | Measured threshold (1 RTT → 2 RTT) | 1 RTT / 2 RTT time |
|---|---:|---:|---:|---:|
| K1 X25519 | 3,840 B | 3,442 B | 3,426 → 3,456 B | 55.5 / 107.3 ms |
| K2 X25519MLKEM768 | 7,680 B | 6,060 B | 6,045 → 6,076 B | 55.3 / 107.7 ms |

- The model in [analysis/model.py](../analysis/model.py) predicts correctly in 100% of the 1,790 handshakes
  whose size is more than 32 B from the threshold. Near the threshold, whether it takes 1 or 2 RTT is random, because quic-go
  adds a GREASE transport parameter 0–15 B long.
- Hybrid ML-KEM raises the threshold by only **+2,618 B**, not +3.6 KB as the naive model suggests
  (budget 3.6 → 7.2 KB): the ServerHello grows by 1,088 B and cannot be coalesced into the first datagram.
- Both the ML-DSA-44 (10,572 B) and ML-DSA-65 (14,519 B) chains exceed the threshold with **both K1 and K2** →
  they always cost one extra RTT (≈ +52 ms at RTT 50 ms). The ECDSA chain (1,033 B) is far below the threshold.
- The control server (3× disabled) always finishes in 1 RTT ⇒ the extra RTT is entirely due to the 3× limit.
- **Hard limit in quic-go:** the client rejects Handshake data beyond 16 KiB
  (`MaxCryptoStreamOffset`, error `CRYPTO_BUFFER_EXCEEDED`) ⇒ chains with A > 16,224 B, including the
  **real ML-DSA-87 chain (19,753 B)**, cannot complete a handshake with or without the 3× limit.
- About 1.7% of handshakes are 20–150 ms slower despite no loss or retransmission; this also
  occurs with the control server, so it is VM scheduling noise. The S1 plots therefore use median/IQR;
  p95 values in S2/S3 should be read with this noise in mind.

## Week 3 - S2 (RTT) and S3 (loss): latency cost (RQ2)

To re-run:

```bash
make sync
ssh chriss@192.168.125.131 'bash -lc "cd pqquic && sudo python3 runner/sweep.py S2 --out results/raw/S2 && sudo python3 runner/sweep.py S3 --out results/raw/S3 && .venv/bin/python analysis/parse_qlog.py results/raw/S2 results/raw/S3"'
for s in S2 S3; do rsync -az --exclude qlog chriss@192.168.125.131:pqquic/results/raw/$s/ results/raw/$s/; done
python3 analysis/plot_s23.py --s2 results/raw/S2 --s3 results/raw/S3
```

Three real chains (ECDSA 1,033 B, ML-DSA-44 10,572 B, ML-DSA-65 14,519 B) × K1/K2; each condition is run
with **both the normal server and the control server with 3× disabled**, so the cost of the 3× limit is measured directly
as the difference (server − control), with 95% bootstrap confidence intervals.
S2: RTT 20/100/300 ms, no loss, ×20 (720 handshakes). S3: RTT 100 ms, 0/1/3/5% loss in each direction,
×100 (4,800 handshakes). **No handshake failed.** Data: `results/S2_summary.csv`,
`results/S3_summary.csv`, plots `results/figures/fig_s2_rtt.*`, `fig_s3_{loss,cost,cdf}.*`.

**S2: cost by RTT** (median, measured ping 20.5 / 100.6 / 301.0 ms):

| Chain | K | 20 ms | 100 ms | 300 ms |
|---|---|---:|---:|---:|
| ECDSA | K1, K2 | ≈ 0 | ≈ 0 | ≈ 0 |
| ML-DSA-44 | K1 | +20 ms | +102 ms | +301 ms (only +0.67 RTT in 8/20 runs) |
| ML-DSA-44 | K2 | +21 ms | +103 ms | **+199 ms = 0.67 RTT (20/20)** |
| ML-DSA-65 | K1 / K2 | +21 / +19 ms | +99 ms | +302 ms |

- At 20 and 100 ms, chains above the threshold cost exactly one extra RTT, just as in S1.
- **At 300 ms, the cost can be less than 1 RTT.** quic-go has no RTT sample yet, so it sets the initial PTO to
  2 × 100 ms = 200 ms (`DefaultInitialRTT`), earlier than the server's response arrives (≈ 300 ms).
  The client therefore retransmits its Initial: 2 datagrams of 1,280 B, which gives the server another 7,680 B of budget
  midway, and the K2 + ML-DSA-44 handshake completes in 1.67 RTT (verified from qlog).
  - With K1 + ML-DSA-44, the server spends 2,560 B of the new budget retransmitting its own Initial
    (the server's PTO expires while it is blocked). The remainder falls about 2.3 KB short, so only in 8/20 runs,
    when the event ordering is lucky, does it complete in 1.67 RTT.
  - ML-DSA-65 falls too far short, so it still costs 2 RTT.
  - This effect is implementation-dependent: RFC 9002 recommends an initial RTT of 333 ms (PTO ≈ 1 s), in which case
    it does not occur at 300 ms.

**S3: cost under packet loss** (RTT 100 ms; cost = server − control; data at 100 runs/point; Week 4 extended this to 500 runs/point and **supersedes** this table, see the Week 4 section):

| Loss | ML-DSA-44 median | ML-DSA-44 mean | ML-DSA-65 median | ML-DSA-65 mean | ECDSA |
|---|---:|---:|---:|---:|---:|
| 0% | +101 ms | +101 ms | +101 ms | +101 ms | ≈ 0 |
| 1% | +102 ms | +90 … +96 ms | +101 ms | +93 … +112 ms | ≈ 0 |
| 3% | +101 ms | +67 … +84 ms | +102 ms | +139 … +144 ms | ≈ 0 |
| 5% | K1 +100 / K2 ≈ 0 ms | +77 … +81 ms | K1 +108 / K2 +13 ms | +87 … +136 ms | ≈ 0 |

(the "…" ranges are K2 … K1 or K1 … K2; the 95% CI of the mean is roughly ±30 ms wide, see the CSV).

- The median remains +1 RTT up to 3% loss. At 5%, the control server with K2 also needs ≥ 2 RTT in
  about 50–60% of runs (because of loss recovery), so the extra RTT from 3× overlaps with the recovery RTT and
  the median cost approaches 0. (With 500 runs/point, this holds only for K2 + ML-DSA-65.)
- With 100 runs/point, the mean cost appeared to decrease for ML-DSA-44 and increase for ML-DSA-65. With 500
  runs/point (Week 4) this trend disappears: the mean cost fluctuates around 1 RTT (80–140 ms).
- **Mechanism that worsens the tail:** a server blocked by the 3× limit may not send anything, not even retransmissions,
  until it receives another datagram from the client. If that datagram (the client's padded 1,280 B ACK) or part
  of the server's first flight is lost, the server has to wait for the client's PTO.
  - This happens in 1.3% / 7.7% / 8.7% of limited handshakes at 1 / 3 / 5% loss.
  - Each time, the server waits 200–1,000 ms (median 233 ms), and the handshake takes about 510 ms
    (≈ 5 RTT) instead of 206 ms.
  - This phenomenon alone adds about +27–33 ms to the mean time at 3–5%.
  - The control server does not have this weakness, because it has already sent its entire flight up front.
- K2 is more sensitive to loss than K1 even without 3×: the ClientHello needs 2 datagrams and the ServerHello is larger,
  so more packets have to arrive.
- p95 is recorded in the CSV but not plotted: with 100 runs, it rests on only about 5 handshakes and jumps
  in PTO-sized steps, so the CI is ±300 ms wide.

## Week 4 - statistical analysis, model vs. measurement, final plots

To re-run (after Week 3; S3b adds 400 runs/point to S3, S2-sweep validates the model at 300 ms):

```bash
ssh chriss@192.168.125.131 'bash -lc "cd pqquic && sudo python3 runner/sweep.py S3 --reps 400 --seed 2 --out results/raw/S3b && sudo python3 runner/sweep.py S2-sweep --out results/raw/S2-sweep && .venv/bin/python analysis/parse_qlog.py results/raw/S3b results/raw/S2-sweep"'
for s in S3b S2-sweep; do rsync -az --exclude qlog chriss@192.168.125.131:pqquic/results/raw/$s/ results/raw/$s/; done
python3 analysis/plot_s23.py --s2 results/raw/S2 --s3 results/raw/S3 results/raw/S3b
python3 analysis/final.py      # final tables: results/final/*.csv and results/final/tables.md
python3 analysis/model.py      # model thresholds
```

Total handshakes measured: S1 2,360, S2 720, S2-sweep 620, S3 + S3b 24,000 (500 runs/point). Apart from
chains > 16,224 B, which quic-go rejected exactly as predicted, **no handshake failed**.
All medians, p95s and differences come with 95% bootstrap confidence intervals (4,000 resamples);
proportions use Wilson intervals.

### Extended model (`analysis/model.py`)

1. **The 3× threshold (RQ1).** The `fig_model_waterfall` plot breaks down, step by step, the path from the proposal's budget
   (3 × 1,200 B) down to the threshold:

   | Step | K1 | K2 |
   |---|---:|---:|
   | Budget per the proposal | 3,600 | 7,200 |
   | Client pads datagrams to 1,280 B | +240 | +480 |
   | ServerHello | −90 | −1,178 |
   | EncryptedExtensions + Finished | −160 | −160 |
   | Initial packet header + AEAD tag + ACK | −41 | −41 |
   | Handshake packet headers + AEAD tags | −107 | −180 |
   | Unused space in the first datagram (cannot be coalesced) | 0 | −61 |
   | **Model threshold A\*** | **3,442** | **6,060** |
   | Measured threshold (last 1 RTT → first 2 RTT) | 3,426 → 3,456 | 6,045 → 6,076 |

   The detailed model's error is ≤ 1 B (relative to the center of the measured interval). The proposal's naive model
   (subtracting only the TLS messages, 1,200 B datagrams, no packet overhead) is off by −91 B and −198 B.
   The model also predicts the total bytes of the server's CRYPTO flight (`server_bytes`). The S1 measurements are larger
   by exactly a constant of about +92 B; this consists of ACK-only packets and 1-RTT packets, which are not part of the CRYPTO
   flight.
2. **High RTT: the client's probe tops up the budget** (`handshake_rtts`, `topup_thresholds`). When
   RTT > 200 ms (quic-go's initial PTO), a handshake above the threshold completes in **1 RTT + 200 ms** instead of
   2 RTT, as long as the remainder fits in the new budget of 3 × 2 × 1,280 B.
   - The server's PTO expires at the same time as the client's probe arrives. If the PTO wins, the server spends 2 × 1,280 B
     retransmitting its own Initial.
   - Result: it always completes early when A ≤ 8,381 B (K1) / 10,999 B (K2); it depends on the race when A is up to
     10,869 B (K1) / 13,487 B (K2); beyond that, 2 RTT.
3. **Loss: a blocked server goes "deaf"** (`p_deaf_stall`). Two individual datagrams determine whether the block
   lasts longer than 1 RTT:
   - the datagram carrying the ServerHello: without it, the client cannot decrypt the rest and stays silent;
   - the client's padded ACK datagram: the only thing that can unblock the server.

   Losing either one makes both sides wait for the client's PTO, so P ≈ 1 − (1 − p)². Of this, only the loss of the client's ACK
   (probability p) is the cost specific to the 3× limit: the control server has already sent its entire flight, so it
   does not need that ACK. Classification from qlog of the 71 long stalls in S3: 36 lost the ServerHello, 35 lost the client's
   ACK.

### Model vs. measurement

- **No loss** (`fig_model_check`, `results/final/model_check.csv`): the model matches
  **209/209** cells (S1 129, S2 18, S2-sweep 62; excluding cells within ≤ 32 B of the threshold, where GREASE decides).
  This includes the 8 cells with chains > 16,224 B that were rejected as predicted. Criterion: the median lies within
  0.15 RTT + 3 ms of a predicted outcome. Measurements are always about 2–3 ms per round trip above the model
  (processing time), so at RTT 20 ms the ratios are 1.17 / 2.2 instead of 1 / 2.
- **S2-sweep, RTT 300 ms** (`fig_s2_sweep300`, 1–16 KB in 500 B steps, ×10): this is an out-of-sample
  check, since the model was written before this data existed. The result shows exactly the three predicted tiers:
  - 1 RTT up to 3,442 / 6,060 B;
  - 1 RTT + 200 ms (1.67 RTT) up to 8,381 / 10,999 B;
  - 2 RTT from 10,869 / 13,487 B upward.

  In the PTO-race region, 71% of handshakes completed early; two K1 cells (9,500 and 10,500 B) have medians
  falling between the two outcomes (1.85 RTT).
- **Loss** (`fig_s3_stall`, `results/final/s3_stalls.csv`): fraction of handshakes stalled for more than 1.5 RTT
  (ML-DSA, 2,000 handshakes/point):

  | Loss | Measured [95% CI] | Model 1 − (1 − p)² | Long-stalled handshakes (median) |
  |---|---:|---:|---:|
  | 1% | 1.9% [1.4, 2.6] | 2.0% | 513 ms |
  | 3% | 5.4% [4.4, 6.4] | 5.9% | 514 ms |
  | 5% | 8.8% [7.6, 10.1] | 9.75% | 515 ms |

  The remaining handshakes have a median of 206–208 ms.

### Final RQ2 results (S3, 500 runs/point, RTT 100 ms)

Handshake time (ms) for the ML-DSA chains with the 3× server, given as the range between K1 and K2 (full version with CIs:
`results/final/tables.md`):

| Loss | Median | p95 | Control p95 | Median cost | Mean cost |
|---|---:|---:|---:|---:|---:|
| 0% | 205–207 | 209–210 | 107–108 | +100 … +102 | +100 … +102 |
| 1% | 205–207 | 307–322 | 206–220 | +100 … +102 | +93 … +111 |
| 3% | 206–207 | 425–521 | 358–411 | +101 … +102 | +81 … +120 |
| 5% | 207–221 | 512–643 | 408–514 | +14 … +114 | +90 … +140 |

- **Median:** the cost is exactly 1 RTT in 15/16 cells. The exception is K2 + ML-DSA-65 at 5% (+14 ms):
  there the control server itself needs 2 RTT in more than half of the runs.
- **Mean:** the cost fluctuates around 1 RTT (81–140 ms). Moderate loss neither erases the extra RTT (which
  overlaps with loss recovery) nor multiplies it. The largest additional contribution comes from the times the server
  goes "deaf" (≈ 5 RTT each).
- **p95:** the 3× limit pushes p95 up by about 1–2 extra RTT at 1–5% loss (p95 cost from +14 to
  +216 ms, wide CIs; generally about 100–200 ms).
- `fig_s3_decomp` splits the mean time into 1 RTT + the loss-recovery part (control − 1 RTT)
  + the part due to 3× (server − control). This is exactly the "number of extra RTTs caused by 3× vs. by
  retransmission" metric that the proposal asks for.

### Checking the proposal's hypotheses (§8)

| Hypothesis | Result |
|---|---|
| Current ECDSA certificates are below the threshold | **Correct.** 1,033 B, far below the 3,442 B threshold; no extra cost at any RTT or any loss rate |
| ML-DSA chains exceed the threshold and cost at least 1 extra RTT | **Partly correct.** Always above the threshold with both K1 and K2, and costs exactly 1 RTT when RTT ≤ 200 ms. At RTT 300 ms it can cost **less than 1 RTT** (+200 ms, thanks to the client's probe). ML-DSA-87 cannot complete a handshake with quic-go |
| The hybrid ClientHello roughly doubles the threshold, but not enough for ML-DSA-65 | **Wrong on magnitude, right on the conclusion (even more strongly).** The budget doubles (3,840 → 7,680 B) but the threshold rises only 76% (3,442 → 6,060 B). Not enough for ML-DSA-65, and not enough for ML-DSA-44 either |
