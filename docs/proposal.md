# Project Proposal: Post-Quantum QUIC and the Anti-Amplification Limit

*English translation of the original Vietnamese proposal, [proposal-vi.pdf](proposal-vi.pdf).*

**Topic:** The effect of post-quantum certificate size on QUIC handshake latency under the 3× anti-amplification limit

**English title:** When Certificates Outgrow the Budget: Post-Quantum Certificate Size and QUIC's Anti-Amplification Limit

- **Student:** Hồ Đình Trí - 24127254
- **Course:** Advanced Computer Networks (CSC11004)
- **Duration:** 5 weeks

**Changes from the previous proposal:** following the instructor's feedback, the project has been narrowed from 3 research questions to 1 main question (the anti-amplification limit) and 1 secondary question. The DoS/Retry attack work, the comparison with TCP and certificate compression have been moved to future extensions. The risk of depending on library support for ML-DSA has been removed by using the padded-certificate technique (Section 4).

## 1. Motivation

Post-quantum certificates are many times larger than ECC certificates and can exceed the 3× budget that QUIC allows the server to send before the client's address is validated. When that happens, the handshake has to wait at least one extra RTT. This project measures this threshold precisely and the resulting latency loss.

Deployment context:

- NIST published FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA) in August 2024.
- The hybrid key exchange X25519MLKEM768 is already enabled by default in Chrome, Firefox, Cloudflare and in Go's crypto/tls library since version 1.24 (February 2025).
- PQ signatures (ML-DSA), however, are not yet widely used in the Web PKI. One main reason is that the certificate size slows down the handshake.

The problem at the network layer:

1. **Certificate bloat.** An ML-DSA-44 public key is about 1,312 bytes and a signature about 2,420 bytes, compared with 64 and about 72 bytes for ECDSA P-256. A chain of 2 certificates plus CertificateVerify easily exceeds 10 KB.
2. **The anti-amplification limit.** According to RFC 9000 §8.1, before validating the client's address, the server may send at most 3 times the number of bytes it has received. The client's Initial packet is at least 1,200 bytes, so the initial budget is only about 3,600 bytes.
3. **The opposing effect of ML-KEM.** An ML-KEM-768 key (1,184 bytes) makes the ClientHello larger than one packet, so the client sends 2 Initial packets and the server's budget grows. It is not yet clear how much this effect compensates for PQ certificates.

Nawrocki et al. (CoNEXT 2022) showed that large certificates cause many QUIC handshakes on the Internet to take multiple RTTs, but with current ECC/RSA certificates. This question has not yet been measured in a controlled way with PQ sizes and a hybrid ClientHello.

*Note: the sizes above are taken from FIPS 203/204; the actual size of each chain will be re-measured in Week 1.*

## 2. Research questions, objectives and scope

The project answers one main question and one secondary question, both of which can be verified experimentally and checked against theoretical calculations from RFC 9000.

### 2.1. Research questions

- **RQ1 (main) - The 3× threshold:** How many bytes can the certificate chain grow to before the QUIC handshake incurs an extra RTT? How far does this threshold shift when the client uses X25519MLKEM768 instead of X25519?
- **RQ2 (secondary) - The cost on poor networks:** Once the threshold is exceeded, by how many milliseconds does the handshake time increase at high RTT and under packet loss?

### 2.2. Objectives

1. Build a reproducible testbed in which the certificate size and the network conditions can be adjusted.
2. Build a theoretical model that predicts the number of RTTs as a function of certificate size, and compare it with actual measurements.
3. Determine the size threshold for X25519 and X25519MLKEM768.
4. Measure the additional latency at different levels of RTT and packet loss.

### 2.3. Scope

- **In scope:** the QUIC handshake (quic-go) on an emulated 2-host testbed; X25519 and X25519MLKEM768 key exchange; certificate chain sizes from about 1 KB to 20 KB.
- **Out of scope (future extensions):** DoS attacks and the Retry mechanism; comparison with TLS over TCP; certificate compression (RFC 8879); the CPU cost of PQ algorithms; measurements on the real Internet.

## 3. Related work and novelty

Previous studies have measured each piece separately: large certificates on QUIC (with ECC/RSA), PQ signatures on TCP, or the computational cost of PQ on QUIC. This project brings them together exactly at their point of intersection.

| Study | What was done | Gap this project addresses |
|---|---|---|
| Nawrocki et al., CoNEXT 2022 | Internet measurements: large certificates make many QUIC handshakes exceed the 3× limit and take multiple RTTs | ECC/RSA certificates; PQ sizes and the hybrid ClientHello not considered |
| Westerbaan, Cloudflare 2021 | Used fake certificates with padding to measure the slowdown caused by PQ signatures | On TCP/TLS, not QUIC |
| Sikeridis et al., NDSS 2020 | Measured the TLS 1.3 handshake with many PQ signatures | On TCP; algorithms predating NIST standardization |
| Kempf et al., IFIP Networking 2024 | Measured cryptographic cost (including PQ) on LSQUIC, quiche, MsQuic | Focus on CPU cost; no analysis of the 3× limit under different network conditions |

Novelty of this project:

1. A controlled sweep of certificate size across the PQ size range, on QUIC, under various network conditions.
2. A quantitative measurement of how the hybrid ClientHello loosens the 3× budget.
3. A comparison of the measurements against a theoretical model derived from RFC 9000.

## 4. Method and testbed architecture

The project uses controlled experimental measurement: all factors are held fixed, and only the certificate size, the key exchange type and the network conditions are varied, with many repetitions to obtain statistical results.

### 4.1. Padded-certificate technique

For the question about the 3× limit, what matters is the number of bytes the server must send, not the signature algorithm. The testbed therefore uses ECDSA P-256 certificates with an additional non-critical extension containing N bytes of padding. Varying N sweeps the chain size continuously. Cloudflare used a similar approach when measuring PQ signatures on TLS.

To tie the results to real PQ, Week 1 will generate real ML-DSA-44 and ML-DSA-65 certificate chains with OpenSSL 3.5 and measure their sizes. Those sizes are marked on the sweep plots.

| Code | Key exchange | Certificate chain | Role |
|---|---|---|---|
| K1 | X25519 | ECDSA, padded 1-20 KB | Baseline (small ClientHello) |
| K2 | X25519MLKEM768 | ECDSA, padded 1-20 KB | Current default browser configuration (large ClientHello) |

### 4.2. Theoretical model

Let $B_0$ be the number of bytes the client sends in its first Initial packets, and $S$ the total number of bytes the server needs to send (ServerHello, Certificate, CertificateVerify, Finished plus packet overhead). The handshake stays at 1 RTT when:

$$S \le 3 \cdot B_0$$

With X25519, $B_0$ is about 1,200 bytes, so the budget is about 3.6 KB. With X25519MLKEM768, the ClientHello takes 2 packets, so the budget is about 7.2 KB. Week 4 compares this predicted threshold with the measured threshold and explains any discrepancy (for example, how quic-go packs packets, or the client's ACKs opening up additional budget).

### 4.3. Testbed

Two network namespaces on the same Linux virtual machine, connected by a veth pair. tc netem on both ends introduces delay and packet loss. No Mininet and no special hardware are needed. A Python script sweeps all parameter combinations and collects the logs for analysis.

*Figure: testbed · 2 netns, 1 netem layer, 1 orchestration script*

The figure, titled "The server may send at most 3× the bytes received before validating the client", shows:

```
Client netns                       tc netem                      Server netns
  quic-go client                     over a veth pair              quic-go server
  X25519 / X25519MLKEM768            RTT 20-300 ms                 padded cert 1-20 KB
  qlog measures handshake            packet loss 0-5%              qlog + tcpdump

  Client  --- Initial >= 1,200 B --->  netem  ------------------->  Server
  Client  <------------------------    netem  <-- <= 3x bytes ----  Server
                                                  received

Orchestration script (Python), driving both client and server:
  sweeps size x RTT x packet loss, 20 runs per combination -> CSV -> Pandas
```

The client and server are in two namespaces, and every packet passes through netem; the server is where the 3× limit takes effect.

### 4.4. Measurement

- **Handshake time:** from the first Initial packet until the handshake completes, taken from the client's qlog.
- **Number of RTTs and bytes:** counted from the pcap (tcpdump) and the server's qlog, identifying when the server is blocked by the 3× limit.
- **Statistics:** each combination is run 20 times; the median, p95 and 95% confidence interval are reported.

## 5. Technologies

All tools are open source and run on a single Linux virtual machine. Unlike the previous version, the project no longer depends on the QUIC stack supporting ML-DSA certificates.

| Component | Main tool | Fallback |
|---|---|---|
| QUIC stack | quic-go (uses Go's crypto/tls, X25519MLKEM768 available since Go 1.24) | aioquic (Python) |
| Padded-certificate generation | Go crypto/x509 (ExtraExtensions) | OpenSSL CLI with an extension config file |
| Measuring real ML-DSA sizes | OpenSSL 3.5+ | liboqs + oqs-provider |
| Network emulation | ip netns + veth + tc netem | Mininet |
| Data collection | qlog, tcpdump, tshark | - |
| Analysis | Python, Pandas, Matplotlib | - |
| Code management | Git + automation scripts | - |

## 6. Experiment scenarios and evaluation metrics

Three scenarios, about 1,640 handshakes in total, run automatically in a few hours on a single machine.

| Scenario | Network conditions | Variables | Number of runs | Answers |
|---|---|---|---|---|
| S1 - Size sweep | RTT 50 ms, no packet loss | Certificate chain 1-20 KB, 1 KB steps; K1 and K2 | 2 × 20 × 20 = 800 | RQ1 |
| S2 - High latency | No packet loss | RTT 20 / 100 / 300 ms; 3 representative sizes (real ECDSA, ML-DSA-44 chain, ML-DSA-65 chain) | 2 × 3 × 3 × 20 = 360 | RQ2 |
| S3 - Packet loss | RTT 100 ms | Packet loss 0 / 1 / 3 / 5%; 3 representative sizes | 2 × 3 × 4 × 20 = 480 | RQ2 |

Evaluation metrics:

- **Handshake time (ms):** median and p95.
- **Number of additional RTTs:** caused by the 3× limit or by retransmissions under packet loss.
- **Handshake bytes:** client → server and server → client directions, compared with the 3× budget.
- **Size threshold (KB):** the smallest size that makes the handshake need an extra RTT, for K1 and K2.

## 7. Five-week plan

By the end of Week 2 there will already be a submittable result (the RQ1 plot on a good network). The following weeks only extend it, so even if there are delays the project still has a deliverable.

| Week | Detailed tasks | Checkpoint (end of week) | If the checkpoint is missed |
|---|---|---|---|
| 1 | Read RFC 9000 §8 and RFC 9001; set up 2 netns + veth + netem, verify with ping/iperf3; write a minimal quic-go client/server; write the padded-certificate generation script; generate real ML-DSA chains with OpenSSL 3.5 to obtain their sizes | Handshake runs between the 2 netns; tcpdump shows the server stops sending when it hits the 3× threshold with a 10 KB certificate | Switch to aioquic; or drop real ML-DSA and use sizes computed from FIPS 204 |
| 2 | Write the Python script that sweeps parameters and parses qlog/pcap into CSV; compute the theoretical threshold; run S1 | Minimum deliverable: plot of number of RTTs and handshake time versus certificate size for K1, K2 | Reduce the number of repetitions from 20 to 10 |
| 3 | Run S2 and S3; check for anomalous data and rerun if needed | Enough data for RQ1 and RQ2 | Drop S3, keep only S2 |
| 4 | Statistical analysis (median, p95, 95% CI); compare the measured threshold with the theoretical model; produce final plots | Final set of plots and result tables | - |
| 5 | Write the report and configuration recommendations; clean up the repo and README; prepare slides and demo | Submit report, slides, repository | - |

## 8. Expected results

The project delivers three products; the specific numbers will be determined by the experiments.

1. An open-source testbed, reproducible with a single command, for measuring the effect of certificate size on QUIC.
2. Quantitative results:
   - Plots of the number of RTTs and handshake time versus certificate size, for X25519 and X25519MLKEM768.
   - The measured size threshold, compared with the theoretical threshold.
   - The additional latency as a function of RTT and packet loss rate.
3. Configuration recommendations for server operators: how many bytes the certificate chain should be kept under, and when to consider certificate compression or dropping intermediate certificates.

**Hypotheses to be tested:** current ECDSA certificates are below the threshold; ML-DSA chains exceed the threshold and cost at least one extra RTT; the hybrid ClientHello pushes the threshold up by about a factor of two, but not enough for an ML-DSA-65 chain.

## 9. Risks and mitigation

The biggest risk of the previous version (the QUIC stack not yet supporting ML-DSA certificates) has been removed thanks to the padded-certificate technique. The remaining risks all have mitigations that do not compromise the research questions.

| Risk | Likelihood | Mitigation |
|---|---|---|
| quic-go coalesces/packs packets differently than expected, making the 3× threshold hard to read | Medium | Read the server's qlog (which explicitly records the blocked state); cross-check with aioquic |
| The qlog/pcap parsing script takes more time than expected | Medium | Use the handshake time measured by the client itself as the main metric; count RTTs from qlog later |
| netem is inaccurate | Low | Verify with ping and iperf3 before each measurement run |
| Lack of time | Low | A minimum deliverable already exists from Week 2; cut S3 or reduce the number of repetitions |

## 10. References

1. RFC 9000 - QUIC: A UDP-Based Multiplexed and Secure Transport (IETF, 2021), in particular §8.1 Address Validation.
2. RFC 9001 - Using TLS to Secure QUIC (IETF, 2021).
3. RFC 9002 - QUIC Loss Detection and Congestion Control (IETF, 2021).
4. RFC 8879 - TLS Certificate Compression (IETF, 2020).
5. NIST FIPS 203 - Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM), 2024.
6. NIST FIPS 204 - Module-Lattice-Based Digital Signature Standard (ML-DSA), 2024.
7. IETF draft-ietf-tls-ecdhe-mlkem - Post-quantum hybrid ECDHE-MLKEM Key Agreement for TLS 1.3.
8. M. Nawrocki, P. Fotouhi Tehrani, R. Hiesgen, J. Mücke, T. C. Schmidt, M. Wählisch - On the Interplay between TLS Certificates and QUIC Performance. ACM CoNEXT 2022, pp. 204–213.
9. M. Kempf, N. Gauder, B. Jaeger, J. Zirngibl, G. Carle - A Quantum of QUIC: Dissecting Cryptography with Post-Quantum Insights. IFIP Networking 2024, pp. 195–203.
10. D. Sikeridis, P. Kampanakis, M. Devetsikiotis - Post-Quantum Authentication in TLS 1.3: A Performance Study. NDSS 2020.
11. B. Westerbaan - Sizing Up Post-Quantum Signatures. Cloudflare Blog, 11/2021.
12. Kubernetes Blog - Post-Quantum Cryptography in Kubernetes (7/2025): X25519MLKEM768 default in Go 1.24.
