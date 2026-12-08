# When Certificates Outgrow the Budget

How post-quantum certificate size affects QUIC handshake latency under the 3× anti-amplification
limit (RFC 9000 §8.1). Bonus project for Advanced Computer Networks (CSC11004).

| Deliverable | Where |
|---|---|
| Report (PDF, 9 pages) | [report/report.pdf](report/report.pdf), source [report/report.tex](report/report.tex) |
| Slides (PDF, 17 pages) | [report/slides.pdf](report/slides.pdf), source [report/slides.tex](report/slides.tex) |
| Final results tables (with 95% CIs) | [results/final/tables.md](results/final/tables.md), CSVs in `results/final/` |
| Figures | `results/figures/*.{png,pdf}` |
| Original proposal | [docs/proposal.md](docs/proposal.md) (English), [docs/proposal-vi.pdf](docs/proposal-vi.pdf) (Vietnamese original) |
| Weekly log | [docs/weekly-log.md](docs/weekly-log.md) |
| Project summary page (open in a browser) | [docs/summary.html](docs/summary.html) |

## Key results

Measured over 27,700 handshakes (quic-go v0.65.0, two network namespaces + `tc netem`), with padded
ECDSA chains and real ML-DSA chains. $A$ = Certificate + CertificateVerify bytes.

| | K1 X25519 | K2 X25519MLKEM768 |
|---|---:|---:|
| 3× budget (client pads datagrams to 1,280 B) | 3,840 B | 7,680 B |
| **1-RTT threshold, model** | **3,442 B** | **6,060 B** |
| Measured threshold (last 1 RTT → first 2 RTT) | 3,426 → 3,456 B | 6,045 → 6,076 B |
| Proposal's model (for comparison) | 3,350 B | 5,862 B |

- **RQ1:** the hybrid ClientHello doubles the budget but the threshold rises only 76%, because the
  hybrid ServerHello is 1,088 B larger and no longer fits in the first datagram.
  - The ECDSA chain (1,033 B) is far below the threshold.
  - ML-DSA-44 (10,572 B) and ML-DSA-65 (14,519 B) exceed the threshold with both K1 and K2.
  - ML-DSA-87 (19,753 B) cannot complete a handshake, because quic-go rejects more than 16 KiB of
    CRYPTO data.
- **RQ2, high RTT:** above the threshold, the handshake costs exactly one extra RTT when RTT ≤ 200 ms.
  At 300 ms it costs only 200 ms more, because the client's first PTO (200 ms) resends the Initial
  and incidentally tops up the budget.
- **RQ2, loss:** at 100 ms RTT with 1–5% loss, the median cost is still 1 RTT (15/16 cells) and the
  mean cost is 81–140 ms.
  - A blocked server cannot retransmit, so when the ServerHello datagram or the client's ACK is
    lost, it stays "deaf" until the client's PTO expires.
  - This happens in 1.9 / 5.4 / 8.8% of handshakes (model: 1 − (1 − p)²) and adds 1–2 RTT to the p95.
- **The model** ([analysis/model.py](analysis/model.py)) matches 209/209 no-loss cells, including
  the out-of-sample check at 300 ms RTT.

## Reproducing

You need a Mac (or Linux) for development and a Linux VM for measurements (`ip netns`, `tc netem`).
The commands below run on the Mac; everything in the VM goes over ssh.

| Command | What it does | Time |
|---|---|---|
| `make verify` | testbed checks: netem delay/loss, iperf3, 1/2-RTT handshakes, pcap shows the 3× wall | 2 min |
| `make campaigns` | runs S1, S2, S2-sweep, S3, S3b in the VM, parses qlogs, fetches results | about 3 h |
| `make analyze` | figures, summary tables, final tables with CIs, model check | 3 min |
| `make report` | `report/report.pdf` and `report/slides.pdf` (needs xelatex) | 1 min |
| `make demo` | live demo in the VM (`RTT=300` shows the budget top-up) | 1 min |
| **`make reproduce`** | all of the above, from testbed checks to PDFs | about 3 h |

Partial run: `make campaigns CAMPAIGNS="S2 S3"`. Different VM: `make verify VM_HOST=user@<ip>`.

### First-time setup

**1. In the Kali VM** (once, needs the sudo password): enable SSH and authorize the Mac's key.

```bash
sudo systemctl enable --now ssh
mkdir -p ~/.ssh && chmod 700 ~/.ssh
echo '<contents of the Mac's ~/.ssh/id_ed25519.pub>' >> ~/.ssh/authorized_keys
chmod 600 ~/.ssh/authorized_keys
```

**2. On the Mac:**

```bash
make sync        # rsync the repo to ~/pqquic in the VM
make provision   # apt (iperf3, tcpdump, tshark, ...), Go 1.27.3 with sha256 check, Python venv, sysctl
make verify      # run all checks, log to results/verify/
```

- `VM_HOST` defaults to `chriss@192.168.125.131`. Get the VM's current IP with
  `vmrun getGuestIPAddress "<.vmx file>"`.
- The VM's login shell is fish, so the Makefile runs every remote command through `bash -lc`.
- Go dependencies are vendored (`vendor/`) because VMware NAT's DNS returns malformed packets that
  Go's resolver rejects; this way the VM builds without network access. After changing
  dependencies, run `go mod vendor` and then `make sync`.
- Results are produced in the VM. `make fetch` pulls `results/` to the Mac (except qlogs, which stay
  in the VM). `make sync` does not overwrite `results/` in the VM.

## Layout

```
cmd/certgen       ECDSA chain root -> intermediate -> leaf; leaf has a padding extension, -target-auth N
cmd/server        minimal quic-go server (QLOGDIR=... writes qlogs); bin/server-noamp = 3x limit off
cmd/client        quic-go client: -group x25519 (K1) | mlkem (K2), prints one JSON line per handshake
internal/certgen  certificate generation and TLS message size accounting
runner/sweep.py   runs one scenario (S1, S2, S2-sweep, S3) in the testbed, in shuffled order
analysis/
  parse_qlog.py   qlog -> handshakes.csv (budget, bytes before blocking, blocked time, PTO, loss)
  model.py        model: thresholds, byte breakdown, PTO budget top-up, "deaf server" probability
  plot_s1.py      S1 figures and summary
  plot_s23.py     S2, S3 figures and summaries
  final.py        final tables with 95% CIs, model check, final figures
scripts/
  provision_kali.sh  one-time VM setup        netns.sh / netem.sh   testbed
  verify_testbed.sh  testbed checks           build.sh              also builds server-noamp
  run_campaigns.sh   all scenarios            demo.sh               live demo
  mldsa_chains.sh    real ML-DSA chains       amp_check.py, record_env.sh
report/           report and slides (LaTeX + PDF)
results/          summaries, final tables, figures, logs; results/raw/ (raw data) is not in git
docs/             proposal, weekly log
```

## Environment used

Fixed variables:
- quic-go **v0.65.0** (vendored), Go **1.27.3** (`toolchain` in go.mod);
- Kali Rolling, kernel 6.18.9, in VMware Fusion (4 vCPU, 8 GB);
- GSO off (`QUIC_GO_DISABLE_GSO=true`) and veth offloads off, so netem handles each packet;
- session tickets and 0-RTT off, so every measurement is a full handshake.

Real ML-DSA chains were generated with OpenSSL 3.6 on the Mac (`make real-sizes`).

**Cleanup at the end:** the lab VM lets `chriss` use sudo without a password
(`/etc/sudoers.d/90-pqquic`); delete this file when the project is over. The VM snapshot
`pre-pqquic-provision` was taken before provisioning and can be used to roll back.
