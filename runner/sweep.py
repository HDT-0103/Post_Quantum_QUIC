#!/usr/bin/env python3
"""Run a measurement campaign inside the netns testbed (Linux, root).

For every network condition x server variant x certificate size x key-exchange
group it runs `reps` full handshakes and appends one JSON object per handshake
to <out>/runs.jsonl. qlog files land in <out>/qlog/ and are joined to runs by
ODCID in analysis/parse_qlog.py.

    sudo .venv/bin/python runner/sweep.py S1
    sudo .venv/bin/python runner/sweep.py S1 --reps 3 --quick     # smoke run
"""
from __future__ import annotations

import argparse
import itertools
import json
import os
import random
import re
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
NS_C, NS_S = "pq-client", "pq-server"
SERVER_ADDR = "10.10.0.2:4433"
ENV = {**os.environ, "QUIC_GO_DISABLE_GSO": "true", "QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING": "true"}


def kb_range(lo: int, hi: int, step: int) -> list[int]:
    return list(range(lo, hi + 1, step))


# Real chain sizes (Certificate + CertificateVerify) are read from
# results/real_chains/real_chain_sizes.csv so S2/S3 use exactly those sizes.
def real_sizes() -> dict[str, int]:
    out = {}
    p = REPO / "results/real_chains/real_chain_sizes.csv"
    for line in p.read_text().splitlines()[1:]:
        cols = line.split(",")
        out[cols[0]] = int(cols[-1])
    return out


@dataclass
class Scenario:
    name: str
    sizes: list[int]
    rtts: list[float]
    losses: list[float]
    reps: int
    groups: list[str] = field(default_factory=lambda: ["x25519", "mlkem"])
    servers: list[str] = field(default_factory=lambda: ["server"])
    timeout: str = "30s"


def scenarios(args) -> list[Scenario]:
    rs = real_sizes()
    rep_sizes = [rs["ECDSA-P256"], rs["ML-DSA-44"], rs["ML-DSA-65"]]
    s = {
        # S1: coarse sweep 1-20 KB (step 1 KB), 50 ms, no loss  -> RQ1
        "S1": [
            Scenario("S1-coarse", kb_range(1000, 20000, 1000), [50], [0], args.reps or 20),
            # fine sweep around both predicted thresholds (K1 ~3.4 KB, K2 ~6.1 KB)
            Scenario("S1-fine", kb_range(2560, 4480, 128) + kb_range(5120, 7040, 128), [50], [0], args.reps or 10),
            # edge: 16 B steps across both predicted thresholds; the GREASE transport
            # parameter makes the threshold a ~16 B wide band rather than a point
            Scenario("S1-edge", kb_range(3442 - 64, 3442 + 64, 16) + kb_range(6060 - 64, 6060 + 64, 16), [50], [0], args.reps or 20),
            # control: same coarse grid with the 3x limit disabled in the server
            Scenario("S1-noamp", kb_range(1000, 20000, 1000), [50], [0], args.reps or 5, servers=["server-noamp"]),
        ],
        # S2/S3 also run the no-3x control server, so the latency cost of the limit
        # is measured directly (server - server-noamp) under every condition
        "S2": [Scenario("S2", rep_sizes, [20, 100, 300], [0], args.reps or 20,
                        servers=["server", "server-noamp"])],
        "S3": [Scenario("S3", rep_sizes, [100], [0, 1, 3, 5], args.reps or 100, timeout="60s",
                        servers=["server", "server-noamp"])],
        # Week 4: size sweep at 300 ms to test the model's probe top-up tiers
        # (1 RTT / 1 RTT + 200 ms / race / 2 RTT, analysis/model.py handshake_rtts)
        "S2-sweep": [Scenario("S2-sweep", kb_range(1000, 16000, 500), [300], [0], args.reps or 10)],
    }[args.scenario]
    if args.quick:  # a few points from each sub-scenario, for a smoke test
        for sc in s:
            sc.sizes = sc.sizes[:: max(1, len(sc.sizes) // 3)]
    return s


def sh(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, check=True, text=True, env=ENV, **kw)


def ns(name: str, *cmd: str) -> list[str]:
    return ["ip", "netns", "exec", name, *cmd]


def netem(rtt: float, loss: float) -> float:
    """Apply rtt/loss; return the ping-measured RTT (measured before loss is applied)."""
    sh([str(REPO / "scripts/netem.sh"), "set", str(rtt), "0"], capture_output=True)
    out = sh(ns(NS_C, "ping", "-c", "20", "-i", "0.05", "-q", "10.10.0.2"), capture_output=True).stdout
    avg = float(re.search(r"= [\d.]+/([\d.]+)/", out).group(1))
    sh([str(REPO / "scripts/netem.sh"), "set", str(rtt), str(loss)], capture_output=True)
    return avg


def cert_dir(auth: int) -> Path:
    d = REPO / "certs/sweep" / f"auth_{auth}"
    if not (d / "sizes.json").exists():
        sh([str(REPO / "bin/certgen"), "-out", str(d), "-target-auth", str(auth)], capture_output=True)
    return d


class Server:
    def __init__(self, binary: str, certdir: Path, qlogdir: Path):
        env = {**ENV, "QLOGDIR": str(qlogdir)}
        self.p = subprocess.Popen(
            ns(NS_S, str(REPO / "bin" / binary), "-addr", SERVER_ADDR, "-certdir", str(certdir)),
            stderr=subprocess.PIPE, stdout=subprocess.DEVNULL, text=True, env=env)
        line = self.p.stderr.readline()  # "listening on ..."
        if "listening" not in line:
            raise RuntimeError(f"server failed to start: {line}")

    def stop(self):
        self.p.terminate()
        try:
            self.p.wait(5)
        except subprocess.TimeoutExpired:
            self.p.kill()


def run_client(group: str, certdir: Path, n: int, qlogdir: Path, timeout: str) -> list[dict]:
    env = {**ENV, "QLOGDIR": str(qlogdir)}
    p = subprocess.run(
        ns(NS_C, str(REPO / "bin/client"), "-addr", SERVER_ADDR, "-ca", str(certdir / "root.pem"),
           "-group", group, "-n", str(n), "-timeout", timeout, "-gap", "30ms"),
        capture_output=True, text=True, env=env)
    return [json.loads(l) for l in p.stdout.splitlines() if l.strip()]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("scenario", choices=["S1", "S2", "S3", "S2-sweep"])
    ap.add_argument("--reps", type=int, default=0, help="override repetitions per point")
    ap.add_argument("--quick", action="store_true", help="subsample sizes (smoke test)")
    ap.add_argument("--out", type=Path, default=None)
    ap.add_argument("--seed", type=int, default=1)
    args = ap.parse_args()
    if os.geteuid() != 0:
        sys.exit("run as root (netns)")

    tag = args.scenario + ("-quick" if args.quick else "")
    out = args.out or REPO / "results/raw" / f"{tag}_{time.strftime('%Y%m%d-%H%M%S')}"
    qlog = out / "qlog"
    qlog.mkdir(parents=True, exist_ok=True)
    sh([str(REPO / "scripts/build.sh")], capture_output=True)
    sh([str(REPO / "scripts/netns.sh"), "up"], capture_output=True)
    (out / "env.txt").write_text(sh([str(REPO / "scripts/record_env.sh")], capture_output=True).stdout)

    rng = random.Random(args.seed)
    plan = scenarios(args)
    total = sum(len(sc.sizes) * len(sc.rtts) * len(sc.losses) * len(sc.groups) * len(sc.servers) * sc.reps for sc in plan)
    print(f"{tag}: {total} handshakes -> {out}", flush=True)
    (out / "plan.json").write_text(json.dumps([sc.__dict__ for sc in plan], indent=1))

    done, t_start = 0, time.time()
    with open(out / "runs.jsonl", "a") as f:
        for sc in plan:
            for rtt, loss in itertools.product(sc.rtts, sc.losses):
                ping_rtt = netem(rtt, loss)
                for server in sc.servers:
                    sizes = sc.sizes[:]
                    rng.shuffle(sizes)  # avoid confounding size with time drift
                    for auth in sizes:
                        cd = cert_dir(auth)
                        sizes_json = json.loads((cd / "sizes.json").read_text())
                        srv = Server(server, cd, qlog)
                        try:
                            groups = sc.groups[:]
                            rng.shuffle(groups)
                            for g in groups:
                                # +1 warm-up handshake per client process, flagged and dropped later
                                for r in run_client(g, cd, sc.reps + 1, qlog, sc.timeout):
                                    r.update(scenario=sc.name, server=server, netem_rtt_ms=rtt,
                                             loss_pct=loss, ping_rtt_ms=ping_rtt,
                                             auth_target=auth, auth_bytes=sizes_json["auth_bytes_est"],
                                             certificate_msg=sizes_json["certificate_msg"],
                                             warmup=r["run"] == 0)
                                    f.write(json.dumps(r) + "\n")
                                done += sc.reps
                        finally:
                            srv.stop()
                        f.flush()
                        el = time.time() - t_start
                        print(f"  [{sc.name}] rtt={rtt} loss={loss} {server} auth={auth}: "
                              f"{done}/{total} ({el:.0f}s, eta {el / max(done, 1) * (total - done):.0f}s)", flush=True)

    sh([str(REPO / "scripts/netem.sh"), "clear"], capture_output=True)
    owner = os.environ.get("SUDO_USER")
    if owner:
        for p in [out, REPO / "certs", REPO / "bin", REPO / "build"]:
            shutil.chown(p, owner, owner)
            for sub in p.rglob("*"):
                shutil.chown(sub, owner, owner)
    print(f"done in {time.time() - t_start:.0f}s -> {out}")


if __name__ == "__main__":
    main()
