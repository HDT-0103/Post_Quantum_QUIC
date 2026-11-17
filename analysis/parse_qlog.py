#!/usr/bin/env python3
"""Join runs.jsonl with the client/server qlog files and write handshakes.csv.

Per handshake (server qlog):
  client_flight_bytes  bytes the server received before its first CRYPTO packet
  ch_bytes             ClientHello size (Initial CRYPTO bytes in that flight)
  budget               3 x client_flight_bytes
  srv_flight1_bytes    bytes the server sent before the client's next packet arrived
  srv_total_bytes      bytes the server sent until handshake_complete
  sh_bytes, srv_hs_crypto   ServerHello size; Handshake-level TLS bytes (EE..Finished)
  amp_limited          new Handshake CRYPTO data was sent only after the client's
                       next packet arrived (i.e. the server had stalled)
  crypto_retx          retransmitted CRYPTO frames (loss scenarios)
  srv_pto_expired, srv_lost   PTO timer expiries / packets declared lost (server)
  srv_wait_ms          first CRYPTO packet sent -> next client packet received (for a
                       server stalled by the 3x limit: how long the stall lasted)
Client qlog: hs_ms_qlog = first Initial sent -> handshake_complete;
  cli_pto_expired, cli_lost, cli_pkts (all until handshake_complete);
  cli_first_pto_ms     time of the first client PTO (probe) after its first packet

usage: python analysis/parse_qlog.py results/raw/S1_xxx [more dirs...]
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pandas as pd


def load_qlog(path: Path) -> list[dict]:
    recs = []
    for x in path.read_text().split("\x1e"):
        if x.strip():
            try:
                recs.append(json.loads(x))
            except json.JSONDecodeError:  # truncated last record (process killed before flush)
                print(f"warning: truncated qlog {path.name}", file=sys.stderr)
                break
    return sorted(recs[1:], key=lambda r: r["time"])  # recs[0] is the file header


def crypto_frames(ev: dict) -> list[tuple[int, int]]:
    return [(f["offset"], f["length"]) for f in ev["data"].get("frames", []) if f["frame_type"] == "crypto"]


def pto_events(evs: list[dict], t_end: float = float("inf")) -> list[dict]:
    return [e for e in evs if e["name"] == "recovery:loss_timer_updated"
            and e["data"].get("event_type") == "expired" and e["time"] <= t_end]


def count_pto(evs: list[dict], t_end: float = float("inf")) -> int:
    return len(pto_events(evs, t_end))


def server_metrics(evs: list[dict]) -> dict:
    sent = [e for e in evs if e["name"] == "transport:packet_sent"]
    recv = [e for e in evs if e["name"] == "transport:packet_received"]
    if not sent:
        return {}
    # the server's flight starts with its first CRYPTO-carrying packet (ServerHello);
    # an ACK-only Initial sent while the 2nd ClientHello datagram is still in flight
    # does not count
    t_first_send = next((e["time"] for e in sent if crypto_frames(e)), sent[0]["time"])
    first_flight = [e for e in recv if e["time"] < t_first_send]
    client_flight = sum(e["data"]["raw"]["length"] for e in first_flight)
    ch = sum(l for e in first_flight if e["data"]["header"]["packet_type"] == "initial" for _, l in crypto_frames(e))
    t_resume = next((e["time"] for e in recv if e["time"] > t_first_send), float("inf"))
    t_done = next((e["time"] for e in evs if e["name"] == "quic:connection_state_updated"
                   and e["data"].get("new") == "handshake_complete"), float("inf"))

    flight1 = sum(e["data"]["raw"]["length"] for e in sent if t_first_send <= e["time"] < t_resume)
    total = sum(e["data"]["raw"]["length"] for e in sent if e["time"] <= t_done)

    hi = {"initial": 0, "handshake": 0}       # highest CRYPTO offset sent so far
    hi_before_resume = 0
    new_after_resume = False
    retx = 0
    for e in sent:
        pt = e["data"]["header"]["packet_type"]
        for off, ln in crypto_frames(e):
            if pt not in hi:
                continue
            if off < hi[pt]:
                retx += 1
            if pt == "handshake" and off + ln > hi[pt] and e["time"] > t_resume:
                new_after_resume = True
            hi[pt] = max(hi[pt], off + ln)
        if e["time"] < t_resume:
            hi_before_resume = hi["handshake"]
    pto = count_pto(evs, t_done)
    lost = sum(1 for e in evs if e["name"] == "recovery:packet_lost" and e["time"] <= t_done)
    return dict(client_flight_bytes=client_flight, ch_bytes=ch, budget=3 * client_flight,
                srv_flight1_bytes=flight1, srv_total_bytes=total,
                sh_bytes=hi["initial"], srv_hs_crypto=hi["handshake"],
                srv_hs_crypto_flight1=hi_before_resume,
                amp_limited=new_after_resume, crypto_retx=retx, srv_pto_expired=pto, srv_lost=lost,
                srv_wait_ms=t_resume - t_first_send if t_resume != float("inf") else None)


def client_metrics(evs: list[dict]) -> dict:
    sent = [e for e in evs if e["name"] == "transport:packet_sent"]
    t_done = next((e["time"] for e in evs if e["name"] == "quic:connection_state_updated"
                   and e["data"].get("new") == "handshake_complete"), None)
    if not sent or t_done is None:
        return {}
    t0 = sent[0]["time"]
    n_init = sum(1 for e in sent if e["data"]["header"]["packet_type"] == "initial" and e["time"] < t_done)
    ptos = pto_events(evs, t_done)
    return dict(hs_ms_qlog=t_done - t0, cli_initial_pkts=n_init,
                cli_pkts=sum(1 for e in sent if e["time"] < t_done),
                cli_pto_expired=len(ptos),
                cli_first_pto_ms=ptos[0]["time"] - t0 if ptos else None,
                cli_lost=sum(1 for e in evs if e["name"] == "recovery:packet_lost" and e["time"] <= t_done))


def parse_dir(d: Path) -> pd.DataFrame:
    rows = []
    for line in (d / "runs.jsonl").read_text().splitlines():
        r = json.loads(line)
        if r.get("odcid"):
            for side, fn in (("server", server_metrics), ("client", client_metrics)):
                q = d / "qlog" / f"{r['odcid']}_{side}.sqlog"
                if q.exists():
                    r.update(fn(load_qlog(q)))
        r["campaign"] = d.name
        rows.append(r)
    df = pd.DataFrame(rows)
    df["ok"] = df["err"].isna() if "err" in df else True
    df["rtt_count"] = (df["hs_ms_qlog"] / df["ping_rtt_ms"]).round().astype("Int64") \
        if "hs_ms_qlog" in df else pd.NA
    return df


def main():
    dirs = [Path(a) for a in sys.argv[1:]]
    if not dirs:
        sys.exit(__doc__)
    for d in dirs:
        df = parse_dir(d)
        df.to_csv(d / "handshakes.csv", index=False)
        ok = df[df.ok & ~df.warmup]
        print(f"{d}: {len(df)} rows ({(~df.ok).sum()} failed, {df.warmup.sum()} warm-up) -> {d / 'handshakes.csv'}")
        if len(ok):
            print(ok.groupby(["scenario", "group"]).agg(n=("run", "size"), amp_limited=("amp_limited", "mean"),
                                                         hs_ms_median=("handshake_ms", "median")).to_string())


if __name__ == "__main__":
    main()
