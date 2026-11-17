#!/usr/bin/env python3
"""Figures and summary table for S1 (RQ1: where does the 3x limit cost an RTT?).

usage: python analysis/plot_s1.py results/raw/S1 [--out results/figures]
Writes fig_s1_handshake.{png,pdf}, fig_s1_threshold.{png,pdf}, fig_s1_bytes.{png,pdf}
and results/S1_summary.csv.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
import model  # noqa: E402

# Reference palette (dataviz skill, light mode): categorical slots 1-2, text tokens.
C = {"x25519": "#2a78d6", "mlkem": "#eb6834"}
LABEL = {"x25519": "K1 X25519", "mlkem": "K2 X25519MLKEM768"}
INK, INK2, GRID, SURFACE = "#0b0b0b", "#52514e", "#e4e3df", "#fcfcfb"

plt.rcParams.update({
    "figure.facecolor": SURFACE, "axes.facecolor": SURFACE, "savefig.facecolor": SURFACE,
    "axes.edgecolor": INK2, "axes.labelcolor": INK, "xtick.color": INK2, "ytick.color": INK2,
    "axes.spines.top": False, "axes.spines.right": False, "axes.grid": True,
    "grid.color": GRID, "grid.linewidth": 0.8, "font.size": 10, "axes.titlesize": 11,
    "axes.titleweight": "bold", "legend.frameon": False, "lines.linewidth": 2,
})


def real_chains(repo: Path) -> dict[str, int]:
    df = pd.read_csv(repo / "results/real_chains/real_chain_sizes.csv")
    return dict(zip(df.alg, df.auth_bytes))


def mark_reference(ax, chains, ymax, limit):
    for name, a in chains.items():
        ax.axvline(a / 1000, color=INK2, lw=0.8, ls=":", zorder=0)
        ax.text(a / 1000, ymax, name, rotation=90, va="top", ha="right", fontsize=8, color=INK2)
    ax.axvspan(limit / 1000, 20.5, color=GRID, alpha=0.6, zorder=0, lw=0)
    ax.text((limit / 1000 + 20.5) / 2, ymax * 0.55, "quic-go client\nrejects\n(>16 KiB\ncrypto data)",
            ha="center", va="center", fontsize=8, color=INK2)


def fig_handshake(df, chains, out):
    ok = df[df.ok]
    fig, ax = plt.subplots(figsize=(8, 5.2))
    ymax = 140
    mark_reference(ax, chains, ymax, model.max_auth_bytes())
    for g in ("x25519", "mlkem"):
        for server, ls, lab in (("server", "-", LABEL[g]), ("server-noamp", "--", f"{LABEL[g]}, 3× limit off")):
            # the 3x server uses every sub-sweep (fine/edge points sharpen the step)
            d = ok[(ok.group == g) & (ok.server == server)]
            s = d.groupby("auth_bytes").handshake_ms.agg(med="median", lo=lambda x: x.quantile(.25),
                                                         hi=lambda x: x.quantile(.75))
            if s.empty:
                continue
            x = s.index / 1000
            ax.plot(x, s.med, ls=ls, color=C[g], label=lab, marker="o" if ls == "-" else None, ms=4,
                    alpha=1 if ls == "-" else 0.75)
            if ls == "-":
                ax.fill_between(x, s.lo, s.hi, color=C[g], alpha=0.15, lw=0)
        p = model.predict(g)
        ax.axvline(p.threshold / 1000, color=C[g], lw=1, ls="-.", alpha=0.8)
    rtt = ok.ping_rtt_ms.median()
    for k in (1, 2):
        ax.axhline(k * rtt, color=INK2, lw=0.8, ls="--", zorder=0)
        ax.text(15.9, k * rtt - 6, f"{k} × RTT", fontsize=8, color=INK2, ha="right")
    ax.set(xlim=(0, 20.5), ylim=(0, ymax), xlabel="Authentication bytes: Certificate + CertificateVerify (KB)",
           ylabel="Handshake time (ms), median and IQR",
           title=f"S1: handshake time vs. certificate size (RTT {rtt:.0f} ms, no loss)")
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.14), ncol=2, fontsize=8.5)
    ax.text(0, -0.36, "Dash-dot lines: thresholds predicted by analysis/model.py. "
            "Dotted: real chains (leaf + intermediate). Control: 5 reps/point.", transform=ax.transAxes, fontsize=8, color=INK2)
    save(fig, out / "fig_s1_handshake")


def fig_threshold(df, out):
    ok = df[df.ok & (df.server == "server") & df.scenario.isin(["S1-fine", "S1-edge", "S1-coarse"])]
    fig, axes = plt.subplots(1, 2, figsize=(8, 3.4), sharey=True)
    rows = []
    for ax, g in zip(axes, ("x25519", "mlkem")):
        p = model.predict(g)
        lo, hi = p.threshold - 600, p.threshold + 600
        d = ok[(ok.group == g) & ok.auth_bytes.between(lo, hi)]
        frac = d.groupby("auth_bytes").amp_limited.agg(["mean", "size"])
        ax.axvspan(p.threshold - model.EE_JITTER, p.threshold + model.EE_JITTER, color=GRID, lw=0)
        ax.axvline(p.threshold, color=INK2, lw=1, ls="-.")
        ax.text(p.threshold + 20, 0.5, f"model\n{p.threshold} B", fontsize=8, color=INK2, va="center")
        ax.plot(frac.index, frac["mean"], color=C[g], marker="o", ms=4, drawstyle="steps-mid")
        ax.set(title=LABEL[g], xlabel="Authentication bytes (B)", xlim=(lo, hi))
        # measured threshold: last size never limited / first size always limited
        never = frac[frac["mean"] == 0].index
        always = frac[frac["mean"] == 1].index
        below = never[never < (always.min() if len(always) else np.inf)]
        rows.append(dict(group=g, budget=p.budget, model_threshold=p.threshold,
                         naive_threshold=p.naive_threshold,
                         measured_last_1rtt=int(below.max()) if len(below) else None,
                         measured_first_2rtt=int(always.min()) if len(always) else None))
    axes[0].set_ylabel("Share of handshakes stalled by 3× limit")
    axes[0].set_ylim(-0.05, 1.05)
    fig.suptitle("S1: the threshold, measured vs. predicted (16 B steps near the edge)", fontweight="bold")
    save(fig, out / "fig_s1_threshold")
    return pd.DataFrame(rows)


def fig_bytes(df, out):
    ok = df[df.ok & (df.server == "server") & (df.scenario == "S1-coarse")]
    fig, ax = plt.subplots(figsize=(8, 3.8))
    for g in ("x25519", "mlkem"):
        d = ok[ok.group == g].groupby("auth_bytes").agg(f1=("srv_flight1_bytes", "median"),
                                                        tot=("srv_total_bytes", "median"),
                                                        budget=("budget", "median"))
        x = d.index / 1000
        ax.plot(x, d.tot / 1000, color=C[g], ls="--", alpha=0.75, label=f"{LABEL[g]}: all server bytes")
        ax.plot(x, d.f1 / 1000, color=C[g], marker="o", ms=4, label=f"{LABEL[g]}: sent before stalling")
        b = d.budget.iloc[0]
        ax.axhline(b / 1000, color=C[g], lw=0.8, ls=":")
        ax.text(20.3, b / 1000 + 0.2, f"3× budget {b:.0f} B", ha="right", fontsize=8, color=INK2)
    ax.set(xlim=(0, 20.5), xlabel="Authentication bytes (KB)", ylabel="Server bytes, first flight (KB)",
           title="S1: what the server sends before the client's next packet")
    ax.legend(fontsize=8.5, loc="upper left")
    save(fig, out / "fig_s1_bytes")


def save(fig, stem: Path):
    fig.tight_layout()
    for ext in ("png", "pdf"):
        # no timestamps in the files, so a rerun on the same data gives identical figures
        meta = {"CreationDate": None} if ext == "pdf" else {"Software": None}
        fig.savefig(stem.with_suffix(f".{ext}"), dpi=200, bbox_inches="tight", metadata=meta)
    plt.close(fig)
    print("wrote", stem.with_suffix(".png"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("campaign", type=Path)
    ap.add_argument("--out", type=Path, default=Path("results/figures"))
    a = ap.parse_args()
    repo = Path(__file__).resolve().parent.parent
    a.out.mkdir(parents=True, exist_ok=True)
    df = pd.read_csv(a.campaign / "handshakes.csv")
    df = df[~df.warmup]
    df["amp_limited"] = df["amp_limited"].astype("boolean").astype(float)

    fig_handshake(df, real_chains(repo), a.out)
    summary = fig_threshold(df, a.out)
    fig_bytes(df, a.out)

    # failures by size (the 16 KiB crypto-stream limit)
    fails = df[~df.ok].groupby(["group", "auth_bytes"]).size()
    first_fail = {g: int(fails[g].index.min()) if g in fails.index.get_level_values(0) else None
                  for g in ("x25519", "mlkem")}
    summary["first_failing_size"] = summary.group.map(first_fail)
    cs = df[df.ok & (df.server == "server") & (df.scenario == "S1-coarse")]
    summary["ch_bytes_median"] = summary.group.map(cs.groupby("group").ch_bytes.median())
    summary["client_flight_median"] = summary.group.map(cs.groupby("group").client_flight_bytes.median())
    summary["hs_ms_1rtt_median"] = summary.group.map(cs[~cs.amp_limited.astype(bool)].groupby("group").handshake_ms.median())
    summary["hs_ms_2rtt_median"] = summary.group.map(cs[cs.amp_limited.astype(bool)].groupby("group").handshake_ms.median())
    summary.to_csv(repo / "results/S1_summary.csv", index=False)
    print(summary.to_string(index=False))
    print(f"failed handshakes: {(~df.ok).sum()} / {len(df)}; by size:\n{fails.to_string()}")


if __name__ == "__main__":
    main()
