#!/usr/bin/env python3
"""Figures and summary tables for S2 (RTT) and S3 (loss)  -> RQ2.

usage: python analysis/plot_s23.py --s2 results/raw/S2 --s3 results/raw/S3 [results/raw/S3b ...] [--out results/figures]
(several --s3 campaigns are pooled: S3b adds 400 runs per point to S3's 100)

Both campaigns run every condition against the normal server (3x limit) and the
control server with the limit disabled (server-noamp). The cost of the limit is
the difference between the two, per chain x key exchange x condition. Medians get
a 95% bootstrap confidence interval for that difference.

Writes results/S2_summary.csv, results/S3_summary.csv and
fig_s2_rtt, fig_s3_loss, fig_s3_cost, fig_s3_cdf (.png/.pdf).
"""
from __future__ import annotations

import argparse
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

from plot_s1 import C, GRID, INK, INK2, LABEL, save  # same palette and style as S1

REPO = Path(__file__).resolve().parent.parent
CHAINS = ["ECDSA-P256", "ML-DSA-44", "ML-DSA-65"]
SERVER_LS = {"server": "-", "server-noamp": "--"}
rng = np.random.default_rng(1)


def load(*campaigns: Path) -> pd.DataFrame:
    df = pd.concat([pd.read_csv(c / "handshakes.csv") for c in campaigns], ignore_index=True)
    df = df[~df.warmup].copy()
    sizes = pd.read_csv(REPO / "results/real_chains/real_chain_sizes.csv")
    df["chain"] = df.auth_target.map(dict(zip(sizes.auth_bytes, sizes.alg)))
    df["amp_limited"] = df["amp_limited"].astype("boolean").astype(float)
    return df


def boot_diff(a: np.ndarray, b: np.ndarray, stat, n: int = 2000) -> tuple[float, float]:
    """95% bootstrap CI of stat(a) - stat(b)."""
    if len(a) == 0 or len(b) == 0:
        return np.nan, np.nan
    da = stat(rng.choice(a, (n, len(a))), axis=1)
    db = stat(rng.choice(b, (n, len(b))), axis=1)
    return tuple(np.percentile(da - db, [2.5, 97.5]))


def p95(x, axis=None):
    return np.percentile(x, 95, axis=axis)


def summarize(df: pd.DataFrame, cond: str) -> pd.DataFrame:
    """One row per condition x chain x group: stats for both servers and the cost."""
    rows = []
    for (c, chain, g), d in df.groupby([cond, "chain", "group"]):
        row = dict(chain=chain, group=g, **{cond: c}, ping_rtt_ms=d.ping_rtt_ms.median())
        hs = {}
        for srv, tag in (("server", ""), ("server-noamp", "ctl_")):
            ds = d[d.server == srv]
            ok = ds[ds.ok]
            x = ok.handshake_ms.to_numpy()
            hs[srv] = x
            row.update({f"{tag}n": len(ds), f"{tag}failed": int((~ds.ok).sum()),
                        f"{tag}median_ms": np.median(x) if len(x) else np.nan,
                        f"{tag}p25_ms": np.percentile(x, 25) if len(x) else np.nan,
                        f"{tag}p75_ms": np.percentile(x, 75) if len(x) else np.nan,
                        f"{tag}p95_ms": p95(x) if len(x) else np.nan,
                        f"{tag}mean_ms": x.mean() if len(x) else np.nan,
                        f"{tag}median_rtts": np.median(x) / row["ping_rtt_ms"] if len(x) else np.nan,
                        f"{tag}amp_limited": ok.amp_limited.mean(),
                        # share of handshakes that needed more than one round trip
                        f"{tag}multi_rtt_share": (x > 1.5 * row["ping_rtt_ms"]).mean() if len(x) else np.nan,
                        f"{tag}cli_pto_mean": ok.cli_pto_expired.mean() if "cli_pto_expired" in ok else np.nan})
        a, b = hs["server"], hs["server-noamp"]
        row["cost_median_ms"] = row["median_ms"] - row["ctl_median_ms"]
        row["cost_median_lo"], row["cost_median_hi"] = boot_diff(a, b, np.median)
        row["cost_p95_ms"] = row["p95_ms"] - row["ctl_p95_ms"]
        row["cost_p95_lo"], row["cost_p95_hi"] = boot_diff(a, b, p95)
        row["cost_mean_ms"] = row["mean_ms"] - row["ctl_mean_ms"]
        row["cost_mean_lo"], row["cost_mean_hi"] = boot_diff(a, b, np.mean)
        row["cost_median_rtts"] = row["cost_median_ms"] / row["ping_rtt_ms"]
        rows.append(row)
    out = pd.DataFrame(rows)
    out["chain"] = pd.Categorical(out.chain, CHAINS, ordered=True)
    return out.sort_values([cond, "chain", "group"]).reset_index(drop=True)


def panels(n: int, h: float = 3.4):
    fig, axes = plt.subplots(1, n, figsize=(8.6, h), sharey=True)
    return fig, np.atleast_1d(axes)


def fig_s2(df: pd.DataFrame, out: Path):
    """Handshake time in units of the measured RTT, per chain, vs RTT."""
    fig, axes = panels(3)
    for ax, chain in zip(axes, CHAINS):
        d = df[(df.chain == chain) & df.ok]
        for g in ("x25519", "mlkem"):
            for srv, ls in SERVER_LS.items():
                s = d[(d.group == g) & (d.server == srv)].assign(rtts=lambda x: x.handshake_ms / x.ping_rtt_ms) \
                    .groupby("netem_rtt_ms").rtts.agg(med="median", lo=lambda x: x.quantile(.25),
                                                      hi=lambda x: x.quantile(.75))
                if s.empty:
                    continue
                off = {"x25519": -0.04, "mlkem": 0.04}[g] * (1 if srv == "server" else 2.2)
                xs = np.arange(len(s)) + off
                ax.errorbar(xs, s.med, yerr=[s.med - s.lo, s.hi - s.med], color=C[g], ls=ls,
                            marker="o" if srv == "server" else "s", ms=5 if srv == "server" else 4,
                            mfc=C[g] if srv == "server" else "white", capsize=2, lw=1.6,
                            alpha=1 if srv == "server" else 0.8,
                            label=f"{LABEL[g]}" + ("" if srv == "server" else ", 3× limit off"))
        for k in (1, 2):
            ax.axhline(k, color=INK2, lw=0.8, ls=":", zorder=0)
        ax.set_xticks(range(3), [f"{r:.0f}" for r in sorted(d.netem_rtt_ms.unique())])
        ax.set(title=chain, xlabel="netem RTT (ms)")
    axes[0].set(ylabel="Handshake time ÷ measured RTT\n(median, IQR)", ylim=(0, 2.6))
    h, l = axes[0].get_legend_handles_labels()
    fig.legend(h, l, loc="lower center", ncol=4, fontsize=8, bbox_to_anchor=(0.5, -0.08))
    fig.suptitle("S2: handshake time vs. RTT (no loss)", fontweight="bold")
    save(fig, out / "fig_s2_rtt")


def fig_s3_loss(summary: pd.DataFrame, out: Path):
    """Median and p95 handshake time vs. loss, 3x server vs. control."""
    fig, axes = panels(3, 3.6)
    for ax, chain in zip(axes, CHAINS):
        s = summary[summary.chain == chain]
        for g in ("x25519", "mlkem"):
            t = s[s.group == g]
            ax.plot(t.loss_pct, t.median_ms, color=C[g], marker="o", ms=5, label=f"{LABEL[g]}: median")
            ax.plot(t.loss_pct, t.p95_ms, color=C[g], marker="^", ms=5, ls=":", label=f"{LABEL[g]}: p95")
            ax.plot(t.loss_pct, t.ctl_median_ms, color=C[g], ls="--", alpha=0.6, lw=1.2,
                    label=f"{LABEL[g]}: median, 3× limit off")
        rtt = s.ping_rtt_ms.median()
        for k in (1, 2):
            ax.axhline(k * rtt, color=INK2, lw=0.8, ls=":", zorder=0)
        ax.set_xticks([0, 1, 3, 5])
        ax.set(title=chain, xlabel="Loss per direction (%)")
    axes[0].set(ylabel="Handshake time (ms)")
    axes[0].set_ylim(0, None)
    h, l = axes[0].get_legend_handles_labels()
    fig.legend(h, l, loc="lower center", ncol=3, fontsize=8, bbox_to_anchor=(0.5, -0.12))
    fig.suptitle(f"S3: handshake time vs. loss (RTT {rtt:.0f} ms)", fontweight="bold")
    save(fig, out / "fig_s3_loss")


def fig_s3_cost(summary: pd.DataFrame, out: Path):
    """Cost of the 3x limit (server - control), median and mean, with bootstrap CIs.
    (p95 is in the summary CSV but not plotted: with 100 runs it rests on ~5 handshakes
    and loss recovery moves it in whole PTO steps, so its CI spans +-300 ms.)"""
    fig, axes = plt.subplots(1, 2, figsize=(8.6, 3.6), sharey=True)
    for ax, (stat, title) in zip(axes, (("median", "Median"), ("mean", "Mean"))):
        width = 0.13
        for i, chain in enumerate(CHAINS):
            for j, g in enumerate(("x25519", "mlkem")):
                t = summary[(summary.chain == chain) & (summary.group == g)]
                x = np.arange(len(t)) + (i * 2 + j - 2.5) * width
                y = t[f"cost_{stat}_ms"].to_numpy()
                err = [y - t[f"cost_{stat}_lo"].to_numpy(), t[f"cost_{stat}_hi"].to_numpy() - y]
                ax.bar(x, y, width * 0.9, color=C[g], alpha=[0.35, 0.65, 1][i], edgecolor="none",
                       label=f"{chain}, {LABEL[g].split()[0]}")
                ax.errorbar(x, y, yerr=err, fmt="none", ecolor=INK2, lw=0.8, capsize=1.5)
        rtt = summary.ping_rtt_ms.median()
        ax.axhline(rtt, color=INK2, lw=0.8, ls=":")
        ax.text(-0.45, rtt + 4, "1 RTT", fontsize=8, color=INK2, ha="left")
        ax.axhline(0, color=INK2, lw=0.8)
        ax.set_xticks(range(4), ["0%", "1%", "3%", "5%"])
        ax.set(title=title, xlabel="Loss per direction")
    axes[0].set_ylabel("Extra handshake time from the 3× limit (ms)\n(3× server − control, 95% CI)")
    h, l = axes[0].get_legend_handles_labels()
    fig.legend(h, l, loc="lower center", ncol=3, fontsize=8, bbox_to_anchor=(0.5, -0.12))
    fig.suptitle("S3: what the 3× limit costs under loss", fontweight="bold")
    save(fig, out / "fig_s3_cost")


def fig_s3_cdf(df: pd.DataFrame, out: Path, chain: str = "ML-DSA-44"):
    d = df[(df.chain == chain) & df.ok]
    losses = sorted(d.loss_pct.unique())
    fig, axes = plt.subplots(1, len(losses), figsize=(8.6, 3.2), sharey=True, sharex=True)
    xmax = d.handshake_ms.quantile(0.99) * 1.05
    for ax, loss in zip(np.atleast_1d(axes), losses):
        for g in ("x25519", "mlkem"):
            for srv, ls in SERVER_LS.items():
                x = np.sort(d[(d.loss_pct == loss) & (d.group == g) & (d.server == srv)].handshake_ms)
                if len(x):
                    ax.step(x, np.arange(1, len(x) + 1) / len(x), where="post", color=C[g], ls=ls,
                            lw=1.6, alpha=1 if srv == "server" else 0.7,
                            label=f"{LABEL[g]}" + ("" if srv == "server" else ", 3× limit off"))
        ax.set(title=f"loss {loss:g}%", xlim=(0, xmax), xlabel="Handshake time (ms)")
    np.atleast_1d(axes)[0].set_ylabel("CDF")
    h, l = np.atleast_1d(axes)[0].get_legend_handles_labels()
    fig.legend(h, l, loc="lower center", ncol=4, fontsize=8, bbox_to_anchor=(0.5, -0.1))
    fig.suptitle(f"S3: distribution of handshake time, {chain} chain", fontweight="bold")
    save(fig, out / "fig_s3_cdf")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--s2", type=Path)
    ap.add_argument("--s3", type=Path, nargs="+")
    ap.add_argument("--out", type=Path, default=REPO / "results/figures")
    a = ap.parse_args()
    a.out.mkdir(parents=True, exist_ok=True)
    pd.set_option("display.width", 200)
    cols = ["chain", "group", "n", "failed", "median_ms", "p95_ms", "ctl_median_ms", "ctl_p95_ms",
            "cost_median_ms", "cost_mean_ms", "cost_mean_lo", "cost_mean_hi", "multi_rtt_share",
            "ctl_multi_rtt_share", "cli_pto_mean"]
    if a.s2:
        df = load(a.s2)
        s = summarize(df, "netem_rtt_ms")
        s.to_csv(REPO / "results/S2_summary.csv", index=False)
        fig_s2(df, a.out)
        print("S2\n" + s[["netem_rtt_ms", "ping_rtt_ms", "median_rtts", "ctl_median_rtts", *cols]]
              .round(2).to_string(index=False))
    if a.s3:
        df = load(*a.s3)
        s = summarize(df, "loss_pct")
        s.to_csv(REPO / "results/S3_summary.csv", index=False)
        fig_s3_loss(s, a.out)
        fig_s3_cost(s, a.out)
        fig_s3_cdf(df, a.out)
        print("S3\n" + s[["loss_pct", *cols]].round(1).to_string(index=False))


if __name__ == "__main__":
    main()
