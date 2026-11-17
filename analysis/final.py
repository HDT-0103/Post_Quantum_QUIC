#!/usr/bin/env python3
"""Week 4: final statistics, model vs. measurement, final figures and tables.

usage: python analysis/final.py [--raw results/raw] [--out results]

Reads results/raw/{S1,S2,S2-sweep,S3,S3b}/handshakes.csv (S2-sweep and S3b optional;
S3 and S3b are pooled). Writes
  results/final/s1_thresholds.csv   measured vs. naive vs. refined threshold
  results/final/model_check.csv     predicted vs. measured handshake time, every cell
  results/final/s3_cells.csv        median / p95 / mean with 95% bootstrap CIs, cost
  results/final/s3_stalls.csv       long-stall rate vs. the model
  results/final/tables.md           the same tables, ready for the report
  results/figures/fig_model_waterfall, fig_model_check, fig_s2_sweep300,
                  fig_s3_decomp, fig_s3_stall  (.png/.pdf)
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
from plot_s1 import C, GRID, INK, INK2, LABEL, save  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
CHAINS = ["ECDSA-P256", "ML-DSA-44", "ML-DSA-65"]
GROUPS = ("x25519", "mlkem")
SHORT = {"x25519": "K1", "mlkem": "K2"}
rng = np.random.default_rng(4)


# ----------------------------------------------------------------------------- data
def load(raw: Path, *names: str) -> pd.DataFrame | None:
    parts = [pd.read_csv(raw / n / "handshakes.csv") for n in names if (raw / n / "handshakes.csv").exists()]
    if not parts:
        return None
    df = pd.concat(parts, ignore_index=True)
    df = df[~df.warmup].copy()
    sizes = pd.read_csv(REPO / "results/real_chains/real_chain_sizes.csv")
    df["chain"] = df.auth_target.map(dict(zip(sizes.auth_bytes, sizes.alg)))
    df["amp_limited"] = df["amp_limited"].astype("boolean").astype(float)
    return df


def boot_ci(x: np.ndarray, stat, n: int = 4000) -> tuple[float, float]:
    if len(x) < 2:
        return (np.nan, np.nan)
    b = stat(rng.choice(x, (n, len(x))), axis=1)
    return tuple(np.percentile(b, [2.5, 97.5]))


def boot_diff(a: np.ndarray, b: np.ndarray, stat, n: int = 4000) -> tuple[float, float]:
    da = stat(rng.choice(a, (n, len(a))), axis=1)
    db = stat(rng.choice(b, (n, len(b))), axis=1)
    return tuple(np.percentile(da - db, [2.5, 97.5]))


def p95(x, axis=None):
    return np.percentile(x, 95, axis=axis)


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (np.nan, np.nan)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (c - h, c + h)


def md_table(df: pd.DataFrame) -> str:
    cols = list(df.columns)
    out = ["| " + " | ".join(cols) + " |", "|" + "|".join("---" for _ in cols) + "|"]
    for _, r in df.iterrows():
        out.append("| " + " | ".join(str(r[c]) for c in cols) + " |")
    return "\n".join(out)


# ------------------------------------------------------------------- RQ1: thresholds
def s1_thresholds(s1: pd.DataFrame) -> pd.DataFrame:
    ok = s1[s1.ok & (s1.server == "server")]
    rows = []
    for g in GROUPS:
        p = model.predict(g)
        frac = ok[ok.group == g].groupby("auth_bytes").amp_limited.mean()
        always = frac[frac == 1].index
        never = frac[(frac == 0) & (frac.index < always.min())].index
        last1, first2 = int(never.max()), int(always.min())
        rows.append({"key exchange": f"{SHORT[g]} {LABEL[g].split()[1]}",
                     "proposal budget (B)": model.FACTOR * model.MIN_INITIAL * model.CLIENT_DATAGRAMS[g],
                     "real budget (B)": p.budget,
                     "naive threshold (B)": p.naive_threshold,
                     "refined threshold (B)": p.threshold,
                     "measured: last 1 RTT (B)": last1, "measured: first 2 RTT (B)": first2,
                     "refined error (B)": p.threshold - (last1 + first2) // 2,
                     "naive error (B)": p.naive_threshold - (last1 + first2) // 2})
    return pd.DataFrame(rows)


def fig_waterfall(out: Path, measured: pd.DataFrame):
    fig, axes = plt.subplots(1, 2, figsize=(8.8, 3.9), sharey=True)
    for ax, g in zip(axes, GROUPS):
        steps = model.waterfall(g)
        names = [n for n, _ in steps] + ["Threshold A* (model)"]
        level, bars = 0, []
        for _, v in steps:
            bars.append((level, v))
            level += v
        bars.append((0, level))
        y = np.arange(len(names))[::-1]
        for yi, (start, v), name in zip(y, bars, names):
            last = name.startswith("Threshold")
            first = name.startswith("Proposal")
            color = C[g] if (last or first) else (INK2 if v < 0 else "#7fb27f")
            ax.barh(yi, v, left=start, color=color, height=0.62, alpha=1 if (last or first) else 0.55, lw=0)
            if v:
                ax.text(start + v + (60 if v > 0 else -60), yi, f"{v:+,}" if not (last or first) else f"{v:,}",
                        va="center", ha="left" if v > 0 else "right", fontsize=8, color=INK)
        m = measured[measured["key exchange"].str.startswith(SHORT[g])].iloc[0]
        lo, hi = m["measured: last 1 RTT (B)"], m["measured: first 2 RTT (B)"]
        ax.axvspan(lo, hi, color=C[g], alpha=0.25, lw=0)
        ax.axvline((lo + hi) / 2, color=C[g], lw=1, ls="--")
        ax.text((lo + hi) / 2, y[0] + 0.55, f"measured\n{lo:,}–{hi:,} B", fontsize=7.5, color=INK2, ha="center", va="bottom")
        ax.set(title=LABEL[g], xlim=(0, 9200 if g == "mlkem" else 4600), xlabel="Bytes")
        ax.set_yticks(y, names, fontsize=8)
        ax.grid(axis="y", visible=False)
        ax.set_ylim(-0.6, len(names) - 0.1 + 0.9)
    fig.suptitle("Why the threshold sits where it does: proposal budget → model threshold", fontweight="bold")
    save(fig, out / "fig_model_waterfall")


# ---------------------------------------------------- model check: every cell, no loss
def model_check(s1, s2, sweep) -> pd.DataFrame:
    rows = []
    sets = [("S1", s1[s1.server == "server"]), ("S2", s2[s2.server == "server"])]
    if sweep is not None:
        sets.append(("S2-sweep", sweep))
    for name, d in sets:
        d = d[d.loss_pct == 0]
        for (rtt, a, g), x in d.groupby(["netem_rtt_ms", "auth_bytes", "group"]):
            pred = model.handshake_rtts(int(a), g, float(x.ping_rtt_ms.median()))
            okx = x[x.ok]
            rows.append(dict(campaign=name, netem_rtt_ms=rtt, ping_rtt_ms=x.ping_rtt_ms.median(),
                             auth_bytes=a, group=g, n=len(x), failed=int((~x.ok).sum()),
                             pred_best=pred[0] if pred else np.nan, pred_worst=pred[1] if pred else np.nan,
                             pred_fail=pred is None,
                             meas_median_ms=okx.handshake_ms.median() if len(okx) else np.nan,
                             meas_rtts=(okx.handshake_ms / okx.ping_rtt_ms).median() if len(okx) else np.nan,
                             dist_to_threshold=a - model.predict(g).threshold))
    mc = pd.DataFrame(rows)
    # a cell agrees when every handshake fails as predicted, or its median lies within
    # 0.15 RTT (+3 ms processing) of a predicted outcome
    tol = 0.15 + 3 / mc.ping_rtt_ms
    within = lambda p: (mc.meas_rtts - p).abs() <= tol
    mc["agrees"] = np.where(mc.pred_fail, mc.failed == mc.n,
                            within(mc.pred_best) | within(mc.pred_worst)
                            | ((mc.meas_rtts >= mc.pred_best - tol) & (mc.meas_rtts <= mc.pred_worst + tol)))
    return mc


def fig_model_check(mc: pd.DataFrame, out: Path):
    d = mc[~mc.pred_fail & (mc.dist_to_threshold.abs() > 32)]
    fig, ax = plt.subplots(figsize=(5.6, 5.0))
    marker = {"S1": "o", "S2": "s", "S2-sweep": "D"}
    for camp, x in d.groupby("campaign"):
        for g in GROUPS:
            xx = x[x.group == g]
            if xx.empty:
                continue
            pred_ms = (xx.pred_best + xx.pred_worst) / 2 * xx.ping_rtt_ms
            ax.errorbar(pred_ms, xx.meas_median_ms,
                        xerr=[(xx.pred_best - (xx.pred_best + xx.pred_worst) / 2).abs() * xx.ping_rtt_ms,
                              (xx.pred_worst - (xx.pred_best + xx.pred_worst) / 2).abs() * xx.ping_rtt_ms],
                        fmt=marker[camp], color=C[g], ms=5, alpha=0.75, mfc=C[g] if camp != "S2-sweep" else "white",
                        elinewidth=0.8, capsize=2, label=f"{camp}, {SHORT[g]}")
    lim = (15, 800)
    ax.plot(lim, lim, color=INK2, lw=0.8, ls="--", zorder=0)
    ax.set(xscale="log", yscale="log", xlim=lim, ylim=lim, xlabel="Model: predicted handshake time (ms)",
           ylabel="Measured median handshake time (ms)",
           title="Model vs. measurement, every no-loss cell")
    ticks = [20, 50, 100, 200, 500]
    ax.set_xticks(ticks, [str(t) for t in ticks])
    ax.set_yticks(ticks, [str(t) for t in ticks])
    ax.minorticks_off()
    ax.legend(fontsize=7.5, ncol=2, loc="upper left")
    agree = d.agrees.mean()
    ax.text(0.98, 0.03, f"{d.agrees.sum()}/{len(d)} cells agree ({agree:.0%})\n"
            "cells within 32 B of a threshold left out\nhorizontal bars: PTO race (best–worst)",
            transform=ax.transAxes, ha="right", va="bottom", fontsize=7.5, color=INK2)
    save(fig, out / "fig_model_check")


def fig_sweep300(sweep: pd.DataFrame, out: Path):
    fig, axes = plt.subplots(1, 2, figsize=(8.8, 3.7), sharey=True)
    rtt = sweep.ping_rtt_ms.median()
    grid = np.arange(1000, 16501, 25)
    for ax, g in zip(axes, GROUPS):
        d = sweep[(sweep.group == g)]
        ok = d[d.ok]
        ax.scatter(ok.auth_bytes / 1000 + rng.uniform(-0.06, 0.06, len(ok)), ok.handshake_ms / ok.ping_rtt_ms,
                   s=9, color=C[g], alpha=0.35, lw=0, label="each handshake")
        med = ok.groupby("auth_bytes").apply(lambda x: (x.handshake_ms / x.ping_rtt_ms).median())
        ax.plot(med.index / 1000, med.values, "o", color=C[g], ms=4.5, label="median")
        pred = [model.handshake_rtts(int(a), g, rtt) for a in grid]
        best = [p[0] if p else np.nan for p in pred]
        worst = [p[1] if p else np.nan for p in pred]
        ax.plot(grid / 1000, worst, color=INK, lw=1.2, drawstyle="steps-post", label="model (server wins PTO race)")
        ax.plot(grid / 1000, best, color=INK, lw=1.2, ls=":", drawstyle="steps-post", label="model (client probe first)")
        lim = model.max_auth_bytes() / 1000
        ax.axvspan(lim, 16.5, color=GRID, alpha=0.7, lw=0)
        fails = d[~d.ok].groupby("auth_bytes").size()
        if len(fails):
            ax.text((lim + 16.5) / 2, 0.55, "rejected\n(16 KiB)", ha="center", fontsize=7.5, color=INK2)
        lose, win = model.topup_thresholds(g)
        for v in (model.predict(g).threshold, lose, win):
            ax.axvline(v / 1000, color=INK2, lw=0.6, ls="-.", zorder=0)
        ax.set(title=LABEL[g], xlabel="Authentication bytes (KB)", xlim=(0.5, 16.5))
        for k, lab in ((1, "1 RTT"), (1 + model.PTO_INIT_MS / rtt, "1 RTT + 200 ms"), (2, "2 RTT")):
            ax.text(0.6, k + 0.03, lab, fontsize=7.5, color=INK2, va="bottom")
    axes[0].set(ylabel="Handshake time ÷ measured RTT", ylim=(0.4, 2.4))
    h, l = axes[0].get_legend_handles_labels()
    fig.legend(h, l, loc="lower center", ncol=4, fontsize=8, bbox_to_anchor=(0.5, -0.09))
    fig.suptitle(f"S2-sweep: the client's probe top-up at RTT {rtt:.0f} ms, measured vs. model", fontweight="bold")
    save(fig, out / "fig_s2_sweep300")


# ---------------------------------------------------------------------- RQ2: loss
def s3_cells(s3: pd.DataFrame) -> pd.DataFrame:
    rows = []
    for (loss, chain, g), d in s3.groupby(["loss_pct", "chain", "group"]):
        r = dict(loss_pct=loss, chain=chain, group=SHORT[g])
        xs = {}
        for srv, tag in (("server", ""), ("server-noamp", "ctl_")):
            x = d[(d.server == srv) & d.ok].handshake_ms.to_numpy()
            xs[srv] = x
            r[f"{tag}n"] = int((d.server == srv).sum())
            r[f"{tag}failed"] = int(((d.server == srv) & ~d.ok).sum())
            for stat, f in (("median", np.median), ("p95", p95), ("mean", np.mean)):
                lo, hi = boot_ci(x, f)
                r[f"{tag}{stat}"], r[f"{tag}{stat}_lo"], r[f"{tag}{stat}_hi"] = f(x), lo, hi
        for stat, f in (("median", np.median), ("p95", p95), ("mean", np.mean)):
            r[f"cost_{stat}"] = r[stat] - r[f"ctl_{stat}"]
            r[f"cost_{stat}_lo"], r[f"cost_{stat}_hi"] = boot_diff(xs["server"], xs["server-noamp"], f)
        r["ping_rtt_ms"] = d.ping_rtt_ms.median()
        rows.append(r)
    out = pd.DataFrame(rows)
    out["chain"] = pd.Categorical(out.chain, CHAINS, ordered=True)
    return out.sort_values(["loss_pct", "chain", "group"]).reset_index(drop=True)


def s3_stalls(s3: pd.DataFrame) -> pd.DataFrame:
    d = s3[(s3.server == "server") & s3.ok & (s3.chain != "ECDSA-P256")]  # chains over the threshold
    rows = []
    for loss, x in d.groupby("loss_pct"):
        long = x.srv_wait_ms > 1.5 * x.ping_rtt_ms
        k, n = int(long.sum()), len(x)
        lo, hi = wilson(k, n)
        pred, pred_amp = model.p_deaf_stall(loss / 100)
        rows.append(dict(loss_pct=loss, limited_handshakes=n, long_stalls=k, share=k / n, share_lo=lo, share_hi=hi,
                         model_share=pred, model_share_3x_only=pred_amp,
                         stall_median_ms=x[long].srv_wait_ms.median() if k else np.nan,
                         hs_median_long_ms=x[long].handshake_ms.median() if k else np.nan,
                         hs_median_other_ms=x[~long].handshake_ms.median()))
    return pd.DataFrame(rows)


def fig_s3_decomp(cells: pd.DataFrame, out: Path):
    """Mean handshake time = 1 RTT + loss recovery (control - 1 RTT) + 3x cost (server - control)."""
    fig, axes = plt.subplots(1, 3, figsize=(8.8, 3.6), sharey=True)
    for ax, chain in zip(axes, CHAINS):
        t = cells[cells.chain == chain]
        x = np.arange(4)
        for j, g in enumerate(("K1", "K2")):
            r = t[t.group == g]
            col = C["x25519" if g == "K1" else "mlkem"]
            xs = x + (j - 0.5) * 0.38
            base = r.ping_rtt_ms.to_numpy()
            rec = (r.ctl_mean - r.ping_rtt_ms).to_numpy()
            amp = r.cost_mean.to_numpy()
            ax.bar(xs, base, 0.34, color=GRID, lw=0, label="1 RTT" if j == 0 else None)
            ax.bar(xs, rec, 0.34, bottom=base, color=col, alpha=0.4, lw=0,
                   label=f"loss recovery ({g})")
            ax.bar(xs, amp, 0.34, bottom=base + rec, color=col, lw=0, label=f"3× limit ({g})")
        ax.set_xticks(x, ["0%", "1%", "3%", "5%"])
        ax.set(title=chain, xlabel="Loss per direction")
    axes[0].set_ylabel("Mean handshake time (ms)")
    h, l = axes[0].get_legend_handles_labels()
    fig.legend(h, l, loc="lower center", ncol=5, fontsize=8, bbox_to_anchor=(0.5, -0.1))
    fig.suptitle("S3: where the mean handshake time goes (RTT 100 ms)", fontweight="bold")
    save(fig, out / "fig_s3_decomp")


def fig_s3_stall(st: pd.DataFrame, out: Path):
    fig, ax = plt.subplots(figsize=(5.4, 3.6))
    pgrid = np.linspace(0, 5.5, 50)
    ax.plot(pgrid, [model.p_deaf_stall(p / 100)[0] * 100 for p in pgrid], color=INK, lw=1.4,
            label="model: ServerHello or client ACK lost, 1−(1−p)²")
    ax.plot(pgrid, pgrid, color=INK2, lw=1, ls="--", label="part only the 3× limit pays (client ACK lost), p")
    ax.errorbar(st.loss_pct, st.share * 100, yerr=[(st.share - st.share_lo) * 100, (st.share_hi - st.share) * 100],
                fmt="o", color=C["mlkem"], ms=6, capsize=3, label="measured (95% Wilson CI)")
    ax.set(xlabel="Loss per direction p (%)", ylabel="Stalled handshakes waiting > 1.5 RTT (%)",
           xlim=(-0.2, 5.5), ylim=(0, None), title="S3: how often the stalled server goes deaf")
    ax.legend(fontsize=7.5, loc="upper left")
    save(fig, out / "fig_s3_stall")


# -------------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--raw", type=Path, default=REPO / "results/raw")
    ap.add_argument("--out", type=Path, default=REPO / "results")
    a = ap.parse_args()
    fdir, figs = a.out / "final", a.out / "figures"
    fdir.mkdir(parents=True, exist_ok=True)
    figs.mkdir(parents=True, exist_ok=True)
    pd.set_option("display.width", 220)

    s1, s2 = load(a.raw, "S1"), load(a.raw, "S2")
    sweep, s3 = load(a.raw, "S2-sweep"), load(a.raw, "S3", "S3b")
    md = ["# Final tables (generated by analysis/final.py)\n"]

    th = s1_thresholds(s1)
    th.to_csv(fdir / "s1_thresholds.csv", index=False)
    fig_waterfall(figs, th)
    md += ["## RQ1: threshold, measured vs. model\n", md_table(th), ""]
    wf = pd.DataFrame({SHORT[g]: dict(model.waterfall(g)) for g in GROUPS}).reset_index(names="step")
    md += ["## Threshold decomposition (bytes)\n", md_table(wf), ""]
    print(th.to_string(index=False))

    mc = model_check(s1, s2, sweep)
    mc.to_csv(fdir / "model_check.csv", index=False)
    fig_model_check(mc, figs)
    far = mc[mc.dist_to_threshold.abs() > 32]
    summ = far.groupby("campaign").agg(cells=("agrees", "size"), agree=("agrees", "sum")).reset_index()
    md += ["## Model check (no-loss cells more than 32 B from a threshold)\n", md_table(summ), ""]
    print(summ.to_string(index=False))
    bad = far[~far.agrees]
    if len(bad):
        print("cells that disagree:\n", bad[["campaign", "netem_rtt_ms", "auth_bytes", "group", "pred_best",
                                              "pred_worst", "meas_rtts", "failed", "n"]].to_string(index=False))
    if sweep is not None:
        fig_sweep300(sweep, figs)
    s2c = mc[mc.campaign == "S2"].copy()
    s2c["predicted (RTT)"] = [f"{b:.2f}" if b == w else f"{b:.2f}–{w:.2f}" for b, w in zip(s2c.pred_best, s2c.pred_worst)]
    s2c["measured (RTT)"] = s2c.meas_rtts.round(2)
    md += ["## S2: predicted vs. measured (median, 3× server)\n",
           md_table(s2c[["netem_rtt_ms", "auth_bytes", "group", "predicted (RTT)", "measured (RTT)"]]), ""]

    cells = s3_cells(s3)
    cells.to_csv(fdir / "s3_cells.csv", index=False)
    fig_s3_decomp(cells, figs)
    st = s3_stalls(s3)
    st.to_csv(fdir / "s3_stalls.csv", index=False)
    fig_s3_stall(st, figs)
    f = lambda v, lo, hi: f"{v:.0f} [{lo:.0f}, {hi:.0f}]"
    t3 = pd.DataFrame({
        "loss": cells.loss_pct.astype(str) + "%", "chain": cells.chain.astype(str), "K": cells.group,
        "n": cells.n, "median [CI]": [f(*r) for r in cells[["median", "median_lo", "median_hi"]].to_numpy()],
        "p95 [CI]": [f(*r) for r in cells[["p95", "p95_lo", "p95_hi"]].to_numpy()],
        "control p95 [CI]": [f(*r) for r in cells[["ctl_p95", "ctl_p95_lo", "ctl_p95_hi"]].to_numpy()],
        "cost median [CI]": [f(*r) for r in cells[["cost_median", "cost_median_lo", "cost_median_hi"]].to_numpy()],
        "cost mean [CI]": [f(*r) for r in cells[["cost_mean", "cost_mean_lo", "cost_mean_hi"]].to_numpy()],
        "cost p95 [CI]": [f(*r) for r in cells[["cost_p95", "cost_p95_lo", "cost_p95_hi"]].to_numpy()]})
    md += ["## S3: handshake time and the cost of the 3× limit (ms, 95% bootstrap CI)\n", md_table(t3), ""]
    st_md = st.assign(share=lambda x: (x.share * 100).round(1).astype(str) + "% [" + (x.share_lo * 100).round(1).astype(str)
                      + ", " + (x.share_hi * 100).round(1).astype(str) + "]",
                      model_share=lambda x: (x.model_share * 100).round(1).astype(str) + "%")
    md += ["## S3: stalled server goes deaf (long stalls)\n",
           md_table(st_md[["loss_pct", "limited_handshakes", "long_stalls", "share", "model_share",
                           "stall_median_ms", "hs_median_long_ms", "hs_median_other_ms"]].round(0)), ""]
    print(t3.to_string(index=False))
    print(st.round(3).to_string(index=False))
    (fdir / "tables.md").write_text("\n".join(md) + "\n")
    print("wrote", fdir / "tables.md")


if __name__ == "__main__":
    main()
