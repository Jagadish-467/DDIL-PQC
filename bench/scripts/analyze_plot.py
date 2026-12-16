#!/usr/bin/env python3
"""Analyze DDIL-PQC experiment CSVs with 95% confidence intervals and generate publication-ready plots."""

import argparse
import math
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

# Exact two-tailed 95% Student-t critical values for df = 1..30 (normal 1.96 above 30)
T_CRIT_95 = {
    1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571,
    6: 2.447, 7: 2.365, 8: 2.306, 9: 2.262, 10: 2.228,
    11: 2.201, 12: 2.179, 13: 2.160, 14: 2.145, 15: 2.131,
    16: 2.120, 17: 2.110, 18: 2.101, 19: 2.093, 20: 2.086,
    25: 2.060, 30: 2.042,
}

PALETTE = ["#2b5c8f", "#e68a00", "#2d9d6b", "#c43c35"]


def t_crit_95(n: int) -> float:
    df = max(1, n - 1)
    if df in T_CRIT_95:
        return T_CRIT_95[df]
    if df < 25:
        return 2.086
    if df < 30:
        return 2.05
    return 1.96


def mean_ci95(series: pd.Series) -> tuple[float, float]:
    vals = series.dropna().to_numpy(dtype=float)
    n = len(vals)
    if n == 0:
        return 0.0, 0.0
    mean = float(np.mean(vals))
    if n == 1:
        return mean, 0.0
    se = float(np.std(vals, ddof=1)) / math.sqrt(n)
    return mean, t_crit_95(n) * se


def clipped_yerr(vals: np.ndarray, cis: np.ndarray, upper: float | None = None) -> np.ndarray:
    lower = np.minimum(vals, cis)
    hi = cis.copy() if upper is None else np.minimum(np.maximum(0.0, upper - vals), cis)
    return np.vstack([np.maximum(0.0, lower), np.maximum(0.0, hi)])


def summarize_csv(csv_path: Path) -> pd.DataFrame:
    df = pd.read_csv(csv_path)
    df["completed_num"] = df["handshake_completed"].astype(float) * 100.0
    rows = []
    group_cols = ["experiment", "condition", "fec_mode", "admission_mode", "recovery_mode"]
    for keys, g in df.groupby(group_cols, sort=False):
        comp_m, comp_ci = mean_ci95(g["completed_num"])
        hs_m, hs_ci = mean_ci95(g.loc[g["handshake_completed"] == True, "handshake_latency_ms"])
        bytes_m, bytes_ci = mean_ci95(g["total_wire_bytes"])
        rej_m, rej_ci = mean_ci95(g["invalid_shard_rejection_rate"] * 100.0)
        p95_m, p95_ci = mean_ci95(g["p95_command_latency_ms"])
        blk_m, blk_ci = mean_ci95(g["blackout_recovery_ms"])
        rows.append({
            "experiment": keys[0],
            "condition": keys[1],
            "fec_mode": keys[2],
            "admission_mode": keys[3],
            "recovery_mode": keys[4],
            "n": len(g),
            "completion_pct": comp_m,
            "completion_ci95": comp_ci,
            "hs_latency_ms": hs_m,
            "hs_latency_ci95": hs_ci,
            "wire_bytes": bytes_m,
            "wire_bytes_ci95": bytes_ci,
            "rejection_pct": rej_m,
            "rejection_ci95": rej_ci,
            "p95_cmd_ms": p95_m,
            "p95_cmd_ci95": p95_ci,
            "blackout_ms": blk_m,
            "blackout_ci95": blk_ci,
            "post_decode_auth_failures_sum": int(g["post_decode_auth_failures"].sum()),
        })
    return pd.DataFrame(rows)


def apply_style(ax: plt.Axes) -> None:
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    ax.set_axisbelow(True)


def plot_e1(summary: pd.DataFrame, out_dir: Path) -> None:
    sub = summary[summary["experiment"] == "E1"].copy()
    if sub.empty:
        return
    conditions = list(dict.fromkeys(sub["condition"]))
    fec_modes = list(dict.fromkeys(sub["fec_mode"]))

    fig, axes = plt.subplots(1, 3, figsize=(15.5, 4.6))
    x = np.arange(len(conditions))
    width = 0.78 / max(1, len(fec_modes))

    for i, mode in enumerate(fec_modes):
        msub = sub[sub["fec_mode"] == mode].set_index("condition").reindex(conditions)
        offset = (i - (len(fec_modes) - 1) / 2) * width
        color = PALETTE[i % len(PALETTE)]

        c_vals = msub["completion_pct"].fillna(0).to_numpy()
        c_cis = msub["completion_ci95"].fillna(0).to_numpy()
        axes[0].bar(
            x + offset, c_vals, width,
            yerr=clipped_yerr(c_vals, c_cis, upper=100.0),
            capsize=3, color=color, edgecolor="white", linewidth=0.5, label=mode,
        )

        l_vals = msub["hs_latency_ms"].fillna(0).to_numpy()
        l_cis = msub["hs_latency_ci95"].fillna(0).to_numpy()
        axes[1].bar(
            x + offset, np.maximum(l_vals, 0.5), width,
            yerr=clipped_yerr(np.maximum(l_vals, 0.5), l_cis),
            capsize=3, color=color, edgecolor="white", linewidth=0.5, label=mode,
        )

        w_vals = msub["wire_bytes"].fillna(0).to_numpy() / 1024.0
        w_cis = msub["wire_bytes_ci95"].fillna(0).to_numpy() / 1024.0
        axes[2].bar(
            x + offset, w_vals, width,
            yerr=clipped_yerr(w_vals, w_cis),
            capsize=3, color=color, edgecolor="white", linewidth=0.5, label=mode,
        )

    axes[0].set_title("E1a: Handshake Completion Rate (95% CI)", fontweight="bold")
    axes[0].set_ylabel("Completion (%)")
    axes[0].set_ylim(0, 112)

    axes[1].set_title("E1b: Handshake Latency (Log Scale)", fontweight="bold")
    axes[1].set_ylabel("Handshake Latency (ms)")
    axes[1].set_yscale("log")
    axes[1].set_ylim(1, 20000)

    axes[2].set_title("E1c: Total Wire Overhead (95% CI)", fontweight="bold")
    axes[2].set_ylabel("Wire Bytes (KiB)")
    axes[2].set_ylim(bottom=0)

    for ax in axes:
        apply_style(ax)
        ax.set_xticks(x)
        ax.set_xticklabels(conditions, rotation=22, ha="right", fontsize=9)

    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="upper center", ncol=len(fec_modes), frameon=False, bbox_to_anchor=(0.5, 1.02))
    fig.tight_layout(rect=[0, 0, 1, 0.93])
    fig.savefig(out_dir / "e1_fec_strategy.png", dpi=200, bbox_inches="tight")
    plt.close(fig)


def plot_e2(summary: pd.DataFrame, out_dir: Path) -> None:
    sub = summary[summary["experiment"] == "E2"].copy()
    if sub.empty:
        return
    conditions = list(dict.fromkeys(sub["condition"]))
    modes = list(dict.fromkeys(sub["admission_mode"]))

    fig, axes = plt.subplots(1, 3, figsize=(14.5, 4.4))
    x = np.arange(len(conditions))
    width = 0.34

    for i, mode in enumerate(modes):
        msub = sub[sub["admission_mode"] == mode].set_index("condition").reindex(conditions)
        offset = (i - 0.5) * width
        color = PALETTE[3 if mode == "post_decode_auth" else 2]

        c_vals = msub["completion_pct"].fillna(0).to_numpy()
        c_cis = msub["completion_ci95"].fillna(0).to_numpy()
        axes[0].bar(
            x + offset, c_vals, width,
            yerr=clipped_yerr(c_vals, c_cis, upper=100.0),
            capsize=3, color=color, edgecolor="white", linewidth=0.5, label=mode,
        )

        f_vals = msub["post_decode_auth_failures_sum"].fillna(0).to_numpy()
        axes[1].bar(
            x + offset, f_vals, width,
            color=color, edgecolor="white", linewidth=0.5, label=mode,
        )

        r_vals = msub["rejection_pct"].fillna(0).to_numpy()
        r_cis = msub["rejection_ci95"].fillna(0).to_numpy()
        axes[2].bar(
            x + offset, r_vals, width,
            yerr=clipped_yerr(r_vals, r_cis, upper=100.0),
            capsize=3, color=color, edgecolor="white", linewidth=0.5, label=mode,
        )

    axes[0].set_title("E2a: Handshake Survival Under Shard Injection", fontweight="bold")
    axes[0].set_ylabel("Completion (%)")
    axes[0].set_ylim(0, 112)

    axes[1].set_title("E2b: Wasted Post-Decode RS+ML-DSA Failures", fontweight="bold")
    axes[1].set_ylabel("Failed Decode / Auth Cycles (Count)")
    axes[1].set_ylim(bottom=0)

    axes[2].set_title("E2c: Pre-Decoder Merkle Rejection Share", fontweight="bold")
    axes[2].set_ylabel("Rejected / Total Shards (%)")
    axes[2].set_ylim(bottom=0)

    for ax in axes:
        apply_style(ax)
        ax.set_xticks(x)
        ax.set_xticklabels(conditions, fontsize=9.5)

    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="upper center", ncol=2, frameon=False, bbox_to_anchor=(0.5, 1.02))
    fig.tight_layout(rect=[0, 0, 1, 0.93])
    fig.savefig(out_dir / "e2_shard_admission.png", dpi=200, bbox_inches="tight")
    plt.close(fig)


def plot_e3(summary: pd.DataFrame, out_dir: Path) -> None:
    sub = summary[summary["experiment"] == "E3"].copy()
    if sub.empty:
        return
    conditions = list(dict.fromkeys(sub["condition"]))
    modes = list(dict.fromkeys(sub["recovery_mode"]))

    fig, axes = plt.subplots(1, 2, figsize=(11.5, 4.4))
    x = np.arange(len(conditions))
    width = 0.34

    for i, mode in enumerate(modes):
        msub = sub[sub["recovery_mode"] == mode].set_index("condition").reindex(conditions)
        offset = (i - 0.5) * width
        color = PALETTE[0 if mode == "retransmit_only" else 2]

        # Plot total recovery / handshake time (uses blackout_ms when > 0 else hs_latency_ms)
        eff_ms = np.where(
            msub["blackout_ms"].fillna(0).to_numpy() > 0,
            msub["blackout_ms"].fillna(0).to_numpy(),
            msub["hs_latency_ms"].fillna(0).to_numpy(),
        )
        eff_ci = np.where(
            msub["blackout_ms"].fillna(0).to_numpy() > 0,
            msub["blackout_ci95"].fillna(0).to_numpy(),
            msub["hs_latency_ci95"].fillna(0).to_numpy(),
        )
        axes[0].bar(
            x + offset, eff_ms, width,
            yerr=clipped_yerr(eff_ms, eff_ci),
            capsize=3, color=color, edgecolor="white", linewidth=0.5, label=mode,
        )

        w_vals = msub["wire_bytes"].fillna(0).to_numpy() / 1024.0
        w_cis = msub["wire_bytes_ci95"].fillna(0).to_numpy() / 1024.0
        axes[1].bar(
            x + offset, w_vals, width,
            yerr=clipped_yerr(w_vals, w_cis),
            capsize=3, color=color, edgecolor="white", linewidth=0.5, label=mode,
        )

    axes[0].set_title("E3a: Recovery Latency (95% CI)", fontweight="bold")
    axes[0].set_ylabel("Recovery / Handshake Latency (ms)")
    axes[0].set_ylim(bottom=0)

    axes[1].set_title("E3b: Total Wire Bytes During Recovery", fontweight="bold")
    axes[1].set_ylabel("Wire Bytes (KiB)")
    axes[1].set_ylim(bottom=0)

    for ax in axes:
        apply_style(ax)
        ax.set_xticks(x)
        ax.set_xticklabels(conditions, rotation=16, ha="right", fontsize=9)

    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="upper center", ncol=2, frameon=False, bbox_to_anchor=(0.5, 1.02))
    fig.tight_layout(rect=[0, 0, 1, 0.93])
    fig.savefig(out_dir / "e3_recovery.png", dpi=200, bbox_inches="tight")
    plt.close(fig)


def main() -> None:
    parser = argparse.ArgumentParser(description="Analyze DDIL-PQC experiment CSVs")
    parser.add_argument("--input", type=Path, default=Path("bench/results"))
    parser.add_argument("--out", type=Path, default=Path("bench/results/plots"))
    args = parser.parse_args()

    args.out.mkdir(parents=True, exist_ok=True)
    csvs = sorted(p for p in args.input.glob("*.csv") if p.name != "summary_stats.csv")
    if not csvs:
        raise FileNotFoundError(f"No CSV files found in {args.input}")

    frames = [summarize_csv(p) for p in csvs]
    summary = pd.concat(frames, ignore_index=True)
    summary_path = args.input / "summary_stats.csv"
    summary.to_csv(summary_path, index=False)

    pd.set_option("display.max_columns", None)
    pd.set_option("display.width", 160)
    print(summary.to_string(index=False))

    plot_e1(summary, args.out)
    plot_e2(summary, args.out)
    plot_e3(summary, args.out)
    print(f"\nSaved summary to {summary_path} and plots to {args.out}")


if __name__ == "__main__":
    main()
