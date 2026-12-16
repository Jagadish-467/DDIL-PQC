#!/usr/bin/env python3
"""Analyze DDIL-PQC experiment CSVs with 95% confidence intervals and generate matplotlib plots."""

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


def plot_e1(summary: pd.DataFrame, out_dir: Path) -> None:
    sub = summary[summary["experiment"] == "E1"].copy()
    if sub.empty:
        return
    conditions = list(dict.fromkeys(sub["condition"]))
    fec_modes = list(dict.fromkeys(sub["fec_mode"]))

    fig, axes = plt.subplots(1, 2, figsize=(12, 4.5))
    x = np.arange(len(conditions))
    width = 0.8 / max(1, len(fec_modes))

    for i, mode in enumerate(fec_modes):
        msub = sub[sub["fec_mode"] == mode].set_index("condition").reindex(conditions)
        offset = (i - (len(fec_modes) - 1) / 2) * width
        axes[0].bar(
            x + offset,
            msub["completion_pct"].fillna(0),
            width,
            yerr=msub["completion_ci95"].fillna(0),
            capsize=3,
            label=mode,
        )
        axes[1].bar(
            x + offset,
            msub["wire_bytes"].fillna(0) / 1024.0,
            width,
            yerr=msub["wire_bytes_ci95"].fillna(0) / 1024.0,
            capsize=3,
            label=mode,
        )

    axes[0].set_title("E1: Handshake Completion Rate (95% CI)")
    axes[0].set_ylabel("Completion (%)")
    axes[0].set_ylim(0, 110)
    axes[0].set_xticks(x)
    axes[0].set_xticklabels(conditions, rotation=20, ha="right")
    axes[0].legend()
    axes[0].grid(axis="y", alpha=0.3)

    axes[1].set_title("E1: Total Wire Overhead (95% CI)")
    axes[1].set_ylabel("Wire Bytes (KiB)")
    axes[1].set_xticks(x)
    axes[1].set_xticklabels(conditions, rotation=20, ha="right")
    axes[1].legend()
    axes[1].grid(axis="y", alpha=0.3)

    fig.tight_layout()
    fig.savefig(out_dir / "e1_fec_strategy.png", dpi=180)
    plt.close(fig)


def plot_e2(summary: pd.DataFrame, out_dir: Path) -> None:
    sub = summary[summary["experiment"] == "E2"].copy()
    if sub.empty:
        return
    conditions = list(dict.fromkeys(sub["condition"]))
    modes = list(dict.fromkeys(sub["admission_mode"]))

    fig, axes = plt.subplots(1, 2, figsize=(11, 4.3))
    x = np.arange(len(conditions))
    width = 0.35

    for i, mode in enumerate(modes):
        msub = sub[sub["admission_mode"] == mode].set_index("condition").reindex(conditions)
        offset = (i - 0.5) * width
        axes[0].bar(
            x + offset,
            msub["completion_pct"].fillna(0),
            width,
            yerr=msub["completion_ci95"].fillna(0),
            capsize=3,
            label=mode,
        )
        axes[1].bar(
            x + offset,
            msub["post_decode_auth_failures_sum"].fillna(0),
            width,
            label=mode,
        )

    axes[0].set_title("E2: Handshake Survival Under Shard Injection")
    axes[0].set_ylabel("Completion (%)")
    axes[0].set_ylim(0, 110)
    axes[0].set_xticks(x)
    axes[0].set_xticklabels(conditions)
    axes[0].legend()
    axes[0].grid(axis="y", alpha=0.3)

    axes[1].set_title("E2: Wasted Post-Decode RS+ML-DSA Failures")
    axes[1].set_ylabel("Failed Decodes / Auth Cycles")
    axes[1].set_xticks(x)
    axes[1].set_xticklabels(conditions)
    axes[1].legend()
    axes[1].grid(axis="y", alpha=0.3)

    fig.tight_layout()
    fig.savefig(out_dir / "e2_shard_admission.png", dpi=180)
    plt.close(fig)


def plot_e3(summary: pd.DataFrame, out_dir: Path) -> None:
    sub = summary[summary["experiment"] == "E3"].copy()
    if sub.empty:
        return
    conditions = list(dict.fromkeys(sub["condition"]))
    modes = list(dict.fromkeys(sub["recovery_mode"]))

    fig, ax = plt.subplots(figsize=(9, 4.5))
    x = np.arange(len(conditions))
    width = 0.35

    for i, mode in enumerate(modes):
        msub = sub[sub["recovery_mode"] == mode].set_index("condition").reindex(conditions)
        offset = (i - 0.5) * width
        ax.bar(
            x + offset,
            msub["hs_latency_ms"].fillna(0),
            width,
            yerr=msub["hs_latency_ci95"].fillna(0),
            capsize=3,
            label=mode,
        )

    ax.set_title("E3: Handshake Recovery Latency (Retransmit vs FEC)")
    ax.set_ylabel("Latency (ms)")
    ax.set_xticks(x)
    ax.set_xticklabels(conditions, rotation=15, ha="right")
    ax.legend()
    ax.grid(axis="y", alpha=0.3)

    fig.tight_layout()
    fig.savefig(out_dir / "e3_recovery.png", dpi=180)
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
