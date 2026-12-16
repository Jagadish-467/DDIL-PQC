#!/usr/bin/env python3
"""Automated E1/E2/E3 benchmark runner for DDIL-PQC.

Supports:
  --mode local  : Runs compiled Rust binaries directly on 127.0.0.1 via ddil-impair
  --mode docker : Runs inside Linux Docker containers with kernel `tc netem`
"""

import argparse
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RESULTS_DIR = ROOT / "bench" / "results"


def free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def find_binaries(target_dir: Path) -> dict[str, Path]:
    bins = {}
    for name in ("ddil-keygen", "field-node", "command-center", "ddil-impair"):
        p = target_dir / name
        if not p.exists():
            raise FileNotFoundError(
                f"Missing binary {p}. Run `cargo build --release --workspace` first."
            )
        bins[name] = p
    return bins


def parse_peer_id(field_node_toml: Path) -> str:
    for line in field_node_toml.read_text().splitlines():
        if line.strip().startswith("node_id"):
            return line.split("=", 1)[1].strip().strip('"').strip("'")
    raise RuntimeError(f"node_id not found in {field_node_toml}")


def run_local_trial(
    bins: dict[str, Path],
    cfg_dir: Path,
    peer_id: str,
    experiment: str,
    condition: str,
    fec_mode: str,
    admission_mode: str,
    recovery_mode: str,
    seed: int,
    trial_idx: int,
    csv_path: Path,
    loss: float = 0.0,
    burst_prob: float = 0.0,
    burst_len: int = 0,
    delay_ms: int = 0,
    jitter_ms: int = 0,
    rate_kbps: int = 0,
    inject_shards: int = 0,
    blackout_ms: int = 0,
    initial_loss: float = 0.0,
) -> None:
    fn_port = free_udp_port()
    proxy_port = free_udp_port()

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        fn_db = tmp / "fn.db"
        cc_db = tmp / "cc.db"

        fn_cmd = [
            str(bins["field-node"]),
            "--bind", f"127.0.0.1:{fn_port}",
            "--secrets", str(cfg_dir / "field_node.toml"),
            "--peers", str(cfg_dir / "peers.toml"),
            "--db", str(fn_db),
            "--fec-mode", fec_mode,
            "--admission-mode", admission_mode,
            "--initial-loss", f"{initial_loss:.4f}",
            "--max-clock-skew-secs", "300",
        ]
        proxy_cmd = [
            str(bins["ddil-impair"]),
            "--listen", f"127.0.0.1:{proxy_port}",
            "--target", f"127.0.0.1:{fn_port}",
            "--seed", str(seed),
            "--loss", f"{loss:.4f}",
            "--burst-prob", f"{burst_prob:.4f}",
            "--burst-len", str(burst_len),
            "--delay-ms", str(delay_ms),
            "--jitter-ms", str(jitter_ms),
            "--rate-kbps", str(rate_kbps),
            "--inject-corrupt-shards", str(inject_shards),
        ]
        if blackout_ms > 0:
            proxy_cmd += [
                "--blackout-after-ms", "0",
                "--blackout-duration-ms", str(blackout_ms),
            ]

        fn_proc = subprocess.Popen(fn_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        proxy_proc = subprocess.Popen(proxy_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            time.sleep(0.08)
            cc_cmd = [
                str(bins["command-center"]),
                "--remote", f"127.0.0.1:{proxy_port}",
                "--secrets", str(cfg_dir / "command_center.toml"),
                "--peers", str(cfg_dir / "peers.toml"),
                "--peer-id", peer_id,
                "--db", str(cc_db),
                "--fec-mode", fec_mode,
                "--admission-mode", admission_mode,
                "--recovery-mode", recovery_mode,
                "--initial-loss", f"{initial_loss:.4f}",
                "--num-commands", "3",
                "--experiment", experiment,
                "--condition", condition,
                "--seed", str(seed),
                "--trial-idx", str(trial_idx),
                "--csv-out", str(csv_path),
            ]
            if blackout_ms > 0:
                cc_cmd += ["--blackout-max-wait-ms", str(blackout_ms + 8000)]

            res = subprocess.run(cc_cmd, capture_output=True, text=True, timeout=30)
            if res.returncode != 0:
                print(
                    f"[WARN] {experiment}/{condition} trial={trial_idx} exit={res.returncode}: {res.stderr.strip()}",
                    file=sys.stderr,
                )
            else:
                print(f"  {res.stdout.strip()}")
        finally:
            proxy_proc.terminate()
            fn_proc.terminate()
            try:
                proxy_proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proxy_proc.kill()
            try:
                fn_proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                fn_proc.kill()


def run_docker_matrix(trials: int, smoke: bool, out_dir: Path) -> None:
    compose = ["docker", "compose", "-f", str(ROOT / "bench" / "docker-compose.yml")]
    cfg_host = ROOT / "bench" / "configs"
    cfg_host.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        compose + ["exec", "-T", "command-center", "ddil-keygen", "--out-dir", "/configs"],
        check=True,
    )
    peer_id = parse_peer_id(cfg_host / "field_node.toml")
    loss_levels = [0, 15, 35] if smoke else [0, 5, 15, 25, 35]

    for loss in loss_levels:
        subprocess.run(
            compose + ["exec", "-T", "field-node", "/usr/local/bin/apply_profile.sh", "loss", str(loss)],
            check=True,
        )
        subprocess.run(
            compose + ["exec", "-T", "command-center", "/usr/local/bin/apply_profile.sh", "loss", str(loss)],
            check=True,
        )
        for fec in ["none", "fixed13", "fixed15", "adaptive"]:
            for t in range(trials):
                fn_proc = subprocess.Popen(
                    compose + [
                        "exec", "-T", "field-node", "field-node",
                        "--bind", "0.0.0.0:9000",
                        "--secrets", "/configs/field_node.toml",
                        "--peers", "/configs/peers.toml",
                        "--db", f"/tmp/fn_{t}.db",
                        "--fec-mode", fec,
                        "--initial-loss", f"{loss / 100.0:.2f}",
                    ],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                time.sleep(0.2)
                try:
                    subprocess.run(
                        compose + [
                            "exec", "-T", "command-center", "command-center",
                            "--remote", "172.28.0.10:9000",
                            "--secrets", "/configs/command_center.toml",
                            "--peers", "/configs/peers.toml",
                            "--peer-id", peer_id,
                            "--db", f"/tmp/cc_{t}.db",
                            "--fec-mode", fec,
                            "--initial-loss", f"{loss / 100.0:.2f}",
                            "--experiment", "E1",
                            "--condition", f"loss_{loss}pct",
                            "--seed", str(1000 + t),
                            "--trial-idx", str(t),
                            "--csv-out", "/results/e1_fec.csv",
                        ],
                        check=False,
                    )
                finally:
                    fn_proc.terminate()
                    subprocess.run(
                        compose + ["exec", "-T", "field-node", "pkill", "-f", "field-node"],
                        check=False,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
    subprocess.run(compose + ["exec", "-T", "field-node", "/usr/local/bin/apply_profile.sh", "clear"], check=False)
    subprocess.run(compose + ["exec", "-T", "command-center", "/usr/local/bin/apply_profile.sh", "clear"], check=False)


def main() -> None:
    parser = argparse.ArgumentParser(description="DDIL-PQC Experiment Runner (E1/E2/E3)")
    parser.add_argument("--mode", choices=["local", "docker"], default="local")
    parser.add_argument("--experiment", choices=["all", "e1", "e2", "e3"], default="all")
    parser.add_argument("--trials", type=int, default=10)
    parser.add_argument("--smoke", action="store_true", help="Run fast 2-trial smoke matrix")
    parser.add_argument("--profile", choices=["release", "debug"], default="release")
    args = parser.parse_args()

    trials = 2 if args.smoke else args.trials
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)

    if args.mode == "docker":
        run_docker_matrix(trials, args.smoke, RESULTS_DIR)
        return

    bins = find_binaries(ROOT / "target" / args.profile)
    with tempfile.TemporaryDirectory() as cfg_tmp:
        cfg_dir = Path(cfg_tmp)
        subprocess.run([str(bins["ddil-keygen"]), "--out-dir", str(cfg_dir)], check=True)
        peer_id = parse_peer_id(cfg_dir / "field_node.toml")

        if args.experiment in ("all", "e1"):
            e1_csv = RESULTS_DIR / "e1_fec.csv"
            if e1_csv.exists():
                e1_csv.unlink()
            print("=== Running E1: FEC Strategy ===")
            loss_grid = [0.0, 0.15, 0.25] if args.smoke else [0.0, 0.05, 0.15, 0.25, 0.35]
            for loss in loss_grid:
                for fec in ["none", "fixed13", "fixed15", "adaptive"]:
                    for t in range(trials):
                        run_local_trial(
                            bins, cfg_dir, peer_id,
                            experiment="E1",
                            condition=f"loss_{int(loss*100)}pct",
                            fec_mode=fec,
                            admission_mode="merkle",
                            recovery_mode="fec",
                            seed=1000 + t,
                            trial_idx=t,
                            csv_path=e1_csv,
                            loss=loss,
                            initial_loss=loss,
                        )
            # Burst loss condition
            for fec in ["none", "fixed13", "fixed15", "adaptive"]:
                for t in range(trials):
                    run_local_trial(
                        bins, cfg_dir, peer_id,
                        experiment="E1",
                        condition="burst_len4_p08",
                        fec_mode=fec,
                        admission_mode="merkle",
                        recovery_mode="fec",
                        seed=2000 + t,
                        trial_idx=t,
                        csv_path=e1_csv,
                        burst_prob=0.08,
                        burst_len=4,
                        initial_loss=0.20,
                    )

        if args.experiment in ("all", "e2"):
            e2_csv = RESULTS_DIR / "e2_admission.csv"
            if e2_csv.exists():
                e2_csv.unlink()
            print("=== Running E2: Authenticated Shard Admission ===")
            inject_grid = [0, 3] if args.smoke else [0, 2, 4, 6]
            for inject in inject_grid:
                for adm in ["post-decode", "merkle"]:
                    for t in range(trials):
                        run_local_trial(
                            bins, cfg_dir, peer_id,
                            experiment="E2",
                            condition=f"inject_{inject}",
                            fec_mode="fixed15",
                            admission_mode=adm,
                            recovery_mode="fec",
                            seed=3000 + t,
                            trial_idx=t,
                            csv_path=e2_csv,
                            loss=0.05,
                            inject_shards=inject,
                            initial_loss=0.12,
                        )

        if args.experiment in ("all", "e3"):
            e3_csv = RESULTS_DIR / "e3_recovery.csv"
            if e3_csv.exists():
                e3_csv.unlink()
            print("=== Running E3: DDIL Recovery (Retransmit vs FEC) ===")
            loss_grid = [0.15] if args.smoke else [0.05, 0.15, 0.25]
            for loss in loss_grid:
                for fec, rec in [("none", "retransmit"), ("adaptive", "fec")]:
                    for t in range(trials):
                        run_local_trial(
                            bins, cfg_dir, peer_id,
                            experiment="E3",
                            condition=f"loss_{int(loss*100)}pct_bw256k",
                            fec_mode=fec,
                            admission_mode="merkle",
                            recovery_mode=rec,
                            seed=4000 + t,
                            trial_idx=t,
                            csv_path=e3_csv,
                            loss=loss,
                            delay_ms=25,
                            jitter_ms=10,
                            rate_kbps=256,
                            initial_loss=loss,
                        )
            # Timed blackout recovery test
            for fec, rec in [("none", "retransmit"), ("adaptive", "fec")]:
                for t in range(trials):
                    run_local_trial(
                        bins, cfg_dir, peer_id,
                        experiment="E3",
                        condition="blackout_1500ms",
                        fec_mode=fec,
                        admission_mode="merkle",
                        recovery_mode=rec,
                        seed=5000 + t,
                        trial_idx=t,
                        csv_path=e3_csv,
                        loss=0.05,
                        blackout_ms=1500,
                        initial_loss=0.10,
                    )

    print(f"Experiments finished. CSV outputs saved in {RESULTS_DIR}")


if __name__ == "__main__":
    main()
