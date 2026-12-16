# DDIL-PQC: Adaptive Erasure-Coded Hybrid Post-Quantum Command Protocol

[![Rust](https://img.shields.io/badge/Rust-2024%20(1.90%2B)-orange.svg)](https://www.rust-lang.org/)
[![KEM](https://img.shields.io/badge/KEM-X--Wing%20(draft--11)-2b5c8f.svg)](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/)
[![Auth](https://img.shields.io/badge/Signature-ML--DSA--65%20(FIPS%20204)-2d9d6b.svg)](https://csrc.nist.gov/pubs/fips/204/final)
[![Admission](https://img.shields.io/badge/Shard%20Filter-Ed25519%20%2B%20SHA--256%20Merkle-d97706.svg)](#split-trust-admission-design)
[![Transport](https://img.shields.io/badge/FEC-Reed--Solomon%20(n%2C%2010)-6b46c1.svg)](#adaptive-fec--dos-safety-bounds)
[![Storage](https://img.shields.io/badge/Persistence-SQLite%20WAL%205--State-4b5563.svg)](#command-reliability--offline-vault)

**DDIL-PQC** is an experimentally evaluated post-quantum command-and-control protocol built in Rust for **Disrupted, Disconnected, Intermittent, and Limited-bandwidth (DDIL)** networks.

Instead of benchmarking lattice math over clean localhost sockets, DDIL-PQC addresses the real failure mode breaking Post-Quantum Cryptography in tactical UAV, SCADA, and defence edge links: **handshake wire size** (`ML-DSA-65` signature = `3,309 B`, public key = `1,952 B`; `X-Wing` public key = `1,216 B`, ciphertext = `1,120 B`). Uncoded ~4.5–4.6 KB flights shatter across network MTUs and stall under packet loss. DDIL-PQC solves this with **adaptive Reed-Solomon erasure coding**, **single-packet `Ed25519`/Merkle pre-decoder shard admission**, **two-stage transcript-bound key derivation**, and a **crash-consistent 5-state SQLite command engine & encrypted offline vault**.

---

## System Architecture

<p align="center">
  <img src="docs/images/architecture_overview.png" alt="DDIL-PQC System and Split-Trust Security Architecture" width="100%" />
</p>

### Split-Trust Admission Design

1. **The Merkle Bootstrap Trap:** Pre-handshake peers share no symmetric key. Signing a standalone FEC manifest with `ML-DSA-65` (`3,309 B`) would pull the largest object in the handshake *outside* FEC protection, causing the manifest itself to fragment and stall under packet loss.
2. **Our Fix (Split-Trust Single-Packet Admission):** The `3,309 B` `ML-DSA-65` signature remains **inside** the `RS(n, 10)` FEC block alongside `X-Wing`. Only a compact `138 B` `ManifestPacket` (metadata + SHA-256 Merkle root over all `n` shards) is signed with a `64 B` `Ed25519` key so it fits inside **one unfragmented UDP datagram**.
3. **Explicit Security Boundary:** `Ed25519` is **not** quantum-resistant and is used *strictly* for classical pre-decoding DoS filtering. A quantum adversary forging an `Ed25519` manifest can at worst cause bounded resource exhaustion—never forge peer identity or decrypt traffic. All post-quantum authentication and confidentiality rest exclusively on `ML-DSA-65` (FIPS 204) and `X-Wing` (`ML-KEM-768` + `X25519` + `SHA3-256`).

---

## Protocol Specification (v1.0)

### Cryptographic Suite & Key Schedule

| Component | Selection | Role & Boundary |
| :--- | :--- | :--- |
| **Hybrid KEM** | `X-Wing` (`draft-11`, `x-wing 0.1.1`) | `ML-KEM-768` + `X25519` + `SHA3-256` combiner (`5c2e2f2f5e5c`); rejects non-contributory X25519 points (`0x00..00`) |
| **PQ Authentication** | `ML-DSA-65` (FIPS 204) | `1,952 B` PK, `3,309 B` sig; signs Flight 2/3 transcripts, vault checkpoints, and optional `COSE_Sign1` commands (RFC 9964) |
| **Shard Admission** | `Ed25519` (`ed25519-dalek`) | `32 B` PK, `64 B` sig; classical DoS filter for `ClientHello` & `ManifestPacket` only |
| **Hash / KDF / MAC** | `SHA-256` / `HKDF-SHA-256` / `HMAC` | Two-stage transcript derivation: `th_f3` for `c2s_confirm`, full `th` for `c2s_key`, `s2c_key`, `s2c_confirm`, `vault_kek` |
| **AEAD** | `AES-256-GCM` | Deterministic 12B nonces (`epoch (4B BE) \|\| seq_num (8B BE)`) with 128-packet sliding anti-replay window |
| **Provisioning** | Zero-PKI `peers.toml` | Static `{ node_id (16B UUID), ml_dsa_65_pk (1,952B), ed25519_pk (32B) }` |

### 4-Flight Handshake Sequence

```mermaid
sequenceDiagram
    autonumber
    participant CC as Command Center (Initiator)
    participant FN as Field Node (Responder)

    Note over CC,FN: Flight 1 — 137B single UDP packet, bounded retry (200ms..3.2s, max 5)
    CC->>FN: ClientHello(session_id, ver, client_id, client_nonce, suite_id, ts_unix, ed25519_sig)
    FN->>FN: Verify Ed25519 + replay cache + clock skew + <=16 pending slots

    Note over FN: Generate ephemeral X-Wing keypair, sign F2 w/ ML-DSA-65 (4,575B logical)<br/>RS(n, 10) encode -> n shards; SHA-256 Merkle tree; Ed25519-sign 138B Manifest
    FN-->>CC: ManifestPacket (1..4x) + n x ShardPacket (Flight 2)
    CC->>CC: Pre-manifest ring (<=16 shards, 500ms) -> Ed25519 + Merkle admit -> RS decode -> Verify ML-DSA-65

    Note over CC: X-Wing Encaps -> th_f3 -> client_confirm_mac -> ML-DSA-65 sign F3 (4,461B logical)<br/>Full th -> HKDF-Extract/Expand(c2s_key, s2c_key, s2c_confirm, vault_kek); drop ss_xwing
    CC->>FN: ManifestPacket (1..4x) + n x ShardPacket (Flight 3)
    FN->>FN: Ed25519 + Merkle admit -> RS decode -> Verify ML-DSA-65 -> X-Wing Decaps(RejectNonContrib) -> Verify c2s MAC

    Note over FN: Seal Flight 4 w/ s2c_key, nonce=(epoch=0, seq=0), AAD=header[0..25]
    FN-->>CC: ServerConfirm(server_confirm_mac, last_vault_checkpoint_hash)
    CC->>FN: ControlPing(AckServerConfirm) + CheckpointSync / CommandFrames
```

### Canonical Wire Formats

<p align="center">
  <img src="docs/images/wire_protocol_layout.png" alt="DDIL-PQC Canonical Wire Formats and MTU Budget" width="100%" />
</p>

### Adaptive FEC & DoS Safety Bounds

Driven by an EWMA loss estimator ($\alpha = 0.25$ default) without ever relaxing cryptographic verification:

| Observed EWMA Loss | Code Profile | Overhead | Manifest Copies | Tolerated Shard Erasures |
| :--- | :--- | :---: | :---: | :---: |
| `< 2%` | `RS(10, 10)` | `0%` | `1` | `0` |
| `2% .. < 10%` | `RS(13, 10)` | `30%` | `2` | `3` |
| `10% .. < 22%` | `RS(15, 10)` | `50%` | `3` | `5` |
| `>= 22%` | `RS(20, 10)` | `100%` | `4` | `10` |

- **Pre-manifest holding ring:** Buffers up to `16` out-of-order shards per active `session_id` for `500 ms` until the verified `ManifestPacket` arrives, then Merkle-verifies all held shards before RS admission. Unknown `session_id` shards are dropped in $O(1)$.
- **Resource & rate bounds:** Max `16` concurrent pending handshakes per responder; max `64 KB` decoder memory per `session_id`; sliding-window source IP rate-limiter on repeated invalid manifests; bounded retry (`200 ms` base exponential backoff capped at `3.2 s`, max `5` retries, `12 s` handshake timeout).

---

## Command Reliability & Offline Vault

```mermaid
stateDiagram-v2
    [*] --> RECEIVED : Authenticated AEAD CommandFrame stored (WAL)
    RECEIVED --> AUTHORIZED : Peer identity, TTL & SessionBound/COSE verified
    AUTHORIZED --> EXECUTION_PENDING : Execution intent durably committed (fsync)
    EXECUTION_PENDING --> EXECUTED : Outcome & signed vault checkpoint committed
    EXECUTED --> ACKNOWLEDGED : Receipt confirmed by Command Center
    EXECUTION_PENDING --> EXECUTED : Crash Recovery — Idempotent re-runs / Non-Idempotent flags UNCERTAIN (-1)
    ACKNOWLEDGED --> [*]
```

- **Crash-Safe Deduplication:** Re-delivered `command_uuid`s return their persisted cached receipt rather than re-triggering physical actuators.
- **Offline Encrypted Vault:** Offline command/telemetry blobs use fresh `32 B` DEKs (`AES-256-GCM`) wrapped under `vault_kek`, chained into an `ML-DSA-65`-signed SHA-256 checkpoint log (`vault_checkpoints`). On reconnection, Flight 4 exchanges `last_vault_checkpoint_hash` and `CheckpointSync` verifies unbroken chain extension against the Command Center's stored `peer_witnesses` record.

---

## Experimental Evaluation (E1, E2, E3)

The plots below summarize local UDP impairment runs executed with release binaries via [`bench/scripts/run_experiments.py`](bench/scripts/run_experiments.py) (`--mode local --trials 5`, $n = 5$ seeded trials per condition, 95% Student-$t$ confidence intervals) and analyzed with [`bench/scripts/analyze_plot.py`](bench/scripts/analyze_plot.py). Full raw metrics are recorded in [`bench/results/summary_stats.csv`](bench/results/summary_stats.csv).

### E1: FEC Strategy Under Random & Burst Loss
<p align="center">
  <img src="docs/images/e1_fec_strategy.png" alt="E1 FEC Strategy Evaluation" width="100%" />
</p>

### E2: Authenticated Shard Admission Under Forged Shard Injection
<p align="center">
  <img src="docs/images/e2_shard_admission.png" alt="E2 Authenticated Shard Admission Evaluation" width="100%" />
</p>

### E3: DDIL Recovery (Retransmit-Only vs. FEC-Assisted) Under Bandwidth Caps & Blackouts
<p align="center">
  <img src="docs/images/e3_recovery.png" alt="E3 DDIL Recovery Evaluation" width="90%" />
</p>

### Key Observed Results ($n = 5$, Local Impairment Proxy)

| Experiment & Condition | Baseline | DDIL-PQC (`Adaptive` / `Ed25519+Merkle`) | Key Takeaway |
| :--- | :--- | :--- | :--- |
| **E1 — 0% Loss** | `no_fec`: `2.53 ms`, `14.37 KB` | `adaptive`: `2.77 ms`, `14.37 KB` | Zero bandwidth overhead on clean links (`RS(10,10)`) |
| **E1 — 35% Loss** | `no_fec`: `40.0%` completion, `3,983.9 ms` | `adaptive`: `100.0%` completion, `166.5 ms` | `24x` lower latency & full completion survival |
| **E1 — Burst (`len=4, p=0.08`)** | `no_fec`: `80.0%` completion | `adaptive`: `100.0%` completion | Eliminates burst-drop handshake failures |
| **E2 — `inject_6` Forged Shards** | `post_decode_auth`: `5` failed RS+ML-DSA cycles, `205.7 ms`, `33.5 KB` | `ed25519_merkle`: `0` decode failures, `37.5%` pre-decoder rejection, `3.05 ms`, `24.2 KB` | `67x` faster handshake under active shard pollution |
| **E3 — `blackout_1500ms`** | `retransmit_only`: `8,244.6 ± 5,005.8 ms` | `fec_assisted`: `3,060.0 ± 24.7 ms` | `2.7x` faster post-blackout recovery with tight variance |

---

## Repository Structure

```text
qiac/
├── Cargo.toml                            # Workspace manifest & verified 2026 RustCrypto dependencies
├── docs/images/                          # Tracked architecture diagrams & benchmark plots
├── crates/
│   ├── ddil-crypto/                      # X-Wing (draft-11), ML-DSA-65, Ed25519, HKDF, AES-GCM, COSE, peers.toml
│   │   └── tests/vectors/                # Official X-Wing KAT vectors
│   ├── ddil-transport/                   # Binary wire codecs, RS(n,10), SHA-256 Merkle tree, EWMA controller, handshake SM
│   └── ddil-node/                        # Tokio UDP runtime, CBOR CommandEnvelope, SQLite 5-state engine, vault, CSV logger
│       └── src/bin/                      # ddil-keygen, field-node, command-center, ddil-impair
└── bench/
    ├── Dockerfile                        # Debian + iproute2 (tc netem) + release binaries
    ├── docker-compose.yml                # Isolated NET_ADMIN bridge subnet for Command Center & Field Node
    ├── netem/apply_profile.sh            # Kernel tc netem profiles (loss, gemodel bursts, jitter, rate, blackout)
    └── scripts/
        ├── run_experiments.py            # Automated E1/E2/E3 benchmark orchestrator (--mode local | docker)
        ├── analyze_plot.py               # 95% CI summarization & matplotlib plotting
        └── render_arch_diagrams.py       # Vector diagram generator for docs/images/
```

---

## Quickstart & CLI Usage

### 1. Build, Lint & Run All Tests (17/17 Workspace Tests + X-Wing KATs)
```bash
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --workspace
```

### 2. Provision Identities & Run a Live Local Session
```bash
# Generate ML-DSA-65 + Ed25519 keyfiles and shared peers.toml
./target/release/ddil-keygen --out-dir ./configs

# Start Field Node responder
./target/release/field-node \
  --bind 127.0.0.1:9000 \
  --secrets ./configs/field_node.toml \
  --peers ./configs/peers.toml \
  --db ./field_node.db

# (Optional) Start deterministic UDP impairment & shard-injection proxy
./target/release/ddil-impair \
  --listen 127.0.0.1:9100 --target 127.0.0.1:9000 \
  --seed 42 --loss 0.15 --inject-corrupt-shards 3

# Run Command Center initiator (use node_id from ./configs/field_node.toml)
./target/release/command-center \
  --remote 127.0.0.1:9100 \
  --secrets ./configs/command_center.toml \
  --peers ./configs/peers.toml \
  --peer-id <FIELD_NODE_UUID> \
  --db ./command_center.db \
  --num-commands 5 --csv-out ./bench/results/manual.csv
```

### 3. Reproduce Benchmarks & Plots
```bash
# Local deterministic UDP impairment suite (runs on macOS or Linux)
python3 bench/scripts/run_experiments.py --mode local --trials 10
python3 bench/scripts/analyze_plot.py --input bench/results --out bench/results/plots

# Linux Docker + kernel tc netem suite (requires Docker / OrbStack with NET_ADMIN)
docker compose -f bench/docker-compose.yml up -d --build
python3 bench/scripts/run_experiments.py --mode docker --trials 20
python3 bench/scripts/analyze_plot.py --input bench/results --out bench/results/plots
```

---

## Explicitly Documented Limitations & v1.0 Scope

- **Classical `Ed25519` Admission Boundary:** A quantum adversary breaking `Ed25519` can forge manifests for DoS, never forge identity (`ML-DSA-65`) or compromise session confidentiality (`X-Wing` + `AES-256-GCM`).
- **Actuator Crash Semantics:** SQLite WAL + `synchronous=FULL` guarantees crash-safe state tracking and deduplication, not physical exactly-once actuation; commands interrupted mid-`EXECUTION_PENDING` with `NonIdempotent` mode report `uncertain_after_crash = true` (`outcome_code = -1`) for operator reconciliation.
- **Vault Rollback Model:** Peer-witnessed checkpoint reconciliation detects single-node DB rollback on reconnection; simultaneous dual-peer state rollback without hardware monotonic counters (TPM) is out of scope for v1.0.
