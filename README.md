# DDIL-PQC (v1.0)

Adaptive erasure-coded hybrid post-quantum command protocol (`X-Wing` draft-11 + `ML-DSA-65` + `Ed25519` single-packet shard admission + Reed-Solomon `(n, 10)` + `AES-256-GCM` + SQLite WAL 5-state command engine) for Disruption-Tolerant Networks.

## Workspace Crates
- [`crates/ddil-crypto`](crates/ddil-crypto): Pinned `X-Wing` (draft-11 with non-contributory rejection), `ML-DSA-65` (FIPS 204), `Ed25519` DoS-admission filter, two-stage `HKDF-SHA-256` key schedule, `AES-256-GCM` deterministic nonces with anti-replay sliding window, RFC 9964 `COSE_Sign1`, and `peers.toml` loader.
- [`crates/ddil-transport`](crates/ddil-transport): Big-endian binary codecs (`ClientHello`, `ManifestPacket`, `ShardPacket`, `ServerConfirm`, `CommandFrame`), `RS(n, 10)` over `GF(2^8)`, domain-separated SHA-256 Merkle admission, 4-tier EWMA adaptive controller, pre-manifest holding ring (16 shards / 500 ms / 64 KB cap / 16 pending cap), and 4-flight handshake state machine.
- [`crates/ddil-node`](crates/ddil-node): Async `tokio` UDP binaries (`ddil-keygen`, `field-node`, `command-center`, `ddil-impair`), CBOR `CommandEnvelope`s, SQLite WAL 5-state crash-recoverable command store, DEK-wrapped offline vault with signed checkpoint chain & peer-witnessed reconciliation, and CSV telemetry.
- [`bench/`](bench): Linux Docker + `tc netem` profiles, automated E1/E2/E3 benchmark runner (`--mode local` and `--mode docker`), and 95% CI Python analysis/plotting scripts.

## Quick Verification
```bash
cargo test --workspace
cargo build --release --workspace
python3 bench/scripts/run_experiments.py --mode local --smoke
python3 bench/scripts/analyze_plot.py --input bench/results --out bench/results/plots
```
