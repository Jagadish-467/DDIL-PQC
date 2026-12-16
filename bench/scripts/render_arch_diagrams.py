#!/usr/bin/env python3
"""Render clean high-DPI architecture and wire-layout diagrams for README.md."""

from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch


def box(ax, x, y, w, h, title, body, fc="#f6f8fa", ec="#2b5c8f", title_color="#1b365d", lw=1.4, fs_title=9.8, fs_body=8.0):
    patch = FancyBboxPatch(
        (x, y), w, h,
        boxstyle="round,pad=0.012,rounding_size=0.018",
        facecolor=fc, edgecolor=ec, linewidth=lw, zorder=2,
    )
    ax.add_patch(patch)
    if title and body:
        ax.text(x + w / 2, y + h - 0.012, title, ha="center", va="top",
                fontsize=fs_title, fontweight="bold", color=title_color, zorder=3)
        ax.text(x + w / 2, y + (h - 0.028) / 2, body, ha="center", va="center",
                fontsize=fs_body, color="#24292f", linespacing=1.32, zorder=3)
    elif title:
        ax.text(x + w / 2, y + h / 2, title, ha="center", va="center",
                fontsize=fs_title, fontweight="bold", color=title_color, zorder=3)


def arrow(ax, x1, y1, x2, y2, label="", color="#3b4c5e", rad=0.0, dy=0.015):
    arr = FancyArrowPatch(
        (x1, y1), (x2, y2),
        connectionstyle=f"arc3,rad={rad}",
        arrowstyle="-|>,head_length=6,head_width=3.5",
        linewidth=1.5, color=color, zorder=4,
    )
    ax.add_patch(arr)
    if label:
        mx, my = (x1 + x2) / 2, (y1 + y2) / 2 + dy
        ax.text(mx, my, label, ha="center", va="center", fontsize=8.2,
                fontweight="bold", color=color,
                bbox=dict(boxstyle="round,pad=0.18", fc="white", ec="none", alpha=0.88), zorder=5)


def render_architecture(out_path: Path) -> None:
    fig, ax = plt.subplots(figsize=(14, 7.6))
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")

    ax.text(0.5, 0.965, "DDIL-PQC v1.0 System & Split-Trust Security Architecture",
            ha="center", va="top", fontsize=14, fontweight="bold", color="#111827")
    ax.text(0.5, 0.925,
            "Zero-PKI peers.toml  |  X-Wing (draft-11) + ML-DSA-65 + Ed25519 Admission  |  RS(n, 10) FEC + SQLite WAL 5-State Engine",
            ha="center", va="top", fontsize=9.5, color="#4b5563")

    # Left: Command Center
    cc_bg = FancyBboxPatch((0.02, 0.06), 0.29, 0.82, boxstyle="round,pad=0.01,rounding_size=0.02",
                           facecolor="#eef4fb", edgecolor="#2b5c8f", linewidth=1.8, zorder=1)
    ax.add_patch(cc_bg)
    ax.text(0.165, 0.855, "COMMAND CENTER (Initiator)", ha="center", va="top",
            fontsize=11, fontweight="bold", color="#1b365d")

    box(ax, 0.04, 0.67, 0.25, 0.14, "ddil-crypto (PQ Core)",
        "X-Wing Encaps (1,120B ct)\nML-DSA-65 Sign/Verify (3,309B)\nEd25519 DoS Admission (64B)\nTwo-Stage HKDF-SHA-256",
        fc="white", ec="#2b5c8f")
    box(ax, 0.04, 0.48, 0.25, 0.15, "ddil-transport (FEC & Ring)",
        "4-Flight State Machine\nRS(n, 10) Codec (n=10,13,15,20)\nSHA-256 Merkle Admission\n16-Shard / 500ms Ring (<=64KB)",
        fc="white", ec="#2b5c8f")
    box(ax, 0.04, 0.29, 0.25, 0.15, "AEAD Session & Witness",
        "AES-256-GCM (epoch || seq)\n128-Packet Replay Window\nCBOR CommandEnvelope (COSE)\nPeer Checkpoint Witness Check",
        fc="white", ec="#2b5c8f")
    box(ax, 0.04, 0.09, 0.25, 0.16, "Static Identity & Telemetry",
        "peers.toml (1,952B ML-DSA PK\n+ 32B Ed25519 PK + UUID)\nSQLite peer_witnesses\nCSV Experiment Logger",
        fc="#f8fafc", ec="#64748b")

    # Center: DDIL Channel & Split-Trust Pipeline
    mid_bg = FancyBboxPatch((0.34, 0.06), 0.32, 0.82, boxstyle="round,pad=0.01,rounding_size=0.02",
                            facecolor="#fffbeb", edgecolor="#d97706", linewidth=1.6, linestyle="--", zorder=1)
    ax.add_patch(mid_bg)
    ax.text(0.50, 0.855, "DDIL NETWORK & ADMISSION GATE", ha="center", va="top",
            fontsize=11, fontweight="bold", color="#92400e")

    box(ax, 0.36, 0.69, 0.28, 0.12, "4-Tier EWMA FEC Controller",
        "<2%: RS(10,10) 1x Manifest\n2-10%: RS(13,10) 2x | 10-22%: RS(15,10) 3x\n>=22%: RS(20,10) 4x Manifest",
        fc="#fef3c7", ec="#d97706", title_color="#92400e")
    box(ax, 0.36, 0.49, 0.28, 0.15, "Split-Trust Shard Admission",
        "1. Verify 138B Manifest (Ed25519)\n2. Verify Merkle Proof BEFORE RS\n   Drop Forged Shards in ~1 us\n3. Decode -> ML-DSA-65 + X-Wing",
        fc="#ecfdf5", ec="#059669", title_color="#065f46")
    box(ax, 0.36, 0.29, 0.28, 0.15, "Impairment & Attack Channel",
        "Random Loss (0% - 35%) & Bursts\nJitter, Bandwidth Caps, Blackouts\nActive Corrupted Shard Injection\nBounded Retry (200ms..3.2s, 12s)",
        fc="#fef2f2", ec="#dc2626", title_color="#991b1b")
    box(ax, 0.36, 0.09, 0.28, 0.16, "Post-Handshake UDP Frames",
        "Flight 4: ServerConfirm (AEAD)\nCommandFrame (AAD = header[0..25])\nExecuteCommand / Cached Receipt\nCheckpointSync & Epoch Rekey",
        fc="white", ec="#2b5c8f")

    # Right: Field Node
    fn_bg = FancyBboxPatch((0.69, 0.06), 0.29, 0.82, boxstyle="round,pad=0.01,rounding_size=0.02",
                           facecolor="#f0fdf4", edgecolor="#15803d", linewidth=1.8, zorder=1)
    ax.add_patch(fn_bg)
    ax.text(0.835, 0.855, "FIELD NODE (Responder)", ha="center", va="top",
            fontsize=11, fontweight="bold", color="#14532d")

    box(ax, 0.71, 0.67, 0.25, 0.14, "Responder DoS Guardrails",
        "<= 16 Concurrent Handshakes\nIP Invalid-Manifest Rate Limiter\nClientHello Replay Cache\nReject Non-Contrib X25519",
        fc="white", ec="#15803d", title_color="#14532d")
    box(ax, 0.71, 0.48, 0.25, 0.15, "5-State SQLite WAL Engine",
        "RECEIVED -> AUTHORIZED ->\nEXECUTION_PENDING -> EXECUTED\n-> ACKNOWLEDGED\nUUID Dedup & Crash Reconcile",
        fc="white", ec="#15803d", title_color="#14532d")
    box(ax, 0.71, 0.29, 0.25, 0.15, "Encrypted Offline Vault",
        "Per-Blob 32B DEK (AES-GCM)\nDEK Wrapped Under vault_kek\nML-DSA-65 Signed SHA-256 Chain\nRollback Detection on Reconnect",
        fc="white", ec="#15803d", title_color="#14532d")
    box(ax, 0.71, 0.09, 0.25, 0.16, "Idempotency Recovery",
        "Idempotent: Safe Re-Execution\nNon-Idempotent Mid-Crash:\nFlag UNCERTAIN (-1) to HQ\nNever Blindly Re-Actuate",
        fc="#f8fafc", ec="#64748b", title_color="#1e293b")

    # Arrows
    arrow(ax, 0.29, 0.74, 0.36, 0.74, "F1/F3", "#2b5c8f")
    arrow(ax, 0.64, 0.74, 0.71, 0.74, "Verify", "#15803d")
    arrow(ax, 0.71, 0.56, 0.64, 0.56, "F2/F4", "#15803d")
    arrow(ax, 0.36, 0.56, 0.29, 0.56, "Admit", "#059669")
    arrow(ax, 0.29, 0.17, 0.36, 0.17, "Cmd", "#2b5c8f")
    arrow(ax, 0.64, 0.17, 0.71, 0.17, "Exec", "#15803d")

    fig.tight_layout()
    fig.savefig(out_path, dpi=200, bbox_inches="tight")
    plt.close(fig)


def render_wire_layout(out_path: Path) -> None:
    fig, ax = plt.subplots(figsize=(14, 6.4))
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")

    ax.text(0.5, 0.96, "DDIL-PQC Canonical Big-Endian Wire Formats & MTU Budget",
            ha="center", va="top", fontsize=14, fontweight="bold", color="#111827")
    ax.text(0.5, 0.91,
            "All multi-byte integers are Big-Endian  |  Common 13B demux prefix: magic (b\"DPQC\") | msg_type (1B) | session_id (8B)",
            ha="center", va="top", fontsize=9.3, color="#4b5563")

    rows = [
        ("1. ClientHello (Flight 1 — 137 B, 1 UDP packet)", 0.76, [
            ("magic\n4B", 0.08, "#dbeafe"), ("type\n0x01", 0.06, "#bfdbfe"), ("session_id\n8B", 0.11, "#e0e7ff"),
            ("ver\n2B", 0.06, "#f3e8ff"), ("client_id\n16B", 0.13, "#f3e8ff"), ("client_nonce\n32B", 0.17, "#fae8ff"),
            ("suite\n2B", 0.06, "#fef3c7"), ("ts_unix\n8B", 0.09, "#fef3c7"), ("ed25519_sig\n64B", 0.18, "#dcfce7"),
        ]),
        ("2. ManifestPacket (Flight 2/3 — 138 B, 1..4x replicated)", 0.59, [
            ("magic\n4B", 0.08, "#dbeafe"), ("type\n0x02", 0.06, "#bfdbfe"), ("session_id\n8B", 0.11, "#e0e7ff"),
            ("flt\n1B", 0.05, "#f3e8ff"), ("sender_id\n16B", 0.13, "#f3e8ff"), ("k,n\n2B", 0.06, "#fef3c7"),
            ("slen\n2B", 0.06, "#fef3c7"), ("expiry\n8B", 0.09, "#fef3c7"), ("merkle_root\n32B SHA-256", 0.18, "#ffe4e6"),
            ("ed_sig\n64B", 0.13, "#dcfce7"),
        ]),
        ("3. ShardPacket (Flight 2/3 — <= 634 B max for n<=20, << 1,200 B MTU)", 0.42, [
            ("magic\n4B", 0.08, "#dbeafe"), ("type\n0x03", 0.06, "#bfdbfe"), ("session_id\n8B", 0.11, "#e0e7ff"),
            ("flt\n1B", 0.05, "#f3e8ff"), ("idx\n1B", 0.05, "#f3e8ff"), ("d<=5\n1B", 0.06, "#fef3c7"),
            ("merkle_proof\n32B * d (max 160B)", 0.25, "#ffe4e6"), ("shard_bytes (RS(n,10) chunk, ~447-458B)", 0.29, "#ecfdf5"),
        ]),
        ("4. ServerConfirm (0x04, 105 B) & CommandFrame (0x05, AEAD over UDP)", 0.25, [
            ("magic\n4B", 0.08, "#dbeafe"), ("type\n0x04/05", 0.08, "#bfdbfe"), ("session_id\n8B", 0.12, "#e0e7ff"),
            ("epoch\n4B BE", 0.10, "#fef3c7"), ("seq_num\n8B BE", 0.12, "#fef3c7"),
            ("AES-256-GCM(ServerConfirm 64B | CBOR CommandEnvelope, AAD = [0..25], Nonce = epoch||seq)", 0.45, "#dcfce7"),
        ]),
        ("5. Encoded Logical Flights Inside RS(n, 10) Block (4,575 B / 4,461 B)", 0.08, [
            ("F2: server_id(16) | server_nonce(32) | suite(2) | xwing_pk(1,216B) | ml_dsa_65_sig(3,309B)   [458B/shard]", 0.49, "#eef2ff"),
            ("F3: xwing_ct(1,120B) | client_confirm_mac(32B) | ml_dsa_65_sig(3,309B)   [447B/shard]", 0.46, "#f0fdf4"),
        ]),
    ]

    for title, y, segments in rows:
        ax.text(0.025, y + 0.095, title, ha="left", va="bottom",
                fontsize=10, fontweight="bold", color="#1f2937")
        cx = 0.025
        for label, width, color in segments:
            rect = FancyBboxPatch(
                (cx, y), width - 0.004, 0.082,
                boxstyle="square,pad=0", facecolor=color, edgecolor="#374151", linewidth=1.1,
            )
            ax.add_patch(rect)
            ax.text(cx + (width - 0.004) / 2, y + 0.041, label,
                    ha="center", va="center", fontsize=8.0, color="#111827", fontweight="medium")
            cx += width

    fig.tight_layout()
    fig.savefig(out_path, dpi=200, bbox_inches="tight")
    plt.close(fig)


def main() -> None:
    out_dir = Path(__file__).resolve().parents[2] / "docs" / "images"
    out_dir.mkdir(parents=True, exist_ok=True)
    render_architecture(out_dir / "architecture_overview.png")
    render_wire_layout(out_dir / "wire_protocol_layout.png")
    print(f"Rendered diagrams to {out_dir}")


if __name__ == "__main__":
    main()
