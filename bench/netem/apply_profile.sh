#!/usr/bin/env bash
set -euo pipefail

IFACE="${NETEM_IFACE:-eth0}"
CMD="${1:-clear}"
shift || true

case "$CMD" in
  clear)
    tc qdisc del dev "$IFACE" root 2>/dev/null || true
    ;;
  loss)
    PCT="${1:?loss percent required}"
    tc qdisc replace dev "$IFACE" root netem loss random "${PCT}%"
    ;;
  burst)
    P_START="${1:?enter burst percent required}"
    P_STOP="${2:?exit burst percent required}"
    tc qdisc replace dev "$IFACE" root netem loss gemodel "${P_START}%" "${P_STOP}%"
    ;;
  jitter)
    DELAY_MS="${1:?base delay ms required}"
    JITTER_MS="${2:?jitter ms required}"
    LOSS_PCT="${3:-0}"
    tc qdisc replace dev "$IFACE" root netem delay "${DELAY_MS}ms" "${JITTER_MS}ms" distribution normal loss random "${LOSS_PCT}%"
    ;;
  bandwidth)
    RATE_KBIT="${1:?rate kbit required}"
    DELAY_MS="${2:-20}"
    LOSS_PCT="${3:-0}"
    tc qdisc replace dev "$IFACE" root netem delay "${DELAY_MS}ms" rate "${RATE_KBIT}kbit" loss random "${LOSS_PCT}%"
    ;;
  blackout)
    DURATION_S="${1:?blackout duration seconds required}"
    tc qdisc replace dev "$IFACE" root netem loss 100%
    sleep "$DURATION_S"
    tc qdisc del dev "$IFACE" root 2>/dev/null || true
    ;;
  *)
    echo "Unknown profile: $CMD" >&2
    exit 1
    ;;
esac
