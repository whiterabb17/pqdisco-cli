#!/usr/bin/env bash
# Offline Linux host agent — run collectors and emit evidence.zip for the assessor.
set -euo pipefail

usage() {
  echo "Usage: $0 -c CUSTOMER_ID -r RUN_ID -o OUTPUT.zip [-C COLLECTORS_ROOT]" >&2
  exit 1
}

CUSTOMER_ID=""
RUN_ID=""
OUTPUT_ZIP=""
COLLECTORS_ROOT=""

while getopts "c:r:o:C:h" opt; do
  case "$opt" in
    c) CUSTOMER_ID="$OPTARG" ;;
    r) RUN_ID="$OPTARG" ;;
    o) OUTPUT_ZIP="$OPTARG" ;;
    C) COLLECTORS_ROOT="$OPTARG" ;;
    h|*) usage ;;
  esac
done

[[ -n "$CUSTOMER_ID" && -n "$RUN_ID" && -n "$OUTPUT_ZIP" ]] || usage

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -z "$COLLECTORS_ROOT" ]]; then
  COLLECTORS_ROOT="$(cd "$SCRIPT_DIR/../../collectors" 2>/dev/null && pwd || true)"
fi
[[ -d "$COLLECTORS_ROOT/unix" ]] || {
  echo "CollectorsRoot missing unix/ — use -C" >&2
  exit 1
}

HOST_ID="$(hostname -s 2>/dev/null || hostname)"
STAGING="$(mktemp -d)"
trap 'rm -rf "$STAGING"' EXIT
RAW_DIR="$STAGING/raw"
mkdir -p "$RAW_DIR"

OUT_JSONL="$RAW_DIR/unix_host_${CUSTOMER_ID}__${HOST_ID}.jsonl"
PY="${PYTHON:-python3}"
COL_PY="$COLLECTORS_ROOT/unix/collect_host_crypto.py"

if [[ -f "$COLLECTORS_ROOT/unix/collect_host_crypto.sh" ]]; then
  bash "$COLLECTORS_ROOT/unix/collect_host_crypto.sh" "$OUT_JSONL"
elif [[ -f "$COL_PY" ]]; then
  export PYTHONPATH="${PYTHONPATH:-}:$(cd "$COLLECTORS_ROOT/../orchestrator" 2>/dev/null && pwd || true)"
  "$PY" "$COL_PY" "$OUT_JSONL"
else
  echo "No unix collector found under $COLLECTORS_ROOT" >&2
  exit 1
fi

PACK_PY="$SCRIPT_DIR/pack_evidence.py"
if [[ ! -f "$PACK_PY" ]]; then
  echo "missing pack_evidence.py beside collect_agent.sh" >&2
  exit 1
fi

"$PY" "$PACK_PY" \
  --customer-id "$CUSTOMER_ID" \
  --run-id "$RUN_ID" \
  --host-id "$HOST_ID" \
  --raw-dir "$RAW_DIR" \
  -o "$OUTPUT_ZIP"

echo "host_id=$HOST_ID run_id=$RUN_ID customer_id=$CUSTOMER_ID"