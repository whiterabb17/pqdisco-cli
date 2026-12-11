#!/usr/bin/env bash
# Unix host crypto collector wrapper — prefers sibling Python script.
set -euo pipefail
OUT="${1:?output jsonl path}"
DIR="$(cd "$(dirname "$0")" && pwd)"
PYTHON="${PYTHON:-python3}"
mkdir -p "$(dirname "$OUT")"
exec "$PYTHON" "$DIR/collect_host_crypto.py" "$OUT"
