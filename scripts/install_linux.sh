#!/usr/bin/env bash
# pqdisco - Linux/macOS install from a source checkout (editable, with optional extras)
# Usage: ./scripts/install_linux.sh [extras]   e.g. ./scripts/install_linux.sh dev,remote,snmp
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
EXTRAS="${1-remote,snmp}"

is_supported_py() {
  "$1" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 12) else 1)' >/dev/null 2>&1
}

find_python() {
  local c p v
  for c in python3.14 python3.13 python3.12 python3 python; do
    if command -v "$c" >/dev/null 2>&1 && is_supported_py "$c"; then
      command -v "$c"
      return 0
    fi
  done
  for v in 3.14 3.13 3.12; do
    for p in "/usr/bin/python$v" "/usr/local/bin/python$v" "$HOME/.local/bin/python$v"; do
      if [[ -x "$p" ]] && is_supported_py "$p"; then
        echo "$p"
        return 0
      fi
    done
  done
  return 1
}

PYTHON="$(find_python)" || {
  echo "Python 3.12+ not found. Install it (e.g. from https://www.python.org/downloads/) and re-run." >&2
  exit 1
}
echo "Using Python: $PYTHON"

# System and Homebrew Pythons are externally managed (PEP 668); always install into a venv.
"$PYTHON" -m venv .venv
VENV_PY=".venv/bin/python"
"$VENV_PY" -m pip install --upgrade pip
if [[ -n "$EXTRAS" ]]; then
  "$VENV_PY" -m pip install -e ".[$EXTRAS]"
else
  "$VENV_PY" -m pip install -e .
fi

echo ""
echo "Installed into $ROOT/.venv - activate it with: source .venv/bin/activate"
echo "Next: pqdisco init --doctor"
echo "      pqdisco doctor --fix   # installs optional tools (sslyze, paramiko, acdi, testssl.sh, OpenSSL)"
