#!/usr/bin/env bash
# PQDisco protocol lab helper — init | up | down | probe | smoke | doctor | client-probe
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LAB_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$LAB_DIR/.." && pwd)"
COMPOSE=(docker compose -f "$LAB_DIR/compose.yaml" --env-file "$LAB_DIR/.env")
CERT_DIR="$LAB_DIR/fixtures/certs"
PROFILE_HOST="profiles/lab-protocol.yaml"
PROFILE_COMPOSE="profiles/lab-protocol.compose.yaml"

usage() {
  cat <<'EOF'
Usage: lab.sh <command>

  init          Generate throwaway TLS certs and .env (from .env.example)
  up            Start fixture containers (TLS/SSH/SNMP/IKE)
  down          Stop and remove lab containers
  doctor        Run pqdisco doctor against the host lab profile
  probe         Host-mode: pqdisco probe (+ collect for SNMPv3)
  smoke         Host-mode: probe/collect/score and assert expected tokens
  client-probe  Compose-mode: run probe inside pqdisco-client profile

Environment:
  PQDISCO_BIN   Override pqdisco executable (default: pqdisco on PATH)
  LAB_SNMP_AUTH / LAB_SNMP_PRIV — SNMPv3 secrets (also via lab/.env)
EOF
}

ensure_env() {
  if [[ ! -f "$LAB_DIR/.env" ]]; then
    cp "$LAB_DIR/.env.example" "$LAB_DIR/.env"
    echo "Created $LAB_DIR/.env from .env.example"
  fi
  # shellcheck disable=SC1091
  set -a
  # shellcheck source=/dev/null
  source "$LAB_DIR/.env"
  set +a
}

run_openssl() {
  if command -v openssl >/dev/null 2>&1; then
    openssl "$@"
    return
  fi
  if command -v docker >/dev/null 2>&1; then
    docker run --rm -v "$CERT_DIR:/certs" alpine/openssl "$@"
    return
  fi
  echo "openssl (or Docker for alpine/openssl) is required for lab init" >&2
  exit 1
}

gen_cert() {
  local name="$1"
  local cn="$2"
  local crt="$CERT_DIR/${name}.crt"
  local key="$CERT_DIR/${name}.key"
  local key_arg out_arg
  if command -v openssl >/dev/null 2>&1; then
    key_arg="$key"
    out_arg="$crt"
  else
    key_arg="/certs/${name}.key"
    out_arg="/certs/${name}.crt"
  fi
  if [[ -f "$crt" && -f "$key" ]]; then
    echo "Keeping existing $name cert"
    return 0
  fi
  run_openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
    -keyout "$key_arg" -out "$out_arg" \
    -subj "/CN=${cn}/O=PQDisco Lab/C=ZZ" \
    -addext "subjectAltName=DNS:${cn},DNS:localhost,IP:127.0.0.1" \
    >/dev/null 2>&1 || run_openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
    -keyout "$key_arg" -out "$out_arg" \
    -subj "/CN=${cn}/O=PQDisco Lab/C=ZZ"
  echo "Generated $name cert ($cn)"
}

cmd_init() {
  ensure_env
  mkdir -p "$CERT_DIR"
  gen_cert legacy tls-legacy.lab.pqdisco
  gen_cert modern tls-modern.lab.pqdisco
  echo "Lab init complete. Next: $0 up"
}

cmd_up() {
  ensure_env
  if [[ ! -f "$CERT_DIR/legacy.crt" || ! -f "$CERT_DIR/modern.crt" ]]; then
    echo "Missing certs — running init first"
    cmd_init
  fi
  "${COMPOSE[@]}" up -d --build
  echo "Fixtures up. Host ports: TLS 8443/8444, SSH 2222/2223, SNMP 1161/udp, IKE 500/4500/udp"
}

cmd_down() {
  ensure_env
  "${COMPOSE[@]}" down --remove-orphans
}

run_host_pqdisco() {
  (
    cd "$LAB_DIR"
    export PQDISCO_HOME="$LAB_DIR"
    export LAB_SNMP_AUTH="${LAB_SNMP_AUTH:-lab-snmp-auth-change-me}"
    export LAB_SNMP_PRIV="${LAB_SNMP_PRIV:-lab-snmp-priv-change-me}"
    if [[ -n "${PQDISCO_BIN:-}" ]]; then
      "$PQDISCO_BIN" "$@"
      return
    fi
    if python3 -c "import pqdisco" >/dev/null 2>&1; then
      python3 -m pqdisco "$@"
      return
    fi
    if python -c "import pqdisco" >/dev/null 2>&1; then
      python -m pqdisco "$@"
      return
    fi
    if command -v pqdisco >/dev/null 2>&1; then
      pqdisco "$@"
      return
    fi
    echo "pqdisco not available; set PQDISCO_BIN or pip install -e '.[dev,remote,snmp]' from $REPO_ROOT" >&2
    exit 1
  )
}

cmd_doctor() {
  ensure_env
  run_host_pqdisco doctor --profile "$PROFILE_HOST" --no-fix || true
}

cmd_probe() {
  ensure_env
  echo "== collect (SNMPv3 fingerprint) =="
  run_host_pqdisco collect --profile "$PROFILE_HOST"
  echo "== probe (TLS/SSH/IKE) =="
  run_host_pqdisco probe --profile "$PROFILE_HOST" --depth deep
}

assert_smoke_tokens() {
  local raw="$LAB_DIR/out/raw"
  if [[ ! -d "$raw" ]]; then
    echo "FAIL: missing $raw" >&2
    exit 1
  fi
  local blob
  blob="$(cat "$raw"/*.jsonl 2>/dev/null || true)"
  if [[ -z "$blob" ]]; then
    echo "FAIL: no JSONL under $raw" >&2
    exit 1
  fi
  local missing=0
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ -z "$line" || "$line" =~ ^# ]] && continue
    if ! grep -Fqi -- "$line" <<<"$blob"; then
      echo "FAIL: expected token not found in lab JSONL: $line" >&2
      missing=1
    else
      echo "OK: found '$line'"
    fi
  done <"$LAB_DIR/expected/smoke-tokens.txt"
  if [[ "$missing" -ne 0 ]]; then
    exit 1
  fi
  echo "Smoke token checks passed"
}

cmd_smoke() {
  ensure_env
  cmd_up
  echo "Waiting for listeners..."
  sleep 5
  cmd_probe
  echo "== score =="
  run_host_pqdisco score --customer lab-protocol || true
  assert_smoke_tokens
}

cmd_client_probe() {
  ensure_env
  if [[ ! -f "$CERT_DIR/legacy.crt" ]]; then
    cmd_init
  fi
  "${COMPOSE[@]}" --profile client up -d --build
  echo "Waiting for listeners..."
  sleep 5
  "${COMPOSE[@]}" --profile client run --rm \
    -e LAB_SNMP_AUTH="${LAB_SNMP_AUTH:-lab-snmp-auth-change-me}" \
    -e LAB_SNMP_PRIV="${LAB_SNMP_PRIV:-lab-snmp-priv-change-me}" \
    pqdisco-client collect --profile "$PROFILE_COMPOSE"
  "${COMPOSE[@]}" --profile client run --rm \
    -e LAB_SNMP_AUTH="${LAB_SNMP_AUTH:-lab-snmp-auth-change-me}" \
    -e LAB_SNMP_PRIV="${LAB_SNMP_PRIV:-lab-snmp-priv-change-me}" \
    pqdisco-client probe --profile "$PROFILE_COMPOSE" --depth deep
}

main() {
  local cmd="${1:-}"
  shift || true
  case "$cmd" in
    init) cmd_init "$@" ;;
    up) cmd_up "$@" ;;
    down) cmd_down "$@" ;;
    doctor) cmd_doctor "$@" ;;
    probe) cmd_probe "$@" ;;
    smoke) cmd_smoke "$@" ;;
    client-probe) cmd_client_probe "$@" ;;
    -h|--help|help|"") usage ;;
    *)
      echo "Unknown command: $cmd" >&2
      usage
      exit 1
      ;;
  esac
}

main "$@"
