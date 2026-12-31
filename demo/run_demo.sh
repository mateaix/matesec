#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/matesec-demo.XXXXXX")"
UPSTREAM_PORT="${MATESEC_DEMO_UPSTREAM_PORT:-19000}"
PROXY_PORT="${MATESEC_DEMO_PROXY_PORT:-18080}"
SOCK_PATH="${TMP_DIR}/matesec.sock"
DB_PATH="${TMP_DIR}/matesec.db"
CLI_BIN="${ROOT_DIR}/target/debug/matesec-cli"

cleanup() {
  if [[ -n "${AGENT_PID:-}" ]]; then
    kill "${AGENT_PID}" 2>/dev/null || true
    wait "${AGENT_PID}" 2>/dev/null || true
  fi
  if [[ -n "${UPSTREAM_PID:-}" ]]; then
    kill "${UPSTREAM_PID}" 2>/dev/null || true
    wait "${UPSTREAM_PID}" 2>/dev/null || true
  fi
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

if [[ ! -x "${CLI_BIN}" ]]; then
  echo "[demo] Building matesec-cli..."
  cargo build --manifest-path "${ROOT_DIR}/Cargo.toml" -p matesec-cli
fi

echo "[demo] Starting mock upstream on 127.0.0.1:${UPSTREAM_PORT}..."
python3 "${ROOT_DIR}/demo/mock_upstream.py" "${UPSTREAM_PORT}" >"${TMP_DIR}/upstream.log" 2>&1 &
UPSTREAM_PID=$!

echo "[demo] Starting matesec-cli proxy on 127.0.0.1:${PROXY_PORT}..."
"${CLI_BIN}" up \
  --listen "127.0.0.1:${PROXY_PORT}" \
  --upstream "http://127.0.0.1:${UPSTREAM_PORT}" \
  --bundle "${ROOT_DIR}/bundles/default" \
  --socket "${SOCK_PATH}" \
  --db "${DB_PATH}" \
  --demo-headers >"${TMP_DIR}/agent.log" 2>&1 &
AGENT_PID=$!

# Wait for proxy & IPC socket readiness.
for i in $(seq 1 30); do
  if [[ -S "${SOCK_PATH}" ]] && curl -sf "http://127.0.0.1:${PROXY_PORT}/api/health" >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done

# Note: initial health poll counts as 1 benign request on default IP session.
python3 "${ROOT_DIR}/demo/red_team_attack.py" \
  "http://127.0.0.1:${PROXY_PORT}" \
  "${SOCK_PATH}" \
  "${CLI_BIN}" \
  "${ROOT_DIR}/bundles/default"

echo ""
echo "[demo] Recent agent decision logs (showing sub-2ms decision_latency_us):"
grep 'decision' "${TMP_DIR}/agent.log" | tail -n 10 || true
