#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/matesec-demo.XXXXXX")"
UPSTREAM_PORT="${MATESEC_DEMO_UPSTREAM_PORT:-19000}"
PROXY_PORT="${MATESEC_DEMO_PROXY_PORT:-18080}"
HUB_HTTP_PORT="${MATESEC_DEMO_HUB_HTTP_PORT:-19443}"
HUB_GRPC_PORT="${MATESEC_DEMO_HUB_GRPC_PORT:-19090}"
SOCK_PATH="${TMP_DIR}/matesec.sock"
DB_PATH="${TMP_DIR}/matesec.db"
CLI_BIN="${ROOT_DIR}/target/debug/matesec-cli"
HUB_BIN="${ROOT_DIR}/apps/matesec-hub/matesec-hub"

cleanup() {
  for pid in "${AGENT_PID:-}" "${HUB_PID:-}" "${UPSTREAM_PID:-}"; do
    if [[ -n "$pid" ]]; then
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

if [[ ! -x "${CLI_BIN}" ]]; then
  echo "[demo] Building matesec-cli..."
  cargo build --manifest-path "${ROOT_DIR}/Cargo.toml" -p matesec-cli
fi

if [[ ! -x "${HUB_BIN}" ]]; then
  echo "[demo] Building matesec-hub..."
  (cd "${ROOT_DIR}/apps/matesec-hub" && go build -o matesec-hub ./cmd/matesec-hub)
fi

echo "[demo] Starting Go Hub on http://127.0.0.1:${HUB_HTTP_PORT} (gRPC :${HUB_GRPC_PORT})..."
"${HUB_BIN}" \
  --grpc-addr "127.0.0.1:${HUB_GRPC_PORT}" \
  --http-addr "127.0.0.1:${HUB_HTTP_PORT}" \
  --db "${TMP_DIR}/hub.db" \
  --bundle-dir "${ROOT_DIR}/bundles/default" \
  --ocsf-log "${TMP_DIR}/hub-ocsf.jsonl" >"${TMP_DIR}/hub.log" 2>&1 &
HUB_PID=$!

echo "[demo] Starting mock upstream on 127.0.0.1:${UPSTREAM_PORT}..."
python3 "${ROOT_DIR}/demo/mock_upstream.py" "${UPSTREAM_PORT}" >"${TMP_DIR}/upstream.log" 2>&1 &
UPSTREAM_PID=$!

# Wait for Hub readiness before launching Agent.
for _ in $(seq 1 30); do
  if curl -sf "http://127.0.0.1:${HUB_HTTP_PORT}/api/v1/status" >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done

echo "[demo] Starting matesec-cli proxy on 127.0.0.1:${PROXY_PORT} (syncing to Hub)..."
"${CLI_BIN}" up \
  --listen "127.0.0.1:${PROXY_PORT}" \
  --upstream "http://127.0.0.1:${UPSTREAM_PORT}" \
  --bundle "${ROOT_DIR}/bundles/default" \
  --socket "${SOCK_PATH}" \
  --db "${DB_PATH}" \
  --hub "http://127.0.0.1:${HUB_HTTP_PORT}" \
  --sync-secs 1 \
  --demo-headers >"${TMP_DIR}/agent.log" 2>&1 &
AGENT_PID=$!

for _ in $(seq 1 30); do
  if [[ -S "${SOCK_PATH}" ]] && curl -sf "http://127.0.0.1:${PROXY_PORT}/api/health" >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done

python3 "${ROOT_DIR}/demo/red_team_attack.py" \
  "http://127.0.0.1:${PROXY_PORT}" \
  "${SOCK_PATH}" \
  "${CLI_BIN}" \
  "${ROOT_DIR}/bundles/default" \
  "http://127.0.0.1:${HUB_HTTP_PORT}" \
  "${DB_PATH}"

echo ""
echo "[demo] Recent agent decision logs (showing sub-2ms decision_latency_us):"
grep 'decision' "${TMP_DIR}/agent.log" | tail -n 10 || true
