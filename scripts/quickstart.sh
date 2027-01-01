#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HUB_DIR="$ROOT_DIR/apps/matesec-hub"
BIN="$HUB_DIR/matesec-hub"
HTTP_ADDR="${MATESEC_HTTP_ADDR:-127.0.0.1:9443}"
GRPC_ADDR="${MATESEC_GRPC_ADDR:-127.0.0.1:9090}"

if [[ ! -x "$BIN" ]]; then
  echo "[MateSec] Building matesec-hub..."
  (cd "$HUB_DIR" && go build -o matesec-hub ./cmd/matesec-hub)
fi

echo "[MateSec] Starting control plane at http://$HTTP_ADDR (gRPC: $GRPC_ADDR)..."
echo "[MateSec] Press Ctrl+C to stop."
echo ""
echo "  Quick verification commands (in another terminal):"
echo "    matesec-cli hub status --hub http://$HTTP_ADDR"
echo "    matesec-cli guard --bundle $ROOT_DIR/bundles/default --tool read_file --args '{\"path\":\"/etc/shadow\"}'"
echo "    matesec-cli service print --target launchd --hub http://$HTTP_ADDR"
echo ""

cd "$HUB_DIR"
exec "$BIN" --bundle-dir "$ROOT_DIR/bundles/default" --grpc-addr "$GRPC_ADDR" --http-addr "$HTTP_ADDR"
