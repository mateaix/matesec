#!/usr/bin/env bash
# MateSec engineering constraint harness.
# Usage:
#   bash .harness/check.sh --staged   (change-aware pre-commit gate)
#   bash .harness/check.sh --all      (full repository gate)
set -euo pipefail

# Never leak hook GIT_DIR/GIT_WORK_TREE into test subprocesses (Octop lesson).
unset GIT_DIR GIT_WORK_TREE

ROOT="$(git rev-parse --show-toplevel)"
cd "$ROOT"

MODE="${1:---all}"
RUN_RUST=0
RUN_GO=0
RUN_WEB=0

if [[ "$MODE" == "--all" ]]; then
  RUN_RUST=1
  RUN_GO=1
  RUN_WEB=1
else
  STAGED_LIST="$(git diff --cached --name-only --no-renames || true)"
  if [[ -z "$STAGED_LIST" ]]; then
    echo "[.harness] No staged files — skipping checks."
    exit 0
  fi

  # Hygiene gate: block runtime artifacts from ever entering git history.
  while IFS= read -r f; do
    [[ -z "$f" ]] && continue
    case "$f" in
      *.db|*.db-wal|*.db-shm|*.sock|apps/matesec-hub/matesec-hub)
        echo "[.harness] ERROR: forbidden runtime artifact staged: $f" >&2
        exit 1
        ;;
      Cargo.toml|Cargo.lock|crates/*|apps/matesec-cli/*)
        RUN_RUST=1
        ;;
      bundles/*)
        RUN_RUST=1
        RUN_GO=1
        ;;
      apps/matesec-hub/*)
        RUN_GO=1
        ;;
      web/*)
        RUN_WEB=1
        ;;
    esac
  done <<< "$STAGED_LIST"
fi

echo "[.harness] mode=$MODE rust=$RUN_RUST go=$RUN_GO web=$RUN_WEB"

if [[ "$RUN_RUST" == "1" ]]; then
  echo "[.harness] Rust: zero-panic clippy (-D clippy::unwrap_used -D clippy::expect_used)"
  cargo clippy --workspace --lib --bins -- -D clippy::unwrap_used -D clippy::expect_used
  echo "[.harness] Rust: workspace tests"
  cargo test --workspace
fi

if [[ "$RUN_GO" == "1" ]]; then
  echo "[.harness] Go Hub: go vet + go test + go build"
  (
    cd "$ROOT/apps/matesec-hub"
    go vet ./...
    go test ./...
    go build ./...
  )
fi

if [[ "$RUN_WEB" == "1" ]]; then
  echo "[.harness] Web Console: tsc --noEmit + npm run build"
  (
    cd "$ROOT/web"
    npx tsc --noEmit
    npm run build
  )
fi

echo "[.harness] ALL GATES PASSED."
