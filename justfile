# MateSec unified build, test, and drill commands
set shell := ["bash", "-euo", "pipefail", "-c"]

default: build

# Build all components (Rust workspace + Go Hub)
build: build-rust build-hub

# Build Rust data plane crates and matesec-cli binary
build-rust:
    cargo build --workspace

# Build Go control plane (matesec-hub)
build-hub:
    cd apps/matesec-hub && go build -o matesec-hub ./cmd/matesec-hub

# Build Vue 3 minimalist console (uses npm, not pnpm)
build-web:
    cd web && npm install && npm run build
    mkdir -p apps/matesec-hub/internal/webui/static
    cp -R web/dist/* apps/matesec-hub/internal/webui/static/

# Run all unit tests (Rust + Go)
test: test-rust test-hub

# Run Rust workspace unit tests
test-rust:
    cargo test --workspace

# Run Go control plane unit tests
test-hub:
    cd apps/matesec-hub && go test -v ./...

# Enforce Zero-Panic data plane rule (no unwrap/expect in non-test code)
check-no-panic:
    @echo "Checking for unwrap()/expect() in Rust production code..."
    @! grep -rnE '\.(unwrap|expect)\(' crates/ apps/matesec-cli/src/ --include='*.rs' | grep -v '#\[cfg(test)\]' | grep -v 'tests/' || (echo "ERROR: found unwrap()/expect() in production path"; exit 1)
    @echo "OK: Zero-panic check passed."

# Pack default bundle into unsigned .tar.zst (use --sign-key for signed bundle)
pack-default-bundle out="demo/default.tar.zst":
    cargo run -p matesec-cli -- policy pack bundles/default --out {{out}}

# Run local MateSec Agent proxy with default bundle
run-agent listen="127.0.0.1:18080" upstream="127.0.0.1:19000":
    cargo run -p matesec-cli -- up --listen {{listen}} --upstream {{upstream}} --bundle bundles/default --demo-headers

# Run Go control plane Hub
run-hub grpc="127.0.0.1:9090" http="127.0.0.1:9443":
    cd apps/matesec-hub && go run ./cmd/matesec-hub --grpc-addr {{grpc}} --http-addr {{http}} --bundle-dir ../../bundles/default

# Regenerate Go/Rust stubs when protoc is installed (optional; MVP uses JSON gRPC codec)
proto:
    @command -v protoc >/dev/null 2>&1 || (echo "protoc not installed; MVP Hub uses built-in JSON gRPC codec."; exit 0)
    protoc -I proto proto/matesec/v1/*.proto --go_out=apps/matesec-hub --go-grpc_out=apps/matesec-hub

# End-to-end Red/Blue drill (starts Hub + mock upstream + matesec-cli + 10-scenario suite)
demo:
    bash demo/run_demo.sh

# Run full .harness engineering constraint gate (Rust zero-panic + Go + Web)
harness:
    bash .harness/check.sh --all
