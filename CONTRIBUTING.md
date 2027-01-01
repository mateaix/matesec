# Contributing to MateSec

Thanks for contributing to **MateSec**! We keep the codebase lean, fast, zero-panic, and 100% runnable offline without external dependencies (no Redis, Kafka, or GPUs).

## 5-Minute Local Setup

```bash
# 1. Verify full toolchain (Rust, Go 1.23+, Node 22+)
bash .harness/check.sh --all

# 2. Run the data-plane latency benchmark
cargo run -p matesec-cli -- bench --requests 5000

# 3. Start the Hub + embedded Web Console
bash scripts/quickstart.sh
```

## Engineering Rules

1. **Zero-Panic Rust Data Plane**: Production code under `crates/` and `apps/matesec-cli/src/` must never use `.unwrap()` or `.expect()`. CI enforces `-D clippy::unwrap_used -D clippy::expect_used`.
2. **SQLite Single-Connection Safety**: In Go Hub (`apps/matesec-hub/internal/store`), `SetMaxOpenConns(1)` is active — never run nested queries inside an open `rows.Next()` loop.
3. **12-Locale Exact Key Parity**: Any UI string added to `web/src/i18n/types.ts` must be added to all 12 locale files in `web/src/i18n/locales/`.
4. **Conventional Commits**: Use `<type>(<scope>): <summary>` (e.g., `feat(hub): ...`, `fix(web): ...`, `docs(deploy): ...`).

## Contributing a New CEL Rule Template

1. Add your rule entry to `builtinPolicyTemplates()` in `apps/matesec-hub/internal/grpcapi/policy_templates.go`.
2. Ensure the expression uses the shared 14-variable schema and returns `bool`.
3. Run `cd apps/matesec-hub && go test ./internal/grpcapi -run TestPolicyTemplatesListAndInstall` — the test automatically compiles and installs every template via `cel-go`.
4. Open a Pull Request!
