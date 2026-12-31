# MateSec `.harness` Engineering Constraints

Every commit in this repository is gated locally by `.harness/hooks/` (`core.hooksPath = .harness/hooks`).

## Gates Executed
1. **Hygiene Gate**: Rejects staged runtime artifacts (`*.db`, `*.db-wal`, `*.db-shm`, `*.sock`, `apps/matesec-hub/matesec-hub`).
2. **Rust Data-Plane Gate** (triggered on `crates/*`, `apps/matesec-cli/*`, `bundles/*`, `Cargo.toml`):
   - Zero-Panic rule: `cargo clippy --workspace --lib --bins -- -D clippy::unwrap_used -D clippy::expect_used`
   - Unit tests: `cargo test --workspace`
3. **Go Control-Plane Gate** (triggered on `apps/matesec-hub/*`, `bundles/*`):
   - `go vet ./... && go test ./... && go build ./...`
4. **Web Console Gate** (triggered on `web/*`):
   - `npx tsc --noEmit && npm run build` (checks all 12 locale dictionaries)
5. **Commit Gate** (`commit-msg`):
   - Enforces Conventional Commits: `feat|fix|chore|docs|refactor|test|ci|perf|security[(scope)]: summary`
   - Verifies author identity: `rex <rex@easeos.com>`

## Commands
- Full check: `bash .harness/check.sh --all` (or `just harness`)
- Staged check: `bash .harness/check.sh --staged`
