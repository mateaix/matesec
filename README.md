# MateSec

**Open-source, millisecond-latency, active-defense cybersecurity agent platform** for intranet deployments (100% offline / zero GPU) and local AI Agents / MCP gateways.

Instead of blunt `403 Forbidden` blocks that teach attackers to probe faster, MateSec intercepts HTTP / SSE / WebSocket / MCP traffic at the edge with sub-millisecond L0–L3 decisions and turns attacks back using **AI Tarpits**, **Honey-LOOT canary credentials**, **session micro-isolation**, **egress DLP secret redaction**, and **MCP Tool-Poisoning / Rug-Pull sanitization**.

---

## Architecture

```mermaid
flowchart LR
  Client["AI Agent / Client"] --> Proxy["matesec-proxy (Rust tokio + hyper)"]
  Proxy --> Engine["matesec-engine (L0 AC + De-obfuscate + L1 CEL + L2 Entropy + L3 Hook)"]
  Engine --> Action{"Active Defense"}
  Action -->|Allow / Warn| Upstream["Upstream App / MCP Server"]
  Upstream -->|DLP + MCP Guard| Client
  Action -->|Tarpit + Honey-LOOT| Sinkhole["Async Decoy Sinkhole"]
  Action -->|Block| Deny["403 / JSON-RPC Error"]
  Proxy --> Storage["SQLite WAL (OCSF + Offline Queue + ThreatMemory)"]
  Storage --> Agent["matesec-agent (Experts, Skills, Team Playbook, Alerts)"]
  Proxy <-->|Heartbeat / OCSF / Signed .tar.zst| Hub["matesec-hub (Go gRPC + cel-go + SIEM + go:embed UI)"]
  Hub --> Web["Vue 3 Console (12 Locales + Dark/Light + ECharts)"]
  Proxy <-->|UDS IPC| CLI["matesec-cli / REPL / ratatui TUI / Tauri v2"]
```

## Highlights

- **Sub-Millisecond Zero-Panic Data Plane (Rust)**: Strictly enforced `#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]` across every crate. Typical decision latency is **~0.2–0.3ms** (measured in the 13-scenario live drill).
- **L0–L3 Active Defense Funnel**:
  - **De-obfuscation (`normalize.rs`)**: Strips Unicode zero-width/BiDi stealth characters, decodes percent/double encoding, and extracts inline Base64 payloads before L0/L1 scanning.
  - **L0 Fast Filter (`l0_fast.rs`)**: `aho-corasick` signatures (prompt injection, Octop-benchmarked Tool Guard & Shared-Asset protection, SSRF cloud metadata, SQLi, path traversal) + Honey-LOOT canary replay detection + sliding-window rate limits.
  - **L1 Cross-Language CEL (`l1_policy.rs`)**: Shared 14-variable schema validated by Go `cel-go` and executed by Rust `cel-interpreter` (wrapped with `catch_unwind` against parser panics on malformed hot reloads).
  - **L2 Statistical Anomaly (`anomaly.rs`)**: Shannon entropy exfiltration scoring and unique-path scanner sweep detection.
  - **L3 Semantic Hook (`ml.rs`)**: Pluggable ONNX Runtime (`ort`) trait interfaces with zero-weight offline heuristic defaults.
  - **Lock-Free Hot Reload (`hot_reload.rs`)**: Atomic `ArcSwap` policy switching without dropping connections.
- **Active Countermeasures & Egress Defense**:
  - **AI Tarpit** with progressive severity delay and realistic decoy templates (`ssrf_decoy`, `login_brute_force`, `mcp_exfil_decoy`, `mcp_prompt_injection`).
  - **Honey-LOOT** decoy credentials planted into Tarpit responses; lateral replay from any new session triggers instant L0 capture & micro-isolation.
  - **Egress DLP (`dlp.rs`)**: Redacts real AWS keys, `sk-` API secrets, GitHub PATs, PEM private keys, and DB DSN passwords while preserving MateSec Honey-LOOT decoys.
  - **MCP Tool-Poisoning & Rug-Pull Guard (`mcp_guard.rs`)**: Sanitizes poisoned `tools/list` descriptions and detects silent schema mutations via SHA-256 fingerprinting.
  - **MITRE ATT&CK & OWASP LLM Top 10**: Automatically enriches every OCSF `class_uid=2004` finding.
- **Autonomous Security Agent (`crates/matesec-agent`)** — benchmarked from `octop`:
  - 4 built-in **Security Experts**: `sentinel-zero-trust`, `deception-hunter`, `intranet-waf`, `redteam-auditor`.
  - 4 executable **Defense Skills**: `threat-hunt`, `ioc-extract`, `posture-audit`, `auto-harden` (synthesizes & CEL-validates candidate rules).
  - Persistent **SQLite WAL ThreatMemory** + background **patrol loop**.
  - **SecurityTeamCoordinator** incident-response playbook (Markdown/JSON).
  - Deduplicating **Alert Channels** (Generic Webhook, Slack, Feishu/Lark, DingTalk).
- **Go Control Plane (`apps/matesec-hub`)**:
  - `cel-go` pre-flight validation + dry-run + deterministic `.tar.zst` packaging + Ed25519 signing (cross-language verified by Rust).
  - gRPC services (JSON codec, zero `protoc` dependency) + REST mirrors + fleet metrics aggregation + `/api/v1/threat-intel` + `/api/v1/bundles/history` + `/api/v1/report/markdown`.
  - `go:embed` **Vue 3 + TypeScript + Tailwind + ECharts Console** with **12 global languages** (incl. Arabic RTL) and **Light / Dark / System** themes.
- **CLI / Interactive REPL / `ratatui` TUI (`apps/matesec-cli`)**:
  - `init`, `doctor`, `config`, `guard`, `events`, `session`, `expert`, `skill`, `memory`, `playbook`, `policy load|pack|diff`, `status`, `panic`, `join`, `up`, `repl`, `tui`.

## Quickstart

```bash
# Run the full 13-scenario Red/Blue drill (Go Hub + mock upstream + Rust proxy + attacks)
bash demo/run_demo.sh

# Initialize ~/.matesec/ and inspect system health
cargo run -p matesec-cli -- init --gen-keys
cargo run -p matesec-cli -- doctor --bundle bundles/default

# Run an instant offline MCP Tool Guard dry-run
cargo run -p matesec-cli -- guard --bundle bundles/default --tool read_file --args '{"path":".octop/SOUL.md"}'

# Launch interactive slash-command defense REPL
cargo run -p matesec-cli -- repl --bundle bundles/default

# Launch minimalist real-time terminal War Room (keys: t=theme, l=12 locales, p=panic, r=refresh, q=quit)
cargo run -p matesec-cli -- tui --bundle bundles/default

# Run full .harness engineering constraint gates
bash .harness/check.sh --all
```

## Engineering Gates (`.harness`)

Every commit is validated by `.harness/hooks/`:
- Zero-Panic Rust check (`cargo clippy --workspace --lib --bins -- -D clippy::unwrap_used -D clippy::expect_used`)
- Full Rust workspace unit tests (`cargo test --workspace`)
- Go Hub `go vet ./... && go test ./... && go build ./...`
- Web Console `npx tsc --noEmit && npm run build` (12-locale type parity)
- Conventional Commit format + runtime artifact hygiene guard

## Repository Layout

- `proto/matesec/v1/` — Protobuf contracts (`agent`, `bundle`, `event`, `control`)
- `crates/matesec-core/` — Config, OCSF, MITRE/OWASP, metrics, signed `.tar.zst` bundles & diff
- `crates/matesec-storage/` — SQLite WAL audit log, offline sync queue, session policies
- `crates/matesec-engine/` — De-obfuscation, L0 AC, L1 CEL, L2 entropy/anomaly, L3 trait, `ArcSwap`
- `crates/matesec-proxy/` — Transparent HTTP/SSE/WS/MCP proxy, DLP, MCP guard, Tarpit, Honey-LOOT
- `crates/matesec-ipc/` — Local UDS IPC control protocol
- `crates/matesec-agent/` — Experts, Skills, ThreatMemory, Patrol, AgentTeam playbook, Alerts
- `apps/matesec-cli/` — Single-binary CLI daemon, REPL, `ratatui` TUI, Hub sync loop
- `apps/matesec-hub/` — Go control plane (gRPC, `cel-go`, SQLite WAL, SIEM, `go:embed` Web UI)
- `apps/matesec-desktop/` — Tauri v2 desktop shell skeleton (sidecar + tray + IPC bridge)
- `web/` — Vue 3 + TypeScript + Tailwind CSS + ECharts console (12 languages, Dark/Light/System)
- `bundles/default/` — Default out-of-the-box active-defense bundle
- `demo/` — Automated 13-scenario Red/Blue drill
