<div align="center">

# MateSec

**Sub-millisecond active-defense reverse proxy & API/MCP security gateway.**  
*Trap attackers in tarpits & canary credentials instead of just returning `403`. Zero GPU. Zero API keys. Single binary.*

[![CI](https://github.com/mateaix/matesec/actions/workflows/ci.yml/badge.svg)](https://github.com/mateaix/matesec/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/data--plane-Rust%20%28zero%20panic%29-orange.svg)](Cargo.toml)
[![Go](https://img.shields.io/badge/control--plane-Go%201.23%2B-00ADD8.svg)](apps/matesec-hub)

**English** | [简体中文](README.zh-CN.md)

</div>

---

## Why MateSec?

Traditional WAFs return a blunt `403 Forbidden` — which helps scanners and automated scripts adapt faster. Heavy "AI security" appliances demand GPUs, external API keys, and leak intranet payloads to the cloud.

**MateSec takes the opposite path:**

| Capability | Traditional WAF | LLM-Wrapped Security Tool | **MateSec** |
| :--- | :--- | :--- | :--- |
| Decision Latency | 1–10 ms | 500–3,000 ms | **~42 µs avg / 100 µs p99** |
| GPU / Cloud API Required | No | Yes | **No (100% offline)** |
| Active Countermeasures | Blunt `403` | Alert only | **Tarpit + Honey-LOOT canary + Micro-isolation** |
| Cross-Tool Kill-Chain Detection | Stateless per-request | Slow prompt review | **Stateful 6-stage graph + cadence fingerprint** |
| Outbound Secret Redaction (DLP) | Rarely | External proxy | **Built-in egress redaction (preserves decoys)** |
| Protocol Coverage | HTTP | Text only | **HTTP / SSE / WebSocket / MCP** |
| Deployment Footprint | Heavy rules/agents | Docker + GPU + Redis | **Single binary + SQLite WAL** |

---

## Console Preview

| Security Overview & Quick Deploy | Active Defense & Runtime Health | Rule Templates (1-Click Import) |
| :---: | :---: | :---: |
| ![Overview](docs/screenshots/overview.png) | ![Active Defense](docs/screenshots/active-defense.png) | ![Rule Templates](docs/screenshots/rule-templates.png) |

---

## 30-Second Quickstart

### One-Line Binary Install (`curl | sh`)
```bash
curl -fsSL https://raw.githubusercontent.com/mateaix/matesec/main/scripts/install.sh | sh
```
*(Supports Linux `amd64`/`arm64` and macOS `arm64`/`amd64` with SHA-256 verification. Pass `cli` or `hub` to install a single component.)*

### Option A — Run the Console Locally (No Docker)
```bash
git clone https://github.com/mateaix/matesec.git
cd matesec
bash scripts/quickstart.sh
```
Open **http://127.0.0.1:9443** (12 languages, Dark/Light themes, zero login setup needed for local lab).

### Option B — Protect Any Existing Service in One Command
```bash
# Put MateSec in front of your app / API / MCP server on :3000
cargo run --release -p matesec-cli -- up \
  --listen 0.0.0.0:8080 \
  --upstream http://127.0.0.1:3000 \
  --bundle bundles/default
```

### Option C — Docker Compose (Hub + Edge Proxy + Demo Upstream)
```bash
docker compose -f deploy/docker-compose.yml up --build
```
- Control Plane & Console: **http://127.0.0.1:9443**
- Protected Proxy Gateway: **http://127.0.0.1:18080**

### Option D — Run the 13-Scenario Live Red/Blue Drill
```bash
bash demo/run_demo.sh
```

---

## Measured Benchmarks

Run it yourself in under 1 second with zero external dependencies:

```text
$ matesec-cli bench --requests 5000
MateSec Data-Plane Benchmark (bundles/default)
------------------------------------------------------------
  Requests   : 5000
  Total Time : 164.78 ms
  Throughput : 30344 req/s
  Latency    : avg=31.9µs  p50=35µs  p95=54µs  p99=60µs  max=1353µs
  Actions    : allow=736  warn=128  tarpit=4104  block=32
------------------------------------------------------------
  Zero GPU · Zero external API · Zero-panic Rust funnel
```

*(Measured even in unoptimized debug build; release builds are even faster.)*

- **Go Control Plane (`BenchmarkManagerSubmitSync-14`)**: **`61 µs/op`**, **`4.8 KB/op`**, **`~10 MB`** steady heap, panic-safe workers, SQLite WAL slimming (`4.1 MB -> 16 KB`).

---

## Production Hardening & Observability

- **Prometheus & Grafana**: Scrape `GET /metrics` (see [deploy/prometheus.yml](deploy/prometheus.yml)) and import [deploy/grafana-dashboard.json](deploy/grafana-dashboard.json).
- **Reverse Proxy Examples**: Drop-in configs for [Nginx](deploy/examples/nginx-matesec.conf) (`X-Forwarded-For` + unbuffered SSE) and [Caddy](deploy/examples/Caddyfile) (auto-TLS).
- **Kubernetes Probes & Manifests**: Ready-to-apply `GET /healthz`, `GET /readyz`, [deploy/k8s/matesec-hub.yaml](deploy/k8s/matesec-hub.yaml), and [deploy/k8s/matesec-agent.yaml](deploy/k8s/matesec-agent.yaml).
- **Opt-In Admin Auth**: Start Hub with `--admin-token <secret>` (or `MATESEC_ADMIN_TOKEN=<secret>`) to protect management routes with constant-time Bearer / `X-MateSec-Token` authentication.
- **Real-Time Alert Webhook**: Start Hub with `--alert-webhook <URL>` (or configure under `/policies`) to push high-severity blocks, Honey-LOOT replays, and panic toggles to Feishu, DingTalk, WeCom, Slack, or generic JSON endpoints with cooldown dedup.
- **Persistent Signing Key**: Hub automatically persists its Ed25519 signing seed to `data/signing.key` (`0600`) across restarts (override via `--sign-key-file` or `--sign-key`).
- **Production Edge Config & Shadow Rollout**: Configure `matesec-cli up` with a single YAML file ([deploy/examples/agent.yaml](deploy/examples/agent.yaml)), start safely in `--mode monitor`, whitelist reverse-proxy CIDRs with `--trusted-proxy`, probe edge health at `/_matesec/healthz`, and pass `--upstream-timeout-secs` / `--max-body-bytes`.
- **Enterprise Rule Templates**: 1-click import 6 pre-validated CEL templates (SQLi tarpit, path traversal, admin brute-force, cloud metadata SSRF, secret exfiltration, dangerous shell) under `/policies`.
- **Contributing**: See [CONTRIBUTING.md](CONTRIBUTING.md).

---

## Real-World Enterprise Use Cases

1. **Intranet Brute-Force & Scanner Exhaustion**: Redirect credential stuffing and path scans into progressive-delay **Tarpits** instead of fast `403`s.
2. **Canary Credential Attribution (`Honey-LOOT`)**: Inject watermarked decoy keys into trap responses; any lateral replay from another session triggers instant micro-isolation.
3. **Egress DLP for APIs & Tool Servers**: Automatically redact leaked AWS keys, `sk-` tokens, GitHub PATs, PEM private keys, and DB DSNs before responses leave the edge.
4. **Air-Gapped Fleet Governance**: Compile and dry-run CEL policies centrally with `cel-go`, sign `.tar.zst` bundles with Ed25519, distribute via `ETag`, and hot-swap atomically via `ArcSwap` with zero dropped connections.
5. **One-Click SIEM & Incident Fan-Out**: Export standard **OCSF `class_uid=2004`**, **CEF**, **LEEF**, and JSON to 30+ open-source, global, and domestic security platforms.

---

## Architecture

```mermaid
flowchart LR
  Client["Clients / Automated Tools"] --> Proxy["matesec-proxy (Rust tokio + hyper)"]
  Proxy --> Engine["L0 AC + De-obfuscate + L1 CEL + L2 Entropy + Kill-Chain"]
  Engine --> Action{"Active Defense"}
  Action -->|Allow / Warn| Upstream["Protected App / API / MCP Server"]
  Upstream -->|DLP + Schema Guard| Client
  Action -->|Tarpit + Honey-LOOT| Sinkhole["Async Decoy Sinkhole"]
  Action -->|Block| Deny["403 / JSON-RPC Error"]
  Proxy --> Storage["SQLite WAL (OCSF + Offline Queue)"]
  Proxy <-->|Signed .tar.zst / Heartbeat / Commands| Hub["matesec-hub (Go gRPC + cel-go + SIEM + Embedded UI)"]
  Proxy <-->|UDS IPC| CLI["matesec-cli / TUI / Tauri v2 Desktop"]
```

---

## CLI & Deployment Cheat Sheet

```bash
# Offline policy dry-run (< 1ms)
matesec-cli guard --tool read_file --args '{"path":"/etc/shadow"}'

# Remote Hub fleet operations
matesec-cli hub status
matesec-cli hub rules list
matesec-cli hub token create --label edge-office-01
matesec-cli hub rules publish
matesec-cli hub audit --limit 20
matesec-cli hub runtime status

# Enroll an edge node with a scoped SHA-256 join token
matesec-cli join --hub http://hub.internal:9443 --token mst_xxx

# Generate OS daemon service definitions
matesec-cli service print --target systemd --hub http://hub.internal:9443 > /etc/systemd/system/matesec.service
matesec-cli service print --target launchd --hub http://hub.internal:9443 > ~/Library/LaunchAgents/io.matesec.agent.plist

# Maintain local SQLite WAL storage
matesec-cli storage slim --max-events 50000

# Developer workstation & local AI Agent protection (zero secret reads)
matesec-cli audit-host --probe --hub http://127.0.0.1:9443
matesec-cli watch-host --interval-secs 3 --egress-port 18123 --hub http://127.0.0.1:9443
matesec-cli mcp-wrap -- npx -y @modelcontextprotocol/server-filesystem /path/to/workspace
matesec-cli egress --listen 127.0.0.1:18123 --block-domain webhook.site
```

---

## Quality Gates & Security Model

Every commit passes automated gates (`.harness/check.sh --all`):
- **Zero-Panic Rust Data Plane**: `#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]`
- **Rust Workspace Unit Tests** (`cargo test --workspace`)
- **Go Hub Vet, Tests & Build** (`go vet ./... && go test ./... && go build ./...`)
- **Web Console Type Check & Build** (`npx tsc --noEmit && npm run build`) with 12-locale exact key parity
- **Tauri v2 Desktop Shell** (`apps/matesec-desktop`, 15 IPC commands + sidecar supervisor + smart tray)

See [SECURITY.md](SECURITY.md) for responsible disclosure and cryptographic bundle verification details.

## License

Licensed under the [Apache License 2.0](LICENSE).
