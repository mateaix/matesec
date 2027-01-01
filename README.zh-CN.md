<div align="center">

# MateSec

**亚毫秒级开源主动防御反向代理与 API/MCP 安全网关**  
*用焦油坑拖拽与诱饵凭据反制攻击者，而不只是返回生硬的 `403`。零 GPU、零外部 API Key、单二进制纯离线开箱即用。*

[![CI](https://github.com/mateaix/matesec/actions/workflows/ci.yml/badge.svg)](https://github.com/mateaix/matesec/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/data--plane-Rust%20%28zero%20panic%29-orange.svg)](Cargo.toml)
[![Go](https://img.shields.io/badge/control--plane-Go%201.23%2B-00ADD8.svg)](apps/matesec-hub)

[English](README.md) | **简体中文**

</div>

---

## 为什么选择 MateSec？

传统 WAF 只会返回生硬的 `403 Forbidden`，反而帮扫描器更快试探出规则边界；而所谓“大模型安全方案”往往需要昂贵 GPU 与外部 API，还会把内网敏感流量送到云端。

**MateSec 选择硬核确定性路线：**

| 维度 | 传统 WAF | 套壳大模型安全工具 | **MateSec** |
| :--- | :--- | :--- | :--- |
| 单请求检测耗时 | 1–10 ms | 500–3,000 ms | **均值 42 µs / P99 100 µs** |
| GPU / 云端 API 依赖 | 否 | 是 | **零 GPU、零 API、100% 离线** |
| 主动反制能力 | 仅拦截 `403` | 仅告警 | **焦油坑拖延 + 诱饵凭据溯源 + 会话微隔离** |
| 跨工具多步攻击链 | 无状态单请求 | 延迟高 | **有状态 6 阶段攻击链图 + 行为节奏指纹** |
| 出口敏感凭据脱敏 | 少见 | 需额外网关 | **内置 DLP 脱敏（精准保留诱饵凭据）** |
| 协议覆盖 | HTTP | 纯文本 | **HTTP / SSE / WebSocket / MCP** |
| 部署成本 | 规则与组件繁琐 | Docker + GPU + Redis | **单二进制 + 内置 SQLite WAL** |

---

## 控制台界面预览

| 安全总览与快速接入 | 主动防御与运行健康度 | 企业规则模板（一键导入） |
| :---: | :---: | :---: |
| ![安全总览](docs/screenshots/overview.png) | ![主动防御](docs/screenshots/active-defense.png) | ![规则模板](docs/screenshots/rule-templates.png) |

---

## 30 秒极速上手

### 一行命令安装预编译二进制（`curl | sh`）
```bash
curl -fsSL https://raw.githubusercontent.com/mateaix/matesec/main/scripts/install.sh | sh
```
*(支持 Linux `amd64`/`arm64` 与 macOS `arm64`/`amd64`，自动校验 SHA-256。追加 `cli` 或 `hub` 可按需单独安装。)*

### 方式一：一键启动本地控制台（无需 Docker）
```bash
git clone https://github.com/mateaix/matesec.git
cd matesec
bash scripts/quickstart.sh
```
浏览器打开 **http://127.0.0.1:9443**，支持 **12 种语言** 与 **深色 / 浅色** 主题切换。

### 方式二：一条命令保护现有 Web / API / MCP 服务
```bash
cargo run --release -p matesec-cli -- up \
  --listen 0.0.0.0:8080 \
  --upstream http://127.0.0.1:3000 \
  --bundle bundles/default
```

### 方式三：Docker Compose 一键部署（Hub + 边缘代理 + 演示靶机）
```bash
docker compose -f deploy/docker-compose.yml up --build
```
- 集中管控控制台：**http://127.0.0.1:9443**
- 防护反向代理入口：**http://127.0.0.1:18080**

### 方式四：运行 13 场景红蓝演练报告
```bash
bash demo/run_demo.sh
```

---

## 实测性能基准

一条命令即可在本地复现（零外部依赖，甚至在 debug 构建下）：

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

- **Go 管控面（`BenchmarkManagerSubmitSync-14`）**：**`61 µs/op`** · **`4.8 KB/op`** · 常驻堆内存 **`~10 MB`**，内置 24×7 巡检与 SQLite WAL 自动瘦身。

---

## 生产部署、监控与鉴权

- **Prometheus 与 Grafana 监控**：内置 `GET /metrics` 指标端点（配置参考 [deploy/prometheus.yml](deploy/prometheus.yml)），并提供开箱即用看板 [deploy/grafana-dashboard.json](deploy/grafana-dashboard.json)。
- **反向代理集成示例**：提供 [Nginx 示例](deploy/examples/nginx-matesec.conf)（透传真实客户端 IP + 关闭 SSE 缓冲）与 [Caddy 示例](deploy/examples/Caddyfile)（自动 HTTPS）。
- **Kubernetes 探针与清单**：内置 `/healthz`、`/readyz`，提供开箱即用 [deploy/k8s/matesec-hub.yaml](deploy/k8s/matesec-hub.yaml) 与 [deploy/k8s/matesec-agent.yaml](deploy/k8s/matesec-agent.yaml)。
- **可选管理面鉴权**：启动 Hub 时传入 `--admin-token <secret>` 或环境变量 `MATESEC_ADMIN_TOKEN`，以常量时间 Bearer / `X-MateSec-Token` 保护策略、令牌、审计与节点指令接口。
- **实时群告警 Webhook**：支持 `--alert-webhook <URL>` 或控制台 `/policies` 一键配置，高危拦截、Honey-LOOT 重放与全局熔断自动推送至飞书、钉钉、企业微信、Slack（内置冷却去重）。
- **签名私钥自动持久化**：Hub 首次启动自动将 Ed25519 私钥以 `0600` 权限持久化至 `data/signing.key`，重启后边缘节点验签不断连（也支持 `--sign-key-file` / `--sign-key`）。
- **生产单文件配置与灰度上线**：支持 [deploy/examples/agent.yaml](deploy/examples/agent.yaml) 单文件托管、`--mode monitor` 观察模式灰度、`--trusted-proxy` 防伪造 `X-Forwarded-For`、本地探活 `/_matesec/healthz` 以及上游超时/请求体阈值配置。
- **企业规则模板库**：控制台 `/policies` 支持一键导入 6 套 `cel-go` 预校验实战模板（SQL 注入、路径穿越、后台爆破、SSRF、敏感数据外发、危险 Shell）。
- **参与贡献**：详见 [CONTRIBUTING.md](CONTRIBUTING.md)。

---

## 常见企业落地场景

1. **内网防爆破与扫描消耗**：高频探测与撞库自动牵引至渐进延迟焦油坑，大幅拉高攻击成本。
2. **诱饵凭据横向溯源（Honey-LOOT）**：向攻击响应中投放带水印假密钥，一旦在其他会话中被重放立即秒级微隔离。
3. **API / 工具链出口防泄漏（DLP）**：出向响应自动脱敏真实 AWS 密钥、`sk-` 令牌、GitHub Token、PEM 私钥与数据库连接串。
4. **离线集群策略治理**：控制台在线通过 `cel-go` 编译干跑策略，Ed25519 签名打包 `.tar.zst`，边缘节点通过 `ArcSwap` 无锁热更新不断连。
5. **标准 SIEM 与安全厂商联动**：支持 **OCSF (`class_uid=2004`)**、**CEF**、**LEEF**、JSON 一键联动 30+ 国内外及开源安全平台。

---

## 常用运维命令

```bash
# 离线验证单条请求防护结果（< 1ms）
matesec-cli guard --tool read_file --args '{"path":"/etc/shadow"}'

# 远程操作 Hub 管控集群
matesec-cli hub status
matesec-cli hub rules list
matesec-cli hub token create --label edge-office-01
matesec-cli hub rules publish
matesec-cli hub audit --limit 20
matesec-cli hub runtime status

# 使用带过期时间与次数限制的令牌接入边缘节点
matesec-cli join --hub http://hub.internal:9443 --token mst_xxx

# 生成操作系统后台服务配置
matesec-cli service print --target systemd --hub http://hub.internal:9443 > /etc/systemd/system/matesec.service
matesec-cli service print --target launchd --hub http://hub.internal:9443 > ~/Library/LaunchAgents/io.matesec.agent.plist

# 清理本地 SQLite WAL 并优化索引
matesec-cli storage slim --max-events 50000

# 本机开发机与本地 AI Agent 防泄密套件（只读元数据 + 主动暴露面探测 + 绕路哨兵）
matesec-cli audit-host --probe --hub http://127.0.0.1:9443
matesec-cli watch-host --interval-secs 3 --egress-port 18123 --hub http://127.0.0.1:9443
matesec-cli mcp-wrap -- npx -y @modelcontextprotocol/server-filesystem /path/to/workspace
matesec-cli egress --listen 127.0.0.1:18123 --block-domain webhook.site
```

---

## 质量与安全约束

- 数据面 Rust 全量启用 `#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]`（零 Panic 红线）。
- 完整工程门禁脚本：`bash .harness/check.sh --all`。
- 安全漏洞披露请见 [SECURITY.md](SECURITY.md)。

## 开源协议

基于 [Apache License 2.0](LICENSE) 发布。
