//! `matesec-cli hub` — remote control-plane operations against Go Hub REST API.
//!
//! Uses `hyper` + `hyper-util` (zero extra dependencies, zero panics).

use crate::state::{default_state_path, load_state};
use bytes::Bytes;
use clap::Subcommand;
use http_body_util::{BodyExt, Full};
use hyper::header::CONTENT_TYPE;
use hyper::{Method, Request, Uri};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use matesec_core::{MateSecError, Result};

type HttpClient = Client<HttpConnector, Full<Bytes>>;

#[derive(Debug, Subcommand)]
pub enum HubCommands {
    /// Show Hub status, ETag, agent count, and runtime stability telemetry
    Status {
        #[arg(long)]
        hub: Option<String>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Manage registered edge nodes (list / cmd / remove)
    Nodes {
        #[command(subcommand)]
        action: HubNodeCommands,
    },
    /// Manage SHA-256 enrollment join tokens (list / create / revoke)
    Token {
        #[command(subcommand)]
        action: HubTokenCommands,
    },
    /// View or sign-and-publish CEL policy rules on Hub
    Rules {
        #[command(subcommand)]
        action: HubRuleCommands,
    },
    /// Show administrative audit logs from Hub
    Audit {
        #[arg(long)]
        hub: Option<String>,
        #[arg(long, default_value_t = 30)]
        limit: usize,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Control the managed Go Harness Runtime supervisor & 24x7 patrols
    Runtime {
        #[command(subcommand)]
        action: HubRuntimeCommands,
    },
}

#[derive(Debug, Subcommand)]
pub enum HubNodeCommands {
    List {
        #[arg(long)]
        hub: Option<String>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    Cmd {
        agent_id: String,
        /// RELOAD_BUNDLE | PANIC_TOGGLE | ISOLATE_SESSION
        #[arg(long)]
        cmd_type: String,
        #[arg(long)]
        session_id: Option<String>,
        #[arg(long)]
        hub: Option<String>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    Remove {
        agent_id: String,
        #[arg(long)]
        hub: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum HubTokenCommands {
    List {
        #[arg(long)]
        hub: Option<String>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    Create {
        #[arg(long, default_value = "cli-edge")]
        label: String,
        #[arg(long, default_value_t = 24)]
        ttl_hours: u32,
        #[arg(long, default_value_t = 5)]
        max_uses: u32,
        #[arg(long)]
        hub: Option<String>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    Revoke {
        token_id: String,
        #[arg(long)]
        hub: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum HubRuleCommands {
    List {
        #[arg(long)]
        hub: Option<String>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    Publish {
        #[arg(long)]
        version: Option<String>,
        #[arg(long)]
        hub: Option<String>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum HubRuntimeCommands {
    Status {
        #[arg(long)]
        hub: Option<String>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    Pause {
        #[arg(long)]
        hub: Option<String>,
    },
    Resume {
        #[arg(long)]
        hub: Option<String>,
    },
    Scale {
        workers: u32,
        #[arg(long)]
        hub: Option<String>,
    },
    Slim {
        #[arg(long)]
        hub: Option<String>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    Patrols {
        #[arg(long)]
        hub: Option<String>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

fn resolve_hub(explicit: Option<String>) -> String {
    if let Some(h) = explicit {
        let t = h.trim().trim_end_matches('/');
        if !t.is_empty() {
            return t.to_string();
        }
    }
    if let Ok(state) = load_state(&default_state_path()) {
        if let Some(h) = state.default_hub {
            let t = h.trim().trim_end_matches('/');
            if !t.is_empty() {
                return t.to_string();
            }
        }
    }
    "http://127.0.0.1:9443".to_string()
}

fn client() -> HttpClient {
    Client::builder(TokioExecutor::new()).build(HttpConnector::new())
}

async fn request_json(
    method: Method,
    base: &str,
    path: &str,
    body: Option<serde_json::Value>,
) -> Result<serde_json::Value> {
    let url = format!("{base}{path}");
    let uri: Uri = url
        .parse()
        .map_err(|e| MateSecError::Config(format!("invalid hub url {url}: {e}")))?;
    let mut b = Request::builder().method(method).uri(uri);
    if let Ok(tok) = std::env::var("MATESEC_ADMIN_TOKEN") {
        let trimmed = tok.trim();
        if !trimmed.is_empty() {
            b = b.header("authorization", format!("Bearer {trimmed}"));
        }
    }
    let payload = if let Some(val) = body {
        b = b.header(CONTENT_TYPE, "application/json");
        Full::new(Bytes::from(val.to_string()))
    } else {
        Full::new(Bytes::new())
    };
    let req = b
        .body(payload)
        .map_err(|e| MateSecError::Ipc(format!("build request: {e}")))?;
    let resp = client()
        .request(req)
        .await
        .map_err(|e| MateSecError::Ipc(format!("hub request {url} failed: {e}")))?;
    let status = resp.status();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| MateSecError::Ipc(format!("read response: {e}")))?
        .to_bytes();
    let text = String::from_utf8_lossy(&bytes);
    if !status.is_success() {
        return Err(MateSecError::Ipc(format!("Hub HTTP {status}: {text}")));
    }
    serde_json::from_str(&text)
        .map_err(|e| MateSecError::Ipc(format!("invalid JSON from Hub: {e}")))
}

pub async fn run_hub_command(cmd: HubCommands) -> Result<()> {
    match cmd {
        HubCommands::Status { hub, json } => {
            let base = resolve_hub(hub);
            let status = request_json(Method::GET, &base, "/api/v1/status", None).await?;
            let health = request_json(Method::GET, &base, "/api/v1/harness/manager/health", None)
                .await
                .unwrap_or(serde_json::Value::Null);
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "hub": base,
                        "status": status,
                        "health": health,
                    }))
                    .unwrap_or_default()
                );
            } else {
                println!("MateSec Hub: {base}");
                println!(
                    "  Bundle : {} v{} ({})",
                    status.get("active_bundle_id").and_then(|v| v.as_str()).unwrap_or("-"),
                    status.get("active_bundle_version").and_then(|v| v.as_str()).unwrap_or("-"),
                    status.get("active_bundle_etag").and_then(|v| v.as_str()).unwrap_or("-")
                );
                println!(
                    "  Agents : {} | Panic: {}",
                    status.get("agent_count").and_then(|v| v.as_u64()).unwrap_or(0),
                    status.get("panic_enabled").and_then(|v| v.as_bool()).unwrap_or(false)
                );
                if !health.is_null() {
                    println!(
                        "  Latency: p50={}µs p95={}µs p99={}µs | Goroutines={} | Heap={:.1}MB",
                        health.get("p50_us").and_then(|v| v.as_u64()).unwrap_or(0),
                        health.get("p95_us").and_then(|v| v.as_u64()).unwrap_or(0),
                        health.get("p99_us").and_then(|v| v.as_u64()).unwrap_or(0),
                        health.get("goroutines").and_then(|v| v.as_u64()).unwrap_or(0),
                        health.get("heap_alloc_mb").and_then(|v| v.as_f64()).unwrap_or(0.0),
                    );
                }
            }
            Ok(())
        }
        HubCommands::Nodes { action } => match action {
            HubNodeCommands::List { hub, json } => {
                let base = resolve_hub(hub);
                let data = request_json(Method::GET, &base, "/api/v1/agents", None).await?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&data).unwrap_or_default());
                } else {
                    let agents = data
                        .get("agents")
                        .and_then(|v| v.as_array())
                        .cloned()
                        .unwrap_or_default();
                    println!("Registered Nodes ({}):", agents.len());
                    for a in agents {
                        println!(
                            "  - {} ({}) bundle={} mode={}",
                            a.get("agent_id").and_then(|v| v.as_str()).unwrap_or("-"),
                            a.get("hostname").and_then(|v| v.as_str()).unwrap_or("-"),
                            a.get("active_bundle_version").and_then(|v| v.as_str()).unwrap_or("-"),
                            a.get("defense_mode").and_then(|v| v.as_str()).unwrap_or("-"),
                        );
                    }
                }
                Ok(())
            }
            HubNodeCommands::Cmd {
                agent_id,
                cmd_type,
                session_id,
                hub,
                json,
            } => {
                let base = resolve_hub(hub);
                let mut body = serde_json::json!({ "type": cmd_type });
                if let Some(sid) = session_id {
                    body["session_id"] = serde_json::Value::String(sid);
                }
                let data = request_json(
                    Method::POST,
                    &base,
                    &format!("/api/v1/agents/{agent_id}/command"),
                    Some(body),
                )
                .await?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&data).unwrap_or_default());
                } else {
                    println!("Queued command {cmd_type} for {agent_id}.");
                }
                Ok(())
            }
            HubNodeCommands::Remove { agent_id, hub } => {
                let base = resolve_hub(hub);
                let _ = request_json(
                    Method::DELETE,
                    &base,
                    &format!("/api/v1/agents/{agent_id}"),
                    None,
                )
                .await?;
                println!("Removed node {agent_id}.");
                Ok(())
            }
        },
        HubCommands::Token { action } => match action {
            HubTokenCommands::List { hub, json } => {
                let base = resolve_hub(hub);
                let data = request_json(Method::GET, &base, "/api/v1/tokens", None).await?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&data).unwrap_or_default());
                } else {
                    let toks = data
                        .get("tokens")
                        .and_then(|v| v.as_array())
                        .cloned()
                        .unwrap_or_default();
                    println!("Join Tokens ({}):", toks.len());
                    for t in toks {
                        println!(
                            "  - {} label={} prefix={} used={}/{} revoked={}",
                            t.get("token_id").and_then(|v| v.as_str()).unwrap_or("-"),
                            t.get("label").and_then(|v| v.as_str()).unwrap_or("-"),
                            t.get("prefix").and_then(|v| v.as_str()).unwrap_or("-"),
                            t.get("used_count").and_then(|v| v.as_u64()).unwrap_or(0),
                            t.get("max_uses").and_then(|v| v.as_u64()).unwrap_or(0),
                            t.get("revoked").and_then(|v| v.as_bool()).unwrap_or(false),
                        );
                    }
                }
                Ok(())
            }
            HubTokenCommands::Create {
                label,
                ttl_hours,
                max_uses,
                hub,
                json,
            } => {
                let base = resolve_hub(hub);
                let data = request_json(
                    Method::POST,
                    &base,
                    "/api/v1/tokens",
                    Some(serde_json::json!({
                        "label": label,
                        "role": "edge-agent",
                        "ttl_hours": ttl_hours,
                        "max_uses": max_uses,
                    })),
                )
                .await?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&data).unwrap_or_default());
                } else {
                    let plain = data.get("plain_token").and_then(|v| v.as_str()).unwrap_or("");
                    let tid = data
                        .get("token")
                        .and_then(|t| t.get("token_id"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("-");
                    println!("Issued token {tid}: {plain}");
                    println!("Join command: matesec-cli join --hub {base} --token {plain}");
                }
                Ok(())
            }
            HubTokenCommands::Revoke { token_id, hub } => {
                let base = resolve_hub(hub);
                let _ = request_json(
                    Method::DELETE,
                    &base,
                    &format!("/api/v1/tokens/{token_id}"),
                    None,
                )
                .await?;
                println!("Revoked token {token_id}.");
                Ok(())
            }
        },
        HubCommands::Rules { action } => match action {
            HubRuleCommands::List { hub, json } => {
                let base = resolve_hub(hub);
                let data = request_json(Method::GET, &base, "/api/v1/policies/rules", None).await?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&data).unwrap_or_default());
                } else {
                    let rules = data
                        .get("rules")
                        .and_then(|v| v.as_array())
                        .cloned()
                        .unwrap_or_default();
                    println!("Policy Rules ({}):", rules.len());
                    for r in rules {
                        println!(
                            "  - [p={}] {} ({}) action={} enabled={}",
                            r.get("priority").and_then(|v| v.as_i64()).unwrap_or(0),
                            r.get("id").and_then(|v| v.as_str()).unwrap_or("-"),
                            r.get("name").and_then(|v| v.as_str()).unwrap_or("-"),
                            r.get("action").and_then(|v| v.as_str()).unwrap_or("-"),
                            r.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false),
                        );
                    }
                }
                Ok(())
            }
            HubRuleCommands::Publish { version, hub, json } => {
                let base = resolve_hub(hub);
                let data = request_json(
                    Method::POST,
                    &base,
                    "/api/v1/policies/publish",
                    Some(serde_json::json!({ "version": version.unwrap_or_default() })),
                )
                .await?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&data).unwrap_or_default());
                } else {
                    println!(
                        "Published bundle v{} (etag={}, rules={})",
                        data.get("version").and_then(|v| v.as_str()).unwrap_or("-"),
                        data.get("etag").and_then(|v| v.as_str()).unwrap_or("-"),
                        data.get("rule_count").and_then(|v| v.as_u64()).unwrap_or(0),
                    );
                }
                Ok(())
            }
        },
        HubCommands::Audit { hub, limit, json } => {
            let base = resolve_hub(hub);
            let data = request_json(
                Method::GET,
                &base,
                &format!("/api/v1/audit/logs?limit={limit}"),
                None,
            )
            .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&data).unwrap_or_default());
            } else {
                let logs = data
                    .get("logs")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default();
                println!("Admin Audit Logs ({}):", logs.len());
                for l in logs {
                    println!(
                        "  - {} [{}] {} -> {} ({})",
                        l.get("actor").and_then(|v| v.as_str()).unwrap_or("-"),
                        l.get("result").and_then(|v| v.as_str()).unwrap_or("-"),
                        l.get("action").and_then(|v| v.as_str()).unwrap_or("-"),
                        l.get("target").and_then(|v| v.as_str()).unwrap_or("-"),
                        l.get("detail").and_then(|v| v.as_str()).unwrap_or(""),
                    );
                }
            }
            Ok(())
        }
        HubCommands::Runtime { action } => match action {
            HubRuntimeCommands::Status { hub, json } => {
                let base = resolve_hub(hub);
                let data = request_json(Method::GET, &base, "/api/v1/harness/manager/status", None).await?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&data).unwrap_or_default());
                } else {
                    println!(
                        "Runtime state={} workers={} active={} queue={} uptime={}s",
                        data.get("state").and_then(|v| v.as_str()).unwrap_or("-"),
                        data.get("worker_count").and_then(|v| v.as_u64()).unwrap_or(0),
                        data.get("active_count").and_then(|v| v.as_u64()).unwrap_or(0),
                        data.get("queue_depth").and_then(|v| v.as_u64()).unwrap_or(0),
                        data.get("uptime_sec").and_then(|v| v.as_u64()).unwrap_or(0),
                    );
                }
                Ok(())
            }
            HubRuntimeCommands::Pause { hub } => {
                let base = resolve_hub(hub);
                let _ = request_json(Method::POST, &base, "/api/v1/harness/manager/pause", Some(serde_json::json!({}))).await?;
                println!("Runtime dispatching paused.");
                Ok(())
            }
            HubRuntimeCommands::Resume { hub } => {
                let base = resolve_hub(hub);
                let _ = request_json(Method::POST, &base, "/api/v1/harness/manager/resume", Some(serde_json::json!({}))).await?;
                println!("Runtime dispatching resumed.");
                Ok(())
            }
            HubRuntimeCommands::Scale { workers, hub } => {
                let base = resolve_hub(hub);
                let _ = request_json(
                    Method::POST,
                    &base,
                    "/api/v1/harness/manager/scale",
                    Some(serde_json::json!({ "worker_count": workers })),
                )
                .await?;
                println!("Scaled runtime workers to {workers}.");
                Ok(())
            }
            HubRuntimeCommands::Slim { hub, json } => {
                let base = resolve_hub(hub);
                let data = request_json(
                    Method::POST,
                    &base,
                    "/api/v1/harness/manager/slim",
                    Some(serde_json::json!({})),
                )
                .await?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&data).unwrap_or_default());
                } else {
                    println!(
                        "Storage slim completed: pruned={} rows",
                        data.get("total_pruned").and_then(|v| v.as_u64()).unwrap_or(0)
                    );
                }
                Ok(())
            }
            HubRuntimeCommands::Patrols { hub, json } => {
                let base = resolve_hub(hub);
                let data = request_json(Method::GET, &base, "/api/v1/harness/patrols", None).await?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&data).unwrap_or_default());
                } else {
                    let jobs = data
                        .get("patrols")
                        .and_then(|v| v.as_array())
                        .cloned()
                        .unwrap_or_default();
                    println!("24x7 Patrols ({}):", jobs.len());
                    for j in jobs {
                        println!(
                            "  - {} [{}] every {}s runs={} ({})",
                            j.get("id").and_then(|v| v.as_str()).unwrap_or("-"),
                            j.get("last_status").and_then(|v| v.as_str()).unwrap_or("-"),
                            j.get("interval_sec").and_then(|v| v.as_u64()).unwrap_or(0),
                            j.get("run_count").and_then(|v| v.as_u64()).unwrap_or(0),
                            j.get("last_summary").and_then(|v| v.as_str()).unwrap_or(""),
                        );
                    }
                }
                Ok(())
            }
        },
    }
}
