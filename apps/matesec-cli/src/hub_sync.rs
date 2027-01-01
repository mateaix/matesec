//! Live Agent ↔ Go Hub HTTP/REST synchronization loop using existing
//! `hyper` + `hyper-util` (zero extra dependencies, zero panics).
//!
//! Responsibilities:
//! - Register node on boot and capture Hub's Ed25519 verifying public key.
//! - Periodically push heartbeats with live [`MetricsSnapshot`].
//! - Drain SQLite WAL `offline_queue` and upload OCSF Detection Findings.
//! - Poll remote commands (`PANIC_TOGGLE`, `ISOLATE_SESSION`, `RELOAD_BUNDLE`)
//!   and apply ETag-checked signed `.tar.zst` hot reloads via `ArcSwap`.

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::{CONTENT_TYPE, IF_NONE_MATCH};
use hyper::{Method, Request, StatusCode, Uri};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use matesec_core::bundle::parse_verifying_key_hex;
use matesec_core::{load_bundle_tar_zst, DefenseMode, OcsfSecurityEvent, Result};
use matesec_engine::HotReloadEngine;
use matesec_storage::AuditStore;
use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

type HttpClient = Client<HttpConnector, Full<Bytes>>;

/// Per-node credential issued by Hub `/api/v1/agents/register`.
#[derive(Debug, Clone)]
pub struct AgentAuth {
    pub agent_id: String,
    pub agent_secret: String,
}

/// Configuration for the background Hub synchronization loop.
#[derive(Debug, Clone)]
pub struct HubSyncConfig {
    pub hub_url: String,
    pub agent_id: String,
    pub agent_name: String,
    pub join_token: String,
    pub bundle_cache_dir: PathBuf,
    pub allow_unsigned: bool,
    pub interval_secs: u64,
    pub pre_auth: Option<AgentAuth>,
}

fn new_client() -> HttpClient {
    Client::builder(TokioExecutor::new()).build(HttpConnector::new())
}

async fn http_json(
    client: &HttpClient,
    method: Method,
    url: &str,
    body: Option<String>,
    auth: Option<&AgentAuth>,
) -> std::result::Result<(StatusCode, String), String> {
    let uri: Uri = url.parse().map_err(|e| format!("invalid url {url}: {e}"))?;
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(a) = auth {
        if !a.agent_id.is_empty() && !a.agent_secret.is_empty() {
            builder = builder
                .header("X-MateSec-Agent-Id", a.agent_id.as_str())
                .header("X-MateSec-Agent-Key", a.agent_secret.as_str());
        }
    }
    let payload = if let Some(b) = body {
        builder = builder.header(CONTENT_TYPE, "application/json");
        Full::new(Bytes::from(b))
    } else {
        Full::new(Bytes::new())
    };
    let req = builder
        .body(payload)
        .map_err(|e| format!("request build failed: {e}"))?;
    let resp = client
        .request(req)
        .await
        .map_err(|e| format!("hub request failed: {e}"))?;
    let status = resp.status();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| format!("hub body read failed: {e}"))?
        .to_bytes();
    Ok((status, String::from_utf8_lossy(&bytes).to_string()))
}

/// Actively register this agent with the Go Hub control plane.
pub async fn register_with_hub(
    hub_url: &str,
    agent_id: &str,
    agent_name: &str,
    bundle_version: &str,
    bundle_etag: &str,
    join_token: &str,
    defense_mode: &str,
) -> std::result::Result<serde_json::Value, String> {
    let client = new_client();
    let base = hub_url.trim_end_matches('/');
    let url = format!("{base}/api/v1/agents/register");
    let body = serde_json::json!({
        "agent": {
            "agent_id": agent_id,
            "hostname": agent_name,
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "version": env!("CARGO_PKG_VERSION"),
            "active_bundle_version": bundle_version,
            "active_bundle_etag": bundle_etag,
            "defense_mode": if defense_mode.is_empty() { "active" } else { defense_mode },
        },
        "join_token": join_token,
    });
    let (status, text) =
        http_json(&client, Method::POST, &url, Some(body.to_string()), None).await?;
    if !status.is_success() {
        return Err(format!("hub register returned HTTP {status}: {text}"));
    }
    serde_json::from_str(&text).map_err(|e| format!("invalid register response JSON: {e}"))
}

/// Background synchronization loop pushing heartbeats & OCSF events and polling commands.
pub async fn spawn_hub_sync_loop<S>(
    cfg: HubSyncConfig,
    engine: Arc<HotReloadEngine>,
    store: AuditStore,
    shutdown: S,
) where
    S: Future<Output = ()> + Send,
{
    let client = new_client();
    let base = cfg.hub_url.trim_end_matches('/').to_string();
    let mut verifying_key_hex: Option<String> = None;
    let mut auth: Option<AgentAuth> = cfg.pre_auth.clone();

    // Best-effort initial enrollment when credentials aren't already shared by unified agent.
    if auth.is_none() {
        let st = engine.current_state();
        match register_with_hub(
            &base,
            &cfg.agent_id,
            &cfg.agent_name,
            &st.bundle_version,
            &st.bundle_etag,
            &cfg.join_token,
            engine.defense_mode().as_str(),
        )
        .await
        {
            Ok(reg) => {
                verifying_key_hex = reg
                    .get("bundle_verifying_key_hex")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                if let Some(secret) = reg.get("agent_secret").and_then(|v| v.as_str()) {
                    if !secret.is_empty() {
                        auth = Some(AgentAuth {
                            agent_id: cfg.agent_id.clone(),
                            agent_secret: secret.to_string(),
                        });
                    }
                }
                tracing::info!(hub = %base, agent_id = %cfg.agent_id, "Registered agent with MateSec Hub");
            }
            Err(err) => {
                tracing::warn!(hub = %base, error = %err, "Initial Hub registration failed; will retry in sync loop");
            }
        }
    }

    let interval = Duration::from_secs(cfg.interval_secs.max(1));
    let mut ticker = tokio::time::interval(interval);
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                tracing::info!("Hub sync loop stopped");
                break;
            }
            _ = ticker.tick() => {
                sync_once(&client, &base, &cfg, &engine, &store, &mut verifying_key_hex, auth.as_ref()).await;
            }
        }
    }
}

async fn sync_once(
    client: &HttpClient,
    base: &str,
    cfg: &HubSyncConfig,
    engine: &Arc<HotReloadEngine>,
    store: &AuditStore,
    verifying_key_hex: &mut Option<String>,
    auth: Option<&AgentAuth>,
) {
    let state = engine.current_state();
    let metrics = engine.metrics.snapshot();

    // 1. Heartbeat with live fleet metrics.
    let hb_url = format!("{base}/api/v1/agents/heartbeat");
    let hb_body = serde_json::json!({
        "agent_id": cfg.agent_id,
        "agent": {
            "agent_id": cfg.agent_id,
            "hostname": cfg.agent_name,
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "version": env!("CARGO_PKG_VERSION"),
            "active_bundle_version": state.bundle_version,
            "active_bundle_etag": state.bundle_etag,
            "defense_mode": engine.defense_mode().as_str(),
        },
        "metrics": metrics,
        "timestamp_ms": chrono::Utc::now().timestamp_millis(),
    });
    if let Err(err) = http_json(
        client,
        Method::POST,
        &hb_url,
        Some(hb_body.to_string()),
        auth,
    )
    .await
    {
        tracing::debug!(error = %err, "Hub heartbeat failed (will retry)");
    }

    // 2. Drain offline SQLite queue -> POST /api/v1/events.
    if let Ok(queued) = store.drain_offline_queue(50) {
        if !queued.is_empty() {
            let mut events = Vec::with_capacity(queued.len());
            let mut seqs = Vec::with_capacity(queued.len());
            for item in &queued {
                if let Ok(ev) = serde_json::from_str::<OcsfSecurityEvent>(&item.payload_json) {
                    events.push(ev);
                    seqs.push(item.seq);
                }
            }
            if !events.is_empty() {
                let ev_url = format!("{base}/api/v1/events");
                let payload = serde_json::json!({
                    "agent_id": cfg.agent_id,
                    "events": events,
                });
                if let Ok((status, _)) = http_json(
                    client,
                    Method::POST,
                    &ev_url,
                    Some(payload.to_string()),
                    auth,
                )
                .await
                {
                    if status.is_success() {
                        let _ = store.mark_synced(&seqs);
                    }
                }
            }
        }
    }

    // 3. Poll remote control commands (proxy plane only so host commands remain for watch-host).
    let cmd_url = format!("{base}/api/v1/control/commands?agent_id={}&plane=proxy", cfg.agent_id);
    if let Ok((status, text)) = http_json(client, Method::GET, &cmd_url, None, auth).await {
        if status.is_success() {
            if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&text) {
                if let Some(cmds) = parsed.get("commands").and_then(|v| v.as_array()) {
                    for cmd in cmds {
                        apply_remote_command(
                            client,
                            base,
                            cfg,
                            engine,
                            store,
                            cmd,
                            verifying_key_hex,
                        )
                        .await;
                    }
                }
            }
        }
    }
}

async fn apply_remote_command(
    client: &HttpClient,
    base: &str,
    cfg: &HubSyncConfig,
    engine: &Arc<HotReloadEngine>,
    store: &AuditStore,
    cmd: &serde_json::Value,
    verifying_key_hex: &mut Option<String>,
) {
    let kind = cmd.get("type").and_then(|v| v.as_str()).unwrap_or_default();
    let payload_str = cmd
        .get("payload_json")
        .and_then(|v| v.as_str())
        .unwrap_or("{}");
    let payload: serde_json::Value = serde_json::from_str(payload_str).unwrap_or_default();

    match kind {
        "COMMAND_TYPE_PANIC_TOGGLE" => {
            let enabled = payload.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false);
            let mode = payload
                .get("mode")
                .and_then(|v| v.as_str())
                .unwrap_or("block_all");
            let next = if enabled {
                if mode.eq_ignore_ascii_case("passthrough") {
                    DefenseMode::PanicPassthrough
                } else {
                    DefenseMode::PanicBlockAll
                }
            } else {
                DefenseMode::Active
            };
            engine.set_defense_mode(next);
            tracing::warn!(mode = %next.as_str(), "Applied remote Hub panic command");
        }
        "COMMAND_TYPE_ISOLATE_SESSION" => {
            if let Some(sid) = payload.get("session_id").and_then(|v| v.as_str()) {
                engine.sessions.isolate(sid, None);
                let _ = store.save_session_mode(sid, "isolated");
                tracing::warn!(session_id = %sid, "Applied remote Hub session micro-isolation");
            }
        }
        "COMMAND_TYPE_SET_MODE" => {
            let mode = payload
                .get("mode")
                .and_then(|v| v.as_str())
                .unwrap_or("active");
            let next = if mode.eq_ignore_ascii_case("monitor") {
                DefenseMode::Monitor
            } else {
                DefenseMode::Active
            };
            engine.set_defense_mode(next);
            tracing::warn!(mode = %next.as_str(), "Applied remote Hub defense mode switch");
        }
        "COMMAND_TYPE_RELOAD_BUNDLE" => {
            if let Err(err) =
                fetch_and_reload_bundle(client, base, cfg, engine, verifying_key_hex).await
            {
                tracing::warn!(error = %err, "Remote Hub bundle reload failed");
            }
        }
        _ => {}
    }
}

async fn fetch_and_reload_bundle(
    client: &HttpClient,
    base: &str,
    cfg: &HubSyncConfig,
    engine: &Arc<HotReloadEngine>,
    verifying_key_hex: &mut Option<String>,
) -> Result<()> {
    let url = format!("{base}/api/v1/bundles/current");
    let uri: Uri = url
        .parse()
        .map_err(|e| matesec_core::MateSecError::Config(format!("invalid bundle url: {e}")))?;
    let current_etag = engine.current_state().bundle_etag.clone();
    let req = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header(IF_NONE_MATCH, current_etag)
        .body(Full::new(Bytes::new()))
        .map_err(|e| matesec_core::MateSecError::Proxy(e.to_string()))?;
    let resp = client
        .request(req)
        .await
        .map_err(|e| matesec_core::MateSecError::Proxy(e.to_string()))?;

    if resp.status() == StatusCode::NOT_MODIFIED || !resp.status().is_success() {
        return Ok(());
    }
    if let Some(vk_hdr) = resp
        .headers()
        .get("x-matesec-verifying-key")
        .and_then(|v| v.to_str().ok())
    {
        if verifying_key_hex.is_none() {
            *verifying_key_hex = Some(vk_hdr.to_string());
        }
    }
    let bytes = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| matesec_core::MateSecError::Proxy(e.to_string()))?
        .to_bytes();

    std::fs::create_dir_all(&cfg.bundle_cache_dir)?;
    let archive_path = cfg.bundle_cache_dir.join("hub-sync.tar.zst");
    std::fs::write(&archive_path, &bytes)?;

    let vk = match verifying_key_hex.as_deref() {
        Some(hex) if !hex.trim().is_empty() => Some(parse_verifying_key_hex(hex)?),
        _ => None,
    };
    let bundle = load_bundle_tar_zst(&archive_path, vk.as_ref(), cfg.allow_unsigned)?;
    let info = engine.reload_from_bundle(&bundle)?;
    tracing::info!(
        prev = %info.previous_version,
        next = %info.new_version,
        etag = %info.new_etag,
        "Hot-reloaded signed bundle from Hub"
    );
    Ok(())
}
