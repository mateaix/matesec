//! Unified single-process `matesec-cli agent` daemon.
//!
//! Enrolls ONCE with MateSec Hub, obtains a single per-node `AgentAuth`
//! (`agent_id` + `agent_secret`), and coordinates up to 3 planes under one
//! graceful `Ctrl+C` shutdown signal:
//! 1. Host watchdog + live port/outbound/integrity telemetry + remote response (`watch-host`).
//! 2. Outbound HTTP/CONNECT egress DLP proxy (when `--egress-listen` / `egress_listen` is set).
//! 3. Reverse proxy + L0–L3 funnel + Hub sync (when `--listen` + `--upstream` are set).

use crate::agent_config::AgentFileConfig;
use crate::egress_proxy::{run_egress_until, EgressConfig};
use crate::hub_sync::{register_with_hub, spawn_hub_sync_loop, AgentAuth, HubSyncConfig};
use crate::watch_host::{run_watch_host_with_shutdown, WatchHostConfig};
use matesec_core::bundle::parse_verifying_key_hex;
use matesec_core::{load_bundle_auto, DefenseMode, PathLayout, Result};
use matesec_engine::HotReloadEngine;
use matesec_proxy::{ProxyOptions, ProxyServer};
use matesec_storage::AuditStore;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use tokio::sync::watch;

#[derive(Debug, Clone)]
pub struct UnifiedAgentConfig {
    pub config_path: Option<PathBuf>,
    pub hub: Option<String>,
    pub join_token: Option<String>,
    pub agent_name: Option<String>,
    pub bundle: Option<PathBuf>,
    pub db: Option<PathBuf>,
    pub proxy_listen: Option<String>,
    pub proxy_upstream: Option<String>,
    pub mode: Option<String>,
    pub egress_listen: Option<String>,
    pub egress_block_domains: Vec<String>,
    pub egress_allow_domains: Vec<String>,
    pub watch_interval_secs: Option<u64>,
    pub fanout_threshold: Option<usize>,
    pub watch_persistence: Option<bool>,
    pub tags: Vec<String>,
    pub allow_unsigned: bool,
    pub verifying_key: Option<String>,
}

fn resolve_hostname(override_name: Option<String>) -> String {
    override_name
        .filter(|s| !s.trim().is_empty())
        .or_else(|| std::env::var("HOSTNAME").ok())
        .or_else(|| {
            Command::new("hostname")
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        })
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "local-agent".to_string())
}

fn parse_egress_port(egress_listen: Option<&str>) -> u16 {
    egress_listen
        .and_then(|s| s.rsplit_once(':'))
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .unwrap_or(18123)
}

fn parse_proxy_port(proxy_listen: Option<&str>) -> Option<u16> {
    proxy_listen
        .and_then(|s| s.rsplit_once(':'))
        .and_then(|(_, p)| p.parse::<u16>().ok())
}

pub async fn run_unified_agent(cfg: UnifiedAgentConfig) -> Result<()> {
    let file_cfg = match cfg.config_path.as_deref() {
        Some(p) => AgentFileConfig::load(p)?,
        None => AgentFileConfig::default(),
    };

    let hub = cfg.hub.or(file_cfg.hub);
    let join_token = cfg
        .join_token
        .or(file_cfg.join_token)
        .or_else(|| std::env::var("MATESEC_JOIN_TOKEN").ok())
        .unwrap_or_default();
    let agent_name = resolve_hostname(cfg.agent_name.or(file_cfg.agent_name));
    let safe_id_suffix: String = agent_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let agent_id = format!("agent-{safe_id_suffix}");

    let mode_str = cfg
        .mode
        .or(file_cfg.mode)
        .unwrap_or_else(|| "monitor".to_string());
    let proxy_listen = cfg.proxy_listen.or(file_cfg.listen);
    let proxy_upstream = cfg.proxy_upstream.or(file_cfg.upstream);
    let egress_listen = cfg.egress_listen.or(file_cfg.egress_listen);
    let egress_block = if cfg.egress_block_domains.is_empty() {
        file_cfg.egress_block_domains
    } else {
        cfg.egress_block_domains
    };
    let egress_allow = if cfg.egress_allow_domains.is_empty() {
        file_cfg.egress_allow_domains
    } else {
        cfg.egress_allow_domains
    };
    let watch_interval_secs = cfg
        .watch_interval_secs
        .or(file_cfg.watch_interval_secs)
        .unwrap_or(3);
    let fanout_threshold = cfg
        .fanout_threshold
        .or(file_cfg.fanout_threshold)
        .unwrap_or(15);
    let watch_persistence = cfg
        .watch_persistence
        .or(file_cfg.watch_persistence)
        .unwrap_or(true);
    let mut tags: Vec<String> = file_cfg.tags;
    for t in cfg.tags {
        let trimmed = t.trim().to_string();
        if !trimmed.is_empty() && !tags.contains(&trimmed) {
            tags.push(trimmed);
        }
    }
    let bundle_path = cfg
        .bundle
        .or(file_cfg.bundle)
        .unwrap_or_else(|| PathBuf::from("bundles/default"));
    let allow_unsigned = cfg.allow_unsigned || file_cfg.allow_unsigned.unwrap_or(true);
    let verifying_key_str = cfg.verifying_key.or(file_cfg.verifying_key);

    let layout = PathLayout::default_layout();
    let _ = layout.ensure_dirs();
    let db_path = cfg
        .db
        .or(file_cfg.db)
        .unwrap_or_else(|| layout.db_path());

    // Single enrollment shared across all planes.
    let mut shared_auth: Option<AgentAuth> = None;
    if let Some(ref hub_url) = hub {
        match register_with_hub(
            hub_url,
            &agent_id,
            &agent_name,
            "1.0.0",
            "",
            &join_token,
            &mode_str,
        )
        .await
        {
            Ok(reg) => {
                if let Some(secret) = reg.get("agent_secret").and_then(|v| v.as_str()) {
                    if !secret.is_empty() {
                        shared_auth = Some(AgentAuth {
                            agent_id: agent_id.clone(),
                            agent_secret: secret.to_string(),
                        });
                    }
                }
                println!(
                    "[agent] Enrolled '{agent_name}' ({agent_id}) with Hub {hub_url} (auth={})",
                    shared_auth.is_some()
                );
            }
            Err(err) => {
                eprintln!("[agent] Warning: Hub registration failed ({err}); continuing in local mode.");
            }
        }
    }

    let (tx, rx) = watch::channel(false);
    let mut tasks = Vec::new();

    // Plane 1: Host Watchdog + Live Telemetry + Remote Response Executor.
    let mut protected_ports = Vec::new();
    if let Some(pp) = parse_proxy_port(proxy_listen.as_deref()) {
        protected_ports.push(pp);
    }
    let egress_port = parse_egress_port(egress_listen.as_deref());
    let mut rx_watch = rx.clone();
    let watch_cfg = WatchHostConfig {
        interval_secs: watch_interval_secs,
        hub: hub.clone(),
        db: Some(db_path.clone()),
        egress_port,
        protected_ports,
        fanout_threshold,
        watch_persistence,
        extra_watch_dirs: Vec::new(),
        tags,
        once: false,
        json: false,
        agent_id_override: Some(agent_id.clone()),
        join_token: Some(join_token.clone()),
        pre_auth: shared_auth.clone(),
    };
    tasks.push(tokio::spawn(async move {
        let res = run_watch_host_with_shutdown(watch_cfg, async move {
            while !*rx_watch.borrow() {
                if rx_watch.changed().await.is_err() {
                    break;
                }
            }
        })
        .await;
        if let Err(err) = res {
            eprintln!("[agent] watch-host plane exited with error: {err}");
        }
    }));

    // Plane 2: Optional Outbound Egress DLP Proxy.
    if let Some(ref e_listen) = egress_listen {
        let mut rx_egress = rx.clone();
        let e_cfg = EgressConfig {
            listen: e_listen.clone(),
            allow_domains: egress_allow,
            block_domains: egress_block,
            mode: "active".to_string(),
            db: Some(db_path.clone()),
        };
        println!("[agent] Egress DLP plane enabled on {e_listen}");
        tasks.push(tokio::spawn(async move {
            let res = run_egress_until(e_cfg, async move {
                while !*rx_egress.borrow() {
                    if rx_egress.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await;
            if let Err(err) = res {
                eprintln!("[agent] egress plane exited with error: {err}");
            }
        }));
    }

    // Plane 3: Optional Reverse Proxy + Hub Sync Loop.
    if let (Some(p_listen), Some(p_upstream)) = (proxy_listen, proxy_upstream) {
        let vk = match verifying_key_str.as_deref() {
            Some(hex) if !hex.trim().is_empty() => Some(parse_verifying_key_hex(hex)?),
            _ => None,
        };
        let bundle = load_bundle_auto(&bundle_path, vk.as_ref(), allow_unsigned)?;
        let engine = Arc::new(HotReloadEngine::from_bundle(&bundle)?);
        let dm = if mode_str.eq_ignore_ascii_case("monitor") {
            DefenseMode::Monitor
        } else {
            DefenseMode::Active
        };
        engine.set_defense_mode(dm);

        let store = AuditStore::open(&db_path).or_else(|_| AuditStore::open_in_memory())?;
        if let Some(ref hub_url) = hub {
            let sync_cfg = HubSyncConfig {
                hub_url: hub_url.clone(),
                agent_id: agent_id.clone(),
                agent_name: agent_name.clone(),
                join_token: join_token.clone(),
                bundle_cache_dir: layout.bundles_dir(),
                allow_unsigned,
                interval_secs: file_cfg.sync_secs.unwrap_or(3),
                pre_auth: shared_auth.clone(),
            };
            let eng = Arc::clone(&engine);
            let st = store.clone();
            let mut rx_sync = rx.clone();
            tasks.push(tokio::spawn(async move {
                spawn_hub_sync_loop(sync_cfg, eng, st, async move {
                    while !*rx_sync.borrow() {
                        if rx_sync.changed().await.is_err() {
                            break;
                        }
                    }
                })
                .await;
            }));
        }

        let proxy = ProxyServer::new_with_options(
            engine,
            store,
            p_upstream.clone(),
            agent_id.clone(),
            false,
            ProxyOptions {
                trusted_proxies: file_cfg.trusted_proxies,
                upstream_timeout_secs: file_cfg.upstream_timeout_secs.unwrap_or(30),
                max_body_bytes: file_cfg.max_body_bytes.unwrap_or(2 * 1024 * 1024),
                allowed_hosts: file_cfg.allowed_hosts,
                protect_local_binding: true,
            },
        );
        let mut rx_proxy = rx.clone();
        println!("[agent] Reverse proxy plane enabled on {p_listen} -> {p_upstream} (mode={mode_str})");
        tasks.push(tokio::spawn(async move {
            let res = proxy
                .run_until(&p_listen, async move {
                    while !*rx_proxy.borrow() {
                        if rx_proxy.changed().await.is_err() {
                            break;
                        }
                    }
                })
                .await;
            if let Err(err) = res {
                eprintln!("[agent] reverse proxy plane exited with error: {err}");
            }
        }));
    }

    println!("[agent] Unified MateSec agent '{agent_name}' ({agent_id}) is running.");
    let _ = tokio::signal::ctrl_c().await;
    let _ = tx.send(true);
    for t in tasks {
        let _ = t.await;
    }
    Ok(())
}
