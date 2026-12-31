//! MateSec single-binary CLI daemon, interactive defense REPL, and real-time TUI.
//!
//! Subcommands (benchmarked from `octop/cli/`):
//! - `init`: Bootstrap `~/.matesec/`, SQLite WAL, optional Ed25519 keys, and `cli_state.json`.
//! - `doctor`: Run structured diagnostics (home dir, SQLite WAL, bundle compile, daemon IPC).
//! - `config`: View/update pinned defaults (`locale`, `theme`, `bundle`, `socket`, `hub`).
//! - `guard`: Embedded dry-run evaluation of an HTTP or MCP tool call (`< 1ms`).
//! - `events`: Query recent OCSF findings (live IPC with automatic offline SQLite fallback).
//! - `session`: Inspect, micro-isolate, or reset tracked sessions.
//! - `repl`: Interactive slash-command Agent Defense REPL with stateful cross-tool taint.
//! - `tui`: Minimalist `ratatui` War Room (12 languages, Dark/Light theme, `--snapshot`).
//! - `up` / `join` / `policy` / `status` / `panic`: Proxy daemon & control commands.

#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod commands;
mod hub_sync;
mod i18n;
mod repl;
mod state;
mod tui;

use clap::{Parser, Subcommand};
use matesec_agent::{spawn_patrol_loop, ThreatMemoryStore};
use matesec_core::bundle::{generate_keypair_hex, parse_signing_key_hex, parse_verifying_key_hex};
use matesec_core::{
    load_bundle_auto, pack_bundle_tar_zst, DefenseMode, MateSecError, PathLayout, Result,
};
use matesec_engine::HotReloadEngine;
use matesec_ipc::{send_request, serve_ipc, IpcRequest, IpcResponse};
use matesec_proxy::ProxyServer;
use matesec_storage::AuditStore;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::Notify;

#[derive(Debug, Parser)]
#[command(name = "matesec-cli", version, about = "MateSec Active Defense Agent CLI, REPL & TUI")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Initialize ~/.matesec/, SQLite WAL database, optional Ed25519 keys, and CLI defaults
    Init {
        #[arg(long)]
        bundle: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        gen_keys: bool,
        #[arg(long)]
        locale: Option<String>,
        #[arg(long)]
        theme: Option<String>,
    },
    /// Run health diagnostics (home dir, SQLite WAL, bundle CEL compile, daemon IPC)
    Doctor {
        #[arg(long, default_value = "bundles/default")]
        bundle: PathBuf,
        #[arg(long)]
        socket: Option<PathBuf>,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// View or update persistent CLI preferences (~/.matesec/cli_state.json)
    Config {
        #[command(subcommand)]
        action: ConfigCommands,
    },
    /// Dry-run evaluate an HTTP or MCP tool call against the L0-L3 defense funnel
    Guard {
        #[arg(long, default_value = "bundles/default")]
        bundle: PathBuf,
        #[arg(long, default_value = "POST")]
        method: String,
        #[arg(long, default_value = "/mcp")]
        path: String,
        #[arg(long, default_value = "guard-dryrun")]
        session: String,
        #[arg(long)]
        tool: Option<String>,
        #[arg(long)]
        args: Option<String>,
        #[arg(long)]
        body: Option<String>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// List recent OCSF security events (live IPC -> offline SQLite fallback)
    Events {
        #[arg(long)]
        socket: Option<PathBuf>,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long, default_value_t = 20)]
        limit: usize,
        #[arg(long)]
        action: Option<String>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Manage active and micro-isolated agent sessions
    Session {
        #[command(subcommand)]
        action: SessionCommands,
    },
    /// Manage built-in autonomous security experts (Octop experts parity)
    Expert {
        #[command(subcommand)]
        action: ExpertCommands,
    },
    /// List or execute autonomous defense skills (threat-hunt, ioc-extract, posture-audit, auto-harden)
    Skill {
        #[command(subcommand)]
        action: SkillCommands,
    },
    /// Inspect or search persistent SQLite WAL ThreatMemory
    Memory {
        #[command(subcommand)]
        action: MemoryCommands,
    },
    /// Run multi-expert AgentTeam incident-response playbook report
    Playbook {
        #[command(subcommand)]
        action: PlaybookCommands,
    },
    /// Launch interactive slash-command Agent Defense REPL
    Repl {
        #[arg(long)]
        bundle: Option<PathBuf>,
        #[arg(long)]
        socket: Option<PathBuf>,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        locale: Option<String>,
        #[arg(long)]
        theme: Option<String>,
    },
    /// Launch minimalist real-time terminal War Room (ratatui)
    Tui {
        #[arg(long)]
        socket: Option<PathBuf>,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        bundle: Option<PathBuf>,
        #[arg(long)]
        locale: Option<String>,
        #[arg(long)]
        theme: Option<String>,
        /// Render a single frame to stdout without requiring a TTY
        #[arg(long, default_value_t = false)]
        snapshot: bool,
    },
    /// Start the local active-defense reverse proxy and IPC control daemon
    Up {
        #[arg(long, default_value = "127.0.0.1:18080")]
        listen: String,
        #[arg(long, default_value = "127.0.0.1:19000")]
        upstream: String,
        #[arg(long, default_value = "bundles/default")]
        bundle: PathBuf,
        #[arg(long)]
        socket: Option<PathBuf>,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        verifying_key: Option<String>,
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        allow_unsigned: bool,
        #[arg(long, default_value_t = false)]
        demo_headers: bool,
        /// Optional Go Hub URL to register, send heartbeats, sync OCSF events, and poll remote commands
        #[arg(long)]
        hub: Option<String>,
        /// Optional interval (seconds) for Hub sync loop
        #[arg(long, default_value_t = 3)]
        sync_secs: u64,
        /// Optional interval (seconds) for autonomous ThreatMemory patrol (0 = disabled)
        #[arg(long, default_value_t = 0)]
        patrol_secs: u64,
    },
    /// Enroll this agent with a MateSec Hub control plane
    Join {
        #[arg(long)]
        hub: String,
        #[arg(long, default_value = "local-agent")]
        name: String,
        #[arg(long, default_value = "")]
        token: String,
        #[arg(long)]
        bundle_out: Option<PathBuf>,
    },
    /// Manage signed policy bundles (hot load / pack / sign)
    Policy {
        #[command(subcommand)]
        action: PolicyCommands,
    },
    /// Show running daemon health, defense mode, and millisecond latency metrics
    Status {
        #[arg(long)]
        socket: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Toggle global panic circuit breaker
    Panic {
        #[arg(long)]
        socket: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        on: bool,
        #[arg(long, default_value_t = false)]
        off: bool,
        #[arg(long, default_value = "block_all")]
        mode: String,
    },
}

#[derive(Debug, Subcommand)]
enum ConfigCommands {
    /// Show current CLI defaults
    Show {
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Set one or more CLI defaults
    Set {
        #[arg(long)]
        locale: Option<String>,
        #[arg(long)]
        theme: Option<String>,
        #[arg(long)]
        bundle: Option<String>,
        #[arg(long)]
        socket: Option<String>,
        #[arg(long)]
        hub: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum SessionCommands {
    /// List active/isolated sessions on the running daemon
    List {
        #[arg(long)]
        socket: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Place a session into micro-isolation (Tarpit all subsequent requests)
    Isolate {
        session_id: String,
        #[arg(long)]
        socket: Option<PathBuf>,
    },
    /// Reset a session back to normal trust state
    Reset {
        session_id: String,
        #[arg(long)]
        socket: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum ExpertCommands {
    /// List built-in security experts
    List {
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Pin an active security expert in ~/.matesec/cli_state.json
    Use { id: String },
}

#[derive(Debug, Subcommand)]
enum SkillCommands {
    /// List built-in executable defense skills
    List {
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Run a defense skill against local SQLite WAL audit events
    Run {
        id: String,
        #[arg(long)]
        bundle: Option<PathBuf>,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum MemoryCommands {
    /// List recent ThreatMemory entries
    List {
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long, default_value_t = 20)]
        limit: usize,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Search ThreatMemory by keyword or MITRE technique
    Recall {
        query: String,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long, default_value_t = 20)]
        limit: usize,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum PlaybookCommands {
    /// Orchestrate all 4 specialist skills into a unified Markdown/JSON incident report
    Run {
        #[arg(long)]
        bundle: Option<PathBuf>,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum PolicyCommands {
    /// Atomically hot-load a rule bundle directory or .tar.zst archive via IPC
    Load {
        path: PathBuf,
        #[arg(long)]
        socket: Option<PathBuf>,
    },
    /// Compare two rule bundles (directory or .tar.zst)
    Diff {
        old_path: PathBuf,
        new_path: PathBuf,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Pack a rule bundle directory into a deterministic .tar.zst archive
    Pack {
        dir: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        sign_key: Option<String>,
        #[arg(long)]
        gen_key: Option<PathBuf>,
    },
}

fn resolve_socket(opt: Option<PathBuf>) -> PathBuf {
    if let Some(p) = opt {
        return p;
    }
    let st = state::load_state(&state::default_state_path()).unwrap_or_default();
    if let Some(s) = st.default_socket {
        return PathBuf::from(s);
    }
    PathLayout::default_layout().socket_path()
}

fn resolve_db(opt: Option<PathBuf>) -> PathBuf {
    opt.unwrap_or_else(|| PathLayout::default_layout().db_path())
}

fn resolve_bundle(opt: Option<PathBuf>) -> PathBuf {
    if let Some(p) = opt {
        return p;
    }
    let st = state::load_state(&state::default_state_path()).unwrap_or_default();
    PathBuf::from(st.default_bundle.unwrap_or_else(|| "bundles/default".to_string()))
}

fn resolve_locale(opt: Option<String>) -> String {
    if let Some(l) = opt {
        return i18n::normalize_locale(&l).to_string();
    }
    let st = state::load_state(&state::default_state_path()).unwrap_or_default();
    i18n::normalize_locale(&st.locale).to_string()
}

fn resolve_theme(opt: Option<String>) -> String {
    let raw = opt.unwrap_or_else(|| {
        state::load_state(&state::default_state_path())
            .map(|s| s.theme)
            .unwrap_or_else(|_| "dark".to_string())
    });
    if raw.eq_ignore_ascii_case("light") {
        "light".to_string()
    } else {
        "dark".to_string()
    }
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    let cli = Cli::parse();
    if let Err(err) = run(cli).await {
        tracing::error!(error = %err, "matesec-cli exited with error");
        eprintln!("Error: {err}");
        std::process::exit(1);
    }
}

async fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Commands::Init {
            bundle,
            gen_keys,
            locale,
            theme,
        } => commands::cmd_init(bundle, gen_keys, locale, theme),
        Commands::Doctor {
            bundle,
            socket,
            db,
            json,
        } => commands::cmd_doctor(bundle, resolve_socket(socket), resolve_db(db), json).await,
        Commands::Config { action } => match action {
            ConfigCommands::Show { json } => commands::cmd_config_show(json),
            ConfigCommands::Set {
                locale,
                theme,
                bundle,
                socket,
                hub,
            } => commands::cmd_config_set(locale, theme, bundle, socket, hub),
        },
        Commands::Guard {
            bundle,
            method,
            path,
            session,
            tool,
            args,
            body,
            json,
        } => commands::cmd_guard_test(bundle, method, path, session, tool, args, body, json),
        Commands::Events {
            socket,
            db,
            limit,
            action,
            json,
        } => commands::cmd_events(resolve_socket(socket), resolve_db(db), limit, action, json).await,
        Commands::Session { action } => match action {
            SessionCommands::List { socket, json } => {
                commands::cmd_session_list(resolve_socket(socket), json).await
            }
            SessionCommands::Isolate { session_id, socket } => {
                commands::cmd_session_isolate(resolve_socket(socket), session_id).await
            }
            SessionCommands::Reset { session_id, socket } => {
                commands::cmd_session_reset(resolve_socket(socket), session_id).await
            }
        },
        Commands::Expert { action } => match action {
            ExpertCommands::List { json } => commands::cmd_expert_list(json),
            ExpertCommands::Use { id } => commands::cmd_expert_use(&id),
        },
        Commands::Skill { action } => match action {
            SkillCommands::List { json } => commands::cmd_skill_list(json),
            SkillCommands::Run {
                id,
                bundle,
                db,
                json,
            } => commands::cmd_skill_run(&id, resolve_bundle(bundle), resolve_db(db), json),
        },
        Commands::Memory { action } => match action {
            MemoryCommands::List { db, limit, json } => {
                commands::cmd_memory_list(resolve_db(db), limit, json)
            }
            MemoryCommands::Recall {
                query,
                db,
                limit,
                json,
            } => commands::cmd_memory_recall(resolve_db(db), &query, limit, json),
        },
        Commands::Playbook { action } => match action {
            PlaybookCommands::Run {
                bundle,
                db,
                out,
                json,
            } => commands::cmd_playbook_run(resolve_bundle(bundle), resolve_db(db), out, json),
        },
        Commands::Repl {
            bundle,
            socket,
            db,
            locale,
            theme,
        } => {
            repl::run_repl(
                resolve_bundle(bundle),
                resolve_socket(socket),
                resolve_db(db),
                resolve_locale(locale),
                resolve_theme(theme),
            )
            .await
        }
        Commands::Tui {
            socket,
            db,
            bundle,
            locale,
            theme,
            snapshot,
        } => {
            tui::run_tui(
                resolve_socket(socket),
                resolve_db(db),
                resolve_bundle(bundle),
                resolve_locale(locale),
                resolve_theme(theme),
                snapshot,
            )
            .await
        }
        Commands::Up {
            listen,
            upstream,
            bundle,
            socket,
            db,
            verifying_key,
            allow_unsigned,
            demo_headers,
            hub,
            sync_secs,
            patrol_secs,
        } => {
            let layout = PathLayout::default_layout();
            let _ = layout.ensure_dirs();
            let sock_path = resolve_socket(socket);
            let db_path = resolve_db(db);
            let vk = match verifying_key.as_deref() {
                Some(hex) if !hex.trim().is_empty() => Some(parse_verifying_key_hex(hex)?),
                _ => None,
            };

            let loaded = load_bundle_auto(&bundle, vk.as_ref(), allow_unsigned)?;
            tracing::info!(
                bundle_id = %loaded.manifest.bundle_id,
                version = %loaded.manifest.version,
                etag = %loaded.manifest.etag(),
                l0_rules = loaded.l0_rules.rules.len(),
                cel_policies = loaded.policies.len(),
                honey_loot = loaded.honey_loot.len(),
                "Loaded rule bundle"
            );

            let engine = Arc::new(HotReloadEngine::from_bundle(&loaded)?);
            let store = AuditStore::open(&db_path)?;
            let agent_id = format!("agent-{}", &uuid::Uuid::new_v4().to_string()[..8]);

            let shutdown_notify = Arc::new(Notify::new());
            let ctrl_notify = Arc::clone(&shutdown_notify);
            tokio::spawn(async move {
                let _ = tokio::signal::ctrl_c().await;
                ctrl_notify.notify_waiters();
            });

            let ipc_engine = Arc::clone(&engine);
            let ipc_store = store.clone();
            let ipc_shutdown = Arc::clone(&shutdown_notify);
            let ipc_sock = sock_path.clone();
            let ipc_task = tokio::spawn(async move {
                let res = serve_ipc(
                    &ipc_sock,
                    move |req| {
                        let eng = Arc::clone(&ipc_engine);
                        let st = ipc_store.clone();
                        async move { handle_ipc(req, eng, st, vk, allow_unsigned) }
                    },
                    async move {
                        ipc_shutdown.notified().await;
                    },
                )
                .await;
                if let Err(err) = res {
                    tracing::error!(error = %err, "IPC server terminated with error");
                }
            });

            let hub_task = hub.map(|hub_url| {
                let cfg = hub_sync::HubSyncConfig {
                    hub_url,
                    agent_id: agent_id.clone(),
                    agent_name: std::env::var("HOSTNAME").unwrap_or_else(|_| "matesec-local".to_string()),
                    bundle_cache_dir: layout.bundles_dir(),
                    allow_unsigned,
                    interval_secs: sync_secs,
                };
                let eng = Arc::clone(&engine);
                let st = store.clone();
                let sn = Arc::clone(&shutdown_notify);
                tokio::spawn(async move {
                    hub_sync::spawn_hub_sync_loop(cfg, eng, st, async move {
                        sn.notified().await;
                    })
                    .await;
                })
            });

            let patrol_task = if patrol_secs > 0 {
                match ThreatMemoryStore::open(&db_path) {
                    Ok(memory) => {
                        let st = store.clone();
                        let sn = Arc::clone(&shutdown_notify);
                        Some(tokio::spawn(async move {
                            spawn_patrol_loop(st, memory, patrol_secs, async move {
                                sn.notified().await;
                            })
                            .await;
                        }))
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "Failed opening ThreatMemory; patrol disabled");
                        None
                    }
                }
            } else {
                None
            };

            let proxy = ProxyServer::new(engine, store, upstream, agent_id, demo_headers);
            let proxy_res = proxy
                .run_until(&listen, async move {
                    shutdown_notify.notified().await;
                })
                .await;
            let _ = ipc_task.await;
            if let Some(t) = hub_task {
                let _ = t.await;
            }
            if let Some(t) = patrol_task {
                let _ = t.await;
            }
            proxy_res
        }
        Commands::Join {
            hub,
            name,
            token,
            bundle_out,
        } => {
            let layout = PathLayout::default_layout();
            layout.ensure_dirs()?;
            let out_path = bundle_out.unwrap_or_else(|| layout.bundles_dir().join("hub-active.tar.zst"));
            let agent_id = format!("agent-{}", &uuid::Uuid::new_v4().to_string()[..8]);
            let mut reg_status = "offline".to_string();
            let mut verifying_key_hex = String::new();
            match hub_sync::register_with_hub(&hub, &agent_id, &name, "1.0.0", "", &token).await {
                Ok(resp) => {
                    reg_status = "registered".to_string();
                    verifying_key_hex = resp
                        .get("bundle_verifying_key_hex")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string();
                    println!("Successfully enrolled agent '{name}' ({agent_id}) with Hub {hub}.");
                }
                Err(err) => {
                    println!("Hub unreachable ({err}); saved offline enrollment metadata.");
                }
            }
            let node_info = serde_json::json!({
                "agent_id": agent_id,
                "hub_url": hub,
                "agent_name": name,
                "status": reg_status,
                "verifying_key_hex": verifying_key_hex,
                "join_token_configured": !token.is_empty(),
                "bundle_path": out_path.display().to_string(),
                "joined_at": std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0),
            });
            std::fs::write(
                layout.node_file(),
                serde_json::to_string_pretty(&node_info)
                    .map_err(|e| MateSecError::Config(e.to_string()))?,
            )?;
            println!(
                "Saved enrollment metadata to {}.",
                layout.node_file().display()
            );
            Ok(())
        }
        Commands::Policy { action } => match action {
            PolicyCommands::Load { path, socket } => {
                let abs = std::fs::canonicalize(&path).unwrap_or(path);
                let sock = resolve_socket(socket);
                let resp = send_request(
                    &sock,
                    &IpcRequest::LoadBundle {
                        path: abs.display().to_string(),
                    },
                )
                .await?;
                if resp.ok {
                    println!("Policy hot-reload succeeded: {}", resp.message);
                    println!("{}", serde_json::to_string_pretty(&resp.data).unwrap_or_default());
                    Ok(())
                } else {
                    Err(MateSecError::Bundle(resp.message))
                }
            }
            PolicyCommands::Diff {
                old_path,
                new_path,
                json,
            } => commands::cmd_policy_diff(old_path, new_path, json),
            PolicyCommands::Pack {
                dir,
                out,
                sign_key,
                gen_key,
            } => {
                let sk = if let Some(key_dir) = gen_key {
                    std::fs::create_dir_all(&key_dir)?;
                    let (sk_hex, vk_hex) = generate_keypair_hex();
                    std::fs::write(key_dir.join("signing.key"), &sk_hex)?;
                    std::fs::write(key_dir.join("verifying.pub"), &vk_hex)?;
                    println!("Generated Ed25519 keypair in {}", key_dir.display());
                    println!("Public verifying key: {vk_hex}");
                    Some(parse_signing_key_hex(&sk_hex)?)
                } else if let Some(sk_hex) = sign_key {
                    Some(parse_signing_key_hex(&sk_hex)?)
                } else {
                    None
                };

                let manifest = pack_bundle_tar_zst(&dir, &out, sk.as_ref())?;
                println!(
                    "Packed bundle {} v{} -> {} (etag={}, signed={})",
                    manifest.bundle_id,
                    manifest.version,
                    out.display(),
                    manifest.etag(),
                    !manifest.signature.is_empty()
                );
                Ok(())
            }
        },
        Commands::Status { socket, json } => {
            let sock = resolve_socket(socket);
            let resp = send_request(&sock, &IpcRequest::Status).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&resp).unwrap_or_default());
            } else {
                println!("MateSec Status: {}", if resp.ok { "RUNNING" } else { "ERROR" });
                println!("{}", serde_json::to_string_pretty(&resp.data).unwrap_or_default());
            }
            Ok(())
        }
        Commands::Panic {
            socket,
            on,
            off,
            mode,
        } => {
            let sock = resolve_socket(socket);
            let enabled = if off { false } else { on || !off };
            let resp = send_request(&sock, &IpcRequest::SetPanic { enabled, mode }).await?;
            println!("{}", resp.message);
            if resp.ok {
                Ok(())
            } else {
                Err(MateSecError::Ipc(resp.message))
            }
        }
    }
}

fn handle_ipc(
    req: IpcRequest,
    engine: Arc<HotReloadEngine>,
    store: AuditStore,
    verifying_key: Option<ed25519_dalek::VerifyingKey>,
    allow_unsigned: bool,
) -> IpcResponse {
    match req {
        IpcRequest::Status => {
            let state = engine.current_state();
            let metrics = engine.metrics.snapshot();
            let mode = engine.defense_mode();
            let ocsf_count = store.event_count().unwrap_or(0);
            IpcResponse::ok(
                "ok",
                serde_json::json!({
                    "defense_mode": mode.as_str(),
                    "panic_enabled": mode.is_panic(),
                    "bundle_id": state.bundle_id,
                    "bundle_version": state.bundle_version,
                    "bundle_etag": state.bundle_etag,
                    "ocsf_events_stored": ocsf_count,
                    "metrics": metrics,
                }),
            )
        }
        IpcRequest::LoadBundle { path } => {
            let p = PathBuf::from(&path);
            let bundle = match load_bundle_auto(&p, verifying_key.as_ref(), allow_unsigned) {
                Ok(b) => b,
                Err(e) => return IpcResponse::err(format!("failed to load bundle {path}: {e}")),
            };
            match engine.reload_from_bundle(&bundle) {
                Ok(info) => {
                    tracing::info!(
                        prev = %info.previous_version,
                        next = %info.new_version,
                        rules = info.rule_count,
                        reload_ms = info.reload_ms,
                        "Hot-reloaded rule bundle via ArcSwap"
                    );
                    IpcResponse::ok(
                        format!(
                            "{} -> {} ({} rules in {}ms)",
                            info.previous_version, info.new_version, info.rule_count, info.reload_ms
                        ),
                        serde_json::to_value(info).unwrap_or(serde_json::Value::Null),
                    )
                }
                Err(e) => IpcResponse::err(format!("failed to compile bundle {path}: {e}")),
            }
        }
        IpcRequest::SetPanic { enabled, mode } => {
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
            IpcResponse::ok(
                format!("defense mode set to {}", next.as_str()),
                serde_json::json!({ "defense_mode": next.as_str(), "panic_enabled": next.is_panic() }),
            )
        }
        IpcRequest::ListEvents { limit } => match store.recent_events(limit.min(500)) {
            Ok(events) => IpcResponse::ok("ok", serde_json::json!({ "events": events })),
            Err(e) => IpcResponse::err(format!("failed to query events: {e}")),
        },
        IpcRequest::ListSessions => {
            let sessions = engine.sessions.list_sessions();
            IpcResponse::ok("ok", serde_json::json!({ "sessions": sessions }))
        }
        IpcRequest::IsolateSession { session_id } => {
            engine.sessions.isolate(&session_id, None);
            let _ = store.save_session_mode(&session_id, "isolated");
            IpcResponse::ok(
                format!("session {session_id} isolated"),
                serde_json::json!({ "session_id": session_id, "mode": "isolated" }),
            )
        }
        IpcRequest::ResetSession { session_id } => {
            engine.sessions.reset(&session_id);
            let _ = store.save_session_mode(&session_id, "normal");
            IpcResponse::ok(
                format!("session {session_id} reset"),
                serde_json::json!({ "session_id": session_id, "mode": "normal" }),
            )
        }
    }
}
