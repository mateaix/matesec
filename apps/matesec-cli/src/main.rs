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

mod agent_config;
mod agent_daemon;
mod audit_host;
mod bench_commands;
mod commands;
mod ecosystem_commands;
mod egress_proxy;
mod hub_commands;
mod hub_sync;
mod i18n;
mod killchain_commands;
mod mcp_wrap;
mod repl;
mod runtime_commands;
mod service_commands;
mod state;
mod studio_commands;
mod tui;
mod watch_host;

use clap::{Parser, Subcommand};
use matesec_agent::{spawn_patrol_loop, ThreatMemoryStore};
use matesec_core::bundle::{generate_keypair_hex, parse_signing_key_hex, parse_verifying_key_hex};
use matesec_core::{
    load_bundle_auto, pack_bundle_tar_zst, DefenseMode, MateSecError, PathLayout, Result,
};
use matesec_engine::HotReloadEngine;
use matesec_ipc::{send_request, serve_ipc, IpcRequest, IpcResponse};
use matesec_proxy::{ProxyOptions, ProxyServer};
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
    /// Manage built-in and custom autonomous security experts (Octop experts parity)
    Expert {
        #[command(subcommand)]
        action: ExpertCommands,
    },
    /// Manage multi-provider LLM models and active routing pool (Octop models parity)
    Model {
        #[command(subcommand)]
        action: ModelCommands,
    },
    /// Manage multi-expert security response squads (Octop teams parity)
    Team {
        #[command(subcommand)]
        action: TeamCommands,
    },
    /// Configure and dry-run Agent Harness limits, compaction, and tool guards
    Harness {
        #[command(subcommand)]
        action: HarnessCommands,
    },
    /// Manage real-time Security Small Language Models (ONNX / Ollama)
    Slm {
        #[command(subcommand)]
        action: SlmCommands,
    },
    /// Manage 30 Global & Domestic (CN) security vendor connectors
    Vendor {
        #[command(subcommand)]
        action: VendorCommands,
    },
    /// Manage SLM-guarded real-time MCP server bindings & inspection
    McpBridge {
        #[command(subcommand)]
        action: McpBridgeCommands,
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
        /// Optional YAML config file (CLI flags override file values)
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        listen: Option<String>,
        #[arg(long)]
        upstream: Option<String>,
        #[arg(long)]
        bundle: Option<PathBuf>,
        #[arg(long)]
        socket: Option<PathBuf>,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        verifying_key: Option<String>,
        #[arg(long, action = clap::ArgAction::Set)]
        allow_unsigned: Option<bool>,
        #[arg(long, num_args = 0..=1, default_missing_value = "true")]
        demo_headers: Option<bool>,
        /// Optional Go Hub URL to register, send heartbeats, sync OCSF events, and poll remote commands
        #[arg(long)]
        hub: Option<String>,
        /// Optional interval (seconds) for Hub sync loop
        #[arg(long)]
        sync_secs: Option<u64>,
        /// Optional interval (seconds) for autonomous ThreatMemory patrol (0 = disabled)
        #[arg(long)]
        patrol_secs: Option<u64>,
        /// Trusted upstream proxy IPs/CIDRs permitted to set X-Forwarded-For (comma-separated or repeatable)
        #[arg(long, value_delimiter = ',')]
        trusted_proxy: Vec<String>,
        /// Defense mode on boot: "active" (enforce) or "monitor" (observe/shadow only)
        #[arg(long)]
        mode: Option<String>,
        /// Optional Hub enrollment token (falls back to MATESEC_JOIN_TOKEN env var)
        #[arg(long)]
        join_token: Option<String>,
        /// Optional hostname/label override reported to Hub
        #[arg(long)]
        agent_name: Option<String>,
        /// Upstream HTTP request timeout in seconds
        #[arg(long)]
        upstream_timeout_secs: Option<u64>,
        /// Maximum buffered request body bytes for L0-L3 inspection
        #[arg(long)]
        max_body_bytes: Option<usize>,
        /// Allowed Host/Origin hostnames (comma-separated or repeatable; loopback always allowed on local bind)
        #[arg(long, value_delimiter = ',')]
        allowed_host: Vec<String>,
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
    /// Simulate or inspect cross-tool stateful kill-chains & agentic fingerprints
    #[command(alias = "kc")]
    Killchain {
        #[command(subcommand)]
        action: killchain_commands::KillChainCommands,
    },
    /// Remote control-plane operations against MateSec Hub (status, nodes, token, rules, audit, runtime)
    Hub {
        #[command(subcommand)]
        action: hub_commands::HubCommands,
    },
    /// Generate OS background service definitions (launchd / systemd)
    Service {
        #[command(subcommand)]
        action: service_commands::ServiceCommands,
    },
    /// Maintain local SQLite WAL storage (prune & compact)
    Storage {
        #[command(subcommand)]
        action: service_commands::StorageCommands,
    },
    /// Run a zero-dependency latency & throughput benchmark against the L0-L3 defense funnel
    Bench {
        #[arg(long, default_value = "bundles/default")]
        bundle: PathBuf,
        #[arg(long, default_value_t = 5000)]
        requests: usize,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Wrap a local stdio MCP server process with real-time L0-L3 & DLP protection
    McpWrap {
        #[arg(long, default_value = "bundles/default")]
        bundle: PathBuf,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long, default_value = "active")]
        mode: String,
        #[arg(long, default_value = "stdio-mcp")]
        session: String,
        #[arg(required = true, last = true)]
        cmd: Vec<String>,
    },
    /// Run a zero-invasion local host exposure & credential metadata audit
    AuditHost {
        #[arg(long, default_value_t = false)]
        json: bool,
        /// Optional Hub URL to report high/medium findings as OCSF events
        #[arg(long)]
        hub: Option<String>,
        /// Run harmless read-only active probes (unauth API, DNS rebinding, exposed creds)
        #[arg(long, default_value_t = false)]
        probe: bool,
    },
    /// Start a minimalist outbound HTTP/CONNECT egress DLP proxy (for HTTP_PROXY / HTTPS_PROXY)
    Egress {
        #[arg(long, default_value = "127.0.0.1:18123")]
        listen: String,
        #[arg(long, value_delimiter = ',')]
        allow_domain: Vec<String>,
        #[arg(long, value_delimiter = ',')]
        block_domain: Vec<String>,
        #[arg(long, default_value = "active")]
        mode: String,
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// Start the unified single-process MateSec agent (reverse proxy + egress DLP + host watchdog)
    Agent {
        /// Optional YAML config file (CLI flags override file values)
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        hub: Option<String>,
        #[arg(long)]
        join_token: Option<String>,
        #[arg(long)]
        agent_name: Option<String>,
        #[arg(long)]
        bundle: Option<PathBuf>,
        #[arg(long)]
        db: Option<PathBuf>,
        /// Optional reverse proxy listen address (e.g. 127.0.0.1:11435)
        #[arg(long)]
        listen: Option<String>,
        /// Optional reverse proxy upstream URL (e.g. http://127.0.0.1:11434)
        #[arg(long)]
        upstream: Option<String>,
        #[arg(long)]
        mode: Option<String>,
        /// Optional outbound egress DLP proxy listen address (e.g. 127.0.0.1:18123)
        #[arg(long)]
        egress_listen: Option<String>,
        #[arg(long, value_delimiter = ',')]
        egress_block_domain: Vec<String>,
        #[arg(long, value_delimiter = ',')]
        egress_allow_domain: Vec<String>,
        #[arg(long)]
        watch_interval_secs: Option<u64>,
        #[arg(long)]
        fanout_threshold: Option<usize>,
        #[arg(long, action = clap::ArgAction::Set)]
        watch_persistence: Option<bool>,
        /// Host grouping tags (e.g. --tag env=prod,role=api-gateway)
        #[arg(long = "tag", value_delimiter = ',')]
        tags: Vec<String>,
        #[arg(long, default_value_t = false)]
        allow_unsigned: bool,
        #[arg(long)]
        verifying_key: Option<String>,
    },
    /// Real-time side-door listener & bypass connection watchdog (unprivileged, zero sudo)
    WatchHost {
        #[arg(long, default_value_t = 3)]
        interval_secs: u64,
        #[arg(long)]
        hub: Option<String>,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long, default_value_t = 18123)]
        egress_port: u16,
        #[arg(long, value_delimiter = ',')]
        protected_port: Vec<u16>,
        /// Distinct outbound remote peer threshold per non-browser process (0 disables fan-out alerts)
        #[arg(long, default_value_t = 15)]
        fanout_threshold: usize,
        /// Monitor metadata of persistence dirs, shell RCs, and credential dirs (never reads file contents)
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        watch_persistence: bool,
        /// Extra directory to monitor for persistence/metadata changes (repeatable)
        #[arg(long = "watch-dir")]
        watch_dirs: Vec<PathBuf>,
        /// Host grouping tags (e.g. --tag env=workstation,role=mac)
        #[arg(long = "tag", value_delimiter = ',')]
        tags: Vec<String>,
        #[arg(long, default_value_t = false)]
        once: bool,
        #[arg(long, default_value_t = false)]
        json: bool,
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
    /// List built-in and custom security experts
    List {
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Show full configuration for an expert
    Show {
        id: String,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Pin an active security expert in ~/.matesec/cli_state.json
    Use {
        id: String,
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// Create a new custom security expert
    Create {
        #[arg(long)]
        id: String,
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "Custom AI Security Expert")]
        role: String,
        #[arg(long, default_value = "active")]
        defense_mode: String,
        #[arg(long, default_value = "smart")]
        hitl_policy: String,
        #[arg(long, default_value = "slot:primary")]
        model_profile: String,
        #[arg(long, default_value = "Protect enterprise AI gateways with least privilege.")]
        system_prompt: String,
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// Clone an existing expert into a new editable custom expert
    Clone {
        source_id: String,
        new_id: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// Enable an expert
    Enable {
        id: String,
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// Disable an expert
    Disable {
        id: String,
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// Bind a model slot or provider/model pair to an expert
    BindModel {
        id: String,
        #[arg(long)]
        model_profile: String,
        #[arg(long, default_value = "medium")]
        reasoning_effort: String,
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// Delete a custom expert (built-ins are protected)
    Delete {
        id: String,
        #[arg(long)]
        db: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum ModelCommands {
    /// List curated provider presets (offline-heuristic, ollama, openai, anthropic, ...)
    Presets {
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// List configured providers and active model pool
    List {
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Add or update a model provider from a built-in preset
    Add {
        #[arg(long)]
        id: String,
        #[arg(long)]
        preset: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        base_url: Option<String>,
        #[arg(long)]
        api_key: Option<String>,
        #[arg(long)]
        model: Option<String>,
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// Remove a configured provider (offline-heuristic is protected)
    Remove {
        id: String,
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// Assign a provider/model pair to an active routing slot
    SetActive {
        #[arg(long)]
        slot: String,
        #[arg(long)]
        provider: String,
        #[arg(long)]
        model: String,
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// Probe reachability of a configured provider
    Probe {
        id: String,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum TeamCommands {
    /// List built-in and custom security response squads
    List {
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Create or update a security squad
    Create {
        #[arg(long)]
        id: String,
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "sentinel-zero-trust")]
        lead: String,
        #[arg(long, default_value = "sentinel-zero-trust,intranet-waf")]
        members: String,
        #[arg(long, default_value = "supervisor")]
        strategy: String,
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// Delete a custom squad (built-ins are protected)
    Delete {
        id: String,
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// Run a squad's incident-response playbook against local audit events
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
enum SlmCommands {
    /// List all 10 curated real-time Security SLMs
    List {
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Select the active Security SLM for real-time MCP inspection
    SetActive {
        model_id: String,
        #[arg(long)]
        endpoint: Option<String>,
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// Inspect an MCP tool call/response using the selected Security SLM
    Inspect {
        #[arg(long)]
        tool: String,
        #[arg(long)]
        payload: String,
        #[arg(long)]
        model: Option<String>,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum VendorCommands {
    /// List all 30 Global / Domestic (CN) / Open-Source security vendor templates
    Catalog {
        #[arg(long)]
        region: Option<String>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// List configured security vendor connectors
    List {
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Connect a security vendor from the 30-product catalog
    Add {
        #[arg(long)]
        id: String,
        #[arg(long)]
        vendor_id: String,
        #[arg(long)]
        endpoint: Option<String>,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        format: Option<String>,
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// Remove a configured vendor connector
    Remove {
        id: String,
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// Preview a formatted alert payload (OCSF/CEF/LEEF/JSON) for a connector
    TestDispatch {
        id: String,
        #[arg(long, default_value = "High-risk MCP prompt injection blocked")]
        summary: String,
        #[arg(long, default_value = "LLM01")]
        mitre: String,
        #[arg(long)]
        db: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum McpBridgeCommands {
    /// List SLM-guarded MCP server bindings
    List {
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Register an MCP server behind MateSec's SLM guard
    Add {
        #[arg(long)]
        id: String,
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "streamable_http")]
        transport: String,
        #[arg(long)]
        endpoint: String,
        #[arg(long, default_value = "qwen3guard-stream-0.6b")]
        slm: String,
        #[arg(long, default_value = "tarpit")]
        action: String,
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// Remove an MCP server binding
    Remove {
        id: String,
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// Run full Fusion Engine inspection (SLM + Harness + Expert + Vendor Fan-Out)
    Inspect {
        #[arg(long, default_value = "matesec-local-mcp")]
        server_id: String,
        #[arg(long)]
        tool: String,
        #[arg(long)]
        payload: String,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum HarnessCommands {
    /// Display runtime limits, compaction, tool-guard summary, and recent traces
    Status {
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Update Agent Harness runtime configuration
    Config {
        #[arg(long)]
        max_iters: Option<u32>,
        #[arg(long)]
        tool_call_limit: Option<u32>,
        #[arg(long)]
        hitl_mode: Option<String>,
        #[arg(long)]
        sandbox_mode: Option<String>,
        #[arg(long)]
        compaction: Option<bool>,
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// List active tool-guard security rules
    GuardList {
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Check a single tool call against guard rules (alias for dry-run)
    GuardCheck {
        #[arg(long)]
        tool: String,
        #[arg(long)]
        cmd: String,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Dry-run a tool call through all ordered Agent Harness middleware stages
    DryRun {
        #[arg(long)]
        tool: String,
        #[arg(long)]
        cmd: String,
        #[arg(long, default_value_t = 1)]
        repeats: u32,
        #[arg(long, default_value_t = 4000)]
        tokens: u32,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Execute the 5-stage dual-track Rapid-Response Harness runtime
    Respond {
        #[arg(long)]
        preset: Option<String>,
        #[arg(long)]
        tool: Option<String>,
        #[arg(long)]
        payload: Option<String>,
        #[arg(long)]
        session_id: Option<String>,
        #[arg(long, default_value = "smart")]
        hitl_mode: String,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// List persisted Rapid-Response Harness execution runs
    Runs {
        #[arg(long, default_value_t = 15)]
        limit: usize,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// List HITL approval queue items
    Approvals {
        #[arg(long, default_value_t = false)]
        pending: bool,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Approve a pending high-blast-radius HITL action
    Approve {
        id: String,
        #[arg(long, default_value = "cli-operator")]
        by: String,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Reject a pending HITL action
    Reject {
        id: String,
        #[arg(long, default_value = "cli-operator")]
        by: String,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// List atomic reversible containment checkpoints
    Checkpoints {
        #[arg(long, default_value_t = 20)]
        limit: usize,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Roll back a reversible containment checkpoint
    Rollback {
        id: String,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Inspect, trip, or reset LLM provider failover circuit breakers
    Failover {
        #[arg(long)]
        trip: Option<String>,
        #[arg(long)]
        status_code: Option<u16>,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        reset: Option<String>,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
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
            ExpertCommands::List { db, json } => {
                studio_commands::cmd_expert_list_store(resolve_db(db), json)
            }
            ExpertCommands::Show { id, db, json } => {
                studio_commands::cmd_expert_show(resolve_db(db), id, json)
            }
            ExpertCommands::Use { id, db } => {
                studio_commands::cmd_expert_use_store(resolve_db(db), &id)
            }
            ExpertCommands::Create {
                id,
                name,
                role,
                defense_mode,
                hitl_policy,
                model_profile,
                system_prompt,
                db,
            } => studio_commands::cmd_expert_create(
                resolve_db(db),
                id,
                name,
                role,
                defense_mode,
                hitl_policy,
                model_profile,
                system_prompt,
            ),
            ExpertCommands::Clone {
                source_id,
                new_id,
                name,
                db,
            } => studio_commands::cmd_expert_clone(resolve_db(db), source_id, new_id, name),
            ExpertCommands::Enable { id, db } => {
                studio_commands::cmd_expert_toggle(resolve_db(db), id, true)
            }
            ExpertCommands::Disable { id, db } => {
                studio_commands::cmd_expert_toggle(resolve_db(db), id, false)
            }
            ExpertCommands::BindModel {
                id,
                model_profile,
                reasoning_effort,
                db,
            } => studio_commands::cmd_expert_bind_model(
                resolve_db(db),
                id,
                model_profile,
                reasoning_effort,
            ),
            ExpertCommands::Delete { id, db } => {
                studio_commands::cmd_expert_delete(resolve_db(db), id)
            }
        },
        Commands::Model { action } => match action {
            ModelCommands::Presets { json } => studio_commands::cmd_model_presets(json),
            ModelCommands::List { db, json } => {
                studio_commands::cmd_model_list(resolve_db(db), json)
            }
            ModelCommands::Add {
                id,
                preset,
                name,
                base_url,
                api_key,
                model,
                db,
            } => studio_commands::cmd_model_add(
                resolve_db(db),
                id,
                preset,
                name,
                base_url,
                api_key,
                model,
            ),
            ModelCommands::Remove { id, db } => {
                studio_commands::cmd_model_remove(resolve_db(db), id)
            }
            ModelCommands::SetActive {
                slot,
                provider,
                model,
                db,
            } => studio_commands::cmd_model_set_active(resolve_db(db), slot, provider, model),
            ModelCommands::Probe { id, db, json } => {
                studio_commands::cmd_model_probe(resolve_db(db), id, json).await
            }
        },
        Commands::Team { action } => match action {
            TeamCommands::List { db, json } => {
                studio_commands::cmd_team_list(resolve_db(db), json)
            }
            TeamCommands::Create {
                id,
                name,
                lead,
                members,
                strategy,
                db,
            } => studio_commands::cmd_team_create(resolve_db(db), id, name, lead, members, strategy),
            TeamCommands::Delete { id, db } => {
                studio_commands::cmd_team_delete(resolve_db(db), id)
            }
            TeamCommands::Run {
                id,
                bundle,
                db,
                json,
            } => studio_commands::cmd_team_run(resolve_db(db), resolve_bundle(bundle), id, json),
        },
        Commands::Harness { action } => match action {
            HarnessCommands::Status { db, json } => {
                studio_commands::cmd_harness_status(resolve_db(db), json)
            }
            HarnessCommands::Config {
                max_iters,
                tool_call_limit,
                hitl_mode,
                sandbox_mode,
                compaction,
                db,
            } => studio_commands::cmd_harness_config(
                resolve_db(db),
                max_iters,
                tool_call_limit,
                hitl_mode,
                sandbox_mode,
                compaction,
            ),
            HarnessCommands::GuardList { db, json } => {
                studio_commands::cmd_harness_guard_list(resolve_db(db), json)
            }
            HarnessCommands::GuardCheck {
                tool,
                cmd,
                db,
                json,
            } => studio_commands::cmd_harness_dry_run(resolve_db(db), tool, cmd, 1, 4000, json),
            HarnessCommands::DryRun {
                tool,
                cmd,
                repeats,
                tokens,
                db,
                json,
            } => studio_commands::cmd_harness_dry_run(
                resolve_db(db),
                tool,
                cmd,
                repeats,
                tokens,
                json,
            ),
            HarnessCommands::Respond {
                preset,
                tool,
                payload,
                session_id,
                hitl_mode,
                db,
                json,
            } => runtime_commands::cmd_harness_respond(
                resolve_db(db),
                preset,
                tool,
                payload,
                session_id,
                hitl_mode,
                json,
            ),
            HarnessCommands::Runs { limit, db, json } => {
                runtime_commands::cmd_harness_runs(resolve_db(db), limit, json)
            }
            HarnessCommands::Approvals { pending, db, json } => {
                runtime_commands::cmd_harness_approvals(resolve_db(db), pending, json)
            }
            HarnessCommands::Approve { id, by, db, json } => {
                runtime_commands::cmd_harness_resolve(resolve_db(db), id, true, by, json)
            }
            HarnessCommands::Reject { id, by, db, json } => {
                runtime_commands::cmd_harness_resolve(resolve_db(db), id, false, by, json)
            }
            HarnessCommands::Checkpoints { limit, db, json } => {
                runtime_commands::cmd_harness_checkpoints(resolve_db(db), limit, json)
            }
            HarnessCommands::Rollback { id, db, json } => {
                runtime_commands::cmd_harness_rollback(resolve_db(db), id, json)
            }
            HarnessCommands::Failover {
                trip,
                status_code,
                reason,
                reset,
                db,
                json,
            } => runtime_commands::cmd_harness_failover(
                resolve_db(db),
                trip,
                status_code,
                reason,
                reset,
                json,
            ),
        },
        Commands::Slm { action } => match action {
            SlmCommands::List { db, json } => {
                ecosystem_commands::cmd_slm_list(resolve_db(db), json)
            }
            SlmCommands::SetActive {
                model_id,
                endpoint,
                db,
            } => ecosystem_commands::cmd_slm_set_active(resolve_db(db), model_id, endpoint),
            SlmCommands::Inspect {
                tool,
                payload,
                model,
                db,
                json,
            } => ecosystem_commands::cmd_slm_inspect(resolve_db(db), tool, payload, model, json),
        },
        Commands::Vendor { action } => match action {
            VendorCommands::Catalog { region, json } => {
                ecosystem_commands::cmd_vendor_catalog(region, json)
            }
            VendorCommands::List { db, json } => {
                ecosystem_commands::cmd_vendor_list(resolve_db(db), json)
            }
            VendorCommands::Add {
                id,
                vendor_id,
                endpoint,
                token,
                format,
                db,
            } => ecosystem_commands::cmd_vendor_add(
                resolve_db(db),
                id,
                vendor_id,
                endpoint,
                token,
                format,
            ),
            VendorCommands::Remove { id, db } => {
                ecosystem_commands::cmd_vendor_remove(resolve_db(db), id)
            }
            VendorCommands::TestDispatch {
                id,
                summary,
                mitre,
                db,
            } => ecosystem_commands::cmd_vendor_test_dispatch(resolve_db(db), id, summary, mitre),
        },
        Commands::McpBridge { action } => match action {
            McpBridgeCommands::List { db, json } => {
                ecosystem_commands::cmd_mcp_list(resolve_db(db), json)
            }
            McpBridgeCommands::Add {
                id,
                name,
                transport,
                endpoint,
                slm,
                action,
                db,
            } => ecosystem_commands::cmd_mcp_add(
                resolve_db(db),
                id,
                name,
                transport,
                endpoint,
                slm,
                action,
            ),
            McpBridgeCommands::Remove { id, db } => {
                ecosystem_commands::cmd_mcp_remove(resolve_db(db), id)
            }
            McpBridgeCommands::Inspect {
                server_id,
                tool,
                payload,
                db,
                json,
            } => ecosystem_commands::cmd_mcp_inspect(
                resolve_db(db),
                server_id,
                tool,
                payload,
                json,
            ),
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
            config,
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
            trusted_proxy,
            mode,
            join_token,
            agent_name,
            upstream_timeout_secs,
            max_body_bytes,
            allowed_host,
        } => {
            let file_cfg = match config.as_deref() {
                Some(path) => agent_config::AgentFileConfig::load(path)?,
                None => agent_config::AgentFileConfig::default(),
            };
            let listen = listen
                .or(file_cfg.listen)
                .unwrap_or_else(|| "127.0.0.1:18080".to_string());
            let upstream = upstream
                .or(file_cfg.upstream)
                .unwrap_or_else(|| "127.0.0.1:19000".to_string());
            let bundle = bundle
                .or(file_cfg.bundle)
                .unwrap_or_else(|| PathBuf::from("bundles/default"));
            let socket = socket.or(file_cfg.socket);
            let db = db.or(file_cfg.db);
            let verifying_key = verifying_key.or(file_cfg.verifying_key);
            let allow_unsigned = allow_unsigned.or(file_cfg.allow_unsigned).unwrap_or(true);
            let demo_headers = demo_headers.or(file_cfg.demo_headers).unwrap_or(false);
            let hub = hub.or(file_cfg.hub);
            let sync_secs = sync_secs.or(file_cfg.sync_secs).unwrap_or(3);
            let patrol_secs = patrol_secs.or(file_cfg.patrol_secs).unwrap_or(0);
            let trusted_proxy = if !trusted_proxy.is_empty() {
                trusted_proxy
            } else {
                file_cfg.trusted_proxies
            };
            let mode = mode
                .or(file_cfg.mode)
                .unwrap_or_else(|| "active".to_string());
            let join_token = join_token.or(file_cfg.join_token);
            let agent_name = agent_name.or(file_cfg.agent_name);
            let upstream_timeout_secs = upstream_timeout_secs
                .or(file_cfg.upstream_timeout_secs)
                .unwrap_or(30);
            let max_body_bytes = max_body_bytes
                .or(file_cfg.max_body_bytes)
                .unwrap_or(2 * 1024 * 1024);
            let allowed_hosts = if !allowed_host.is_empty() {
                allowed_host
            } else {
                file_cfg.allowed_hosts
            };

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
            if mode.eq_ignore_ascii_case("monitor") {
                engine.set_defense_mode(DefenseMode::Monitor);
                tracing::info!("Starting in monitor (shadow/observe) mode — decisions logged, requests allowed");
            } else if !mode.eq_ignore_ascii_case("active") {
                return Err(MateSecError::Config(format!(
                    "invalid --mode '{mode}': expected 'active' or 'monitor'"
                )));
            }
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
                let resolved_name = agent_name
                    .filter(|s| !s.trim().is_empty())
                    .or_else(|| std::env::var("HOSTNAME").ok())
                    .unwrap_or_else(|| "matesec-local".to_string());
                let resolved_token = join_token
                    .or_else(|| std::env::var("MATESEC_JOIN_TOKEN").ok())
                    .unwrap_or_default();
                let cfg = hub_sync::HubSyncConfig {
                    hub_url,
                    agent_id: agent_id.clone(),
                    agent_name: resolved_name,
                    join_token: resolved_token,
                    bundle_cache_dir: layout.bundles_dir(),
                    allow_unsigned,
                    interval_secs: sync_secs,
                    pre_auth: None,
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

            let proxy = ProxyServer::new_with_options(
                engine,
                store,
                upstream,
                agent_id,
                demo_headers,
                ProxyOptions {
                    trusted_proxies: trusted_proxy,
                    upstream_timeout_secs,
                    max_body_bytes,
                    allowed_hosts,
                    protect_local_binding: true,
                },
            );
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
            match hub_sync::register_with_hub(&hub, &agent_id, &name, "1.0.0", "", &token, "active").await {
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
        Commands::Killchain { action } => killchain_commands::run_killchain_command(action),
        Commands::Hub { action } => hub_commands::run_hub_command(action).await,
        Commands::Service { action } => service_commands::run_service_command(action),
        Commands::Storage { action } => service_commands::run_storage_command(action),
        Commands::Bench {
            bundle,
            requests,
            json,
        } => bench_commands::run_bench_command(bundle, requests, json),
        Commands::McpWrap {
            bundle,
            db,
            mode,
            session,
            cmd,
        } => {
            mcp_wrap::run_mcp_wrap(mcp_wrap::McpWrapConfig {
                bundle,
                db,
                mode,
                session_id: session,
                cmd,
            })
            .await
        }
        Commands::AuditHost { json, hub, probe } => {
            audit_host::run_audit_host_command(json, hub, probe).await
        }
        Commands::Egress {
            listen,
            allow_domain,
            block_domain,
            mode,
            db,
        } => {
            let shutdown = async {
                let _ = tokio::signal::ctrl_c().await;
            };
            egress_proxy::run_egress_until(
                egress_proxy::EgressConfig {
                    listen,
                    allow_domains: allow_domain,
                    block_domains: block_domain,
                    mode,
                    db,
                },
                shutdown,
            )
            .await
        }
        Commands::Agent {
            config,
            hub,
            join_token,
            agent_name,
            bundle,
            db,
            listen,
            upstream,
            mode,
            egress_listen,
            egress_block_domain,
            egress_allow_domain,
            watch_interval_secs,
            fanout_threshold,
            watch_persistence,
            tags,
            allow_unsigned,
            verifying_key,
        } => {
            agent_daemon::run_unified_agent(agent_daemon::UnifiedAgentConfig {
                config_path: config,
                hub,
                join_token,
                agent_name,
                bundle,
                db,
                proxy_listen: listen,
                proxy_upstream: upstream,
                mode,
                egress_listen,
                egress_block_domains: egress_block_domain,
                egress_allow_domains: egress_allow_domain,
                watch_interval_secs,
                fanout_threshold,
                watch_persistence,
                tags,
                allow_unsigned,
                verifying_key,
            })
            .await
        }
        Commands::WatchHost {
            interval_secs,
            hub,
            db,
            egress_port,
            protected_port,
            fanout_threshold,
            watch_persistence,
            watch_dirs,
            tags,
            once,
            json,
        } => {
            watch_host::run_watch_host(watch_host::WatchHostConfig {
                interval_secs,
                hub,
                db,
                egress_port,
                protected_ports: protected_port,
                fanout_threshold,
                watch_persistence,
                extra_watch_dirs: watch_dirs,
                tags,
                once,
                json,
                agent_id_override: None,
                join_token: None,
                pre_auth: None,
            })
            .await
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
        IpcRequest::GetThreatIntel => {
            let events = match store.recent_events(500) {
                Ok(ev) => ev,
                Err(e) => return IpcResponse::err(format!("failed to read events: {e}")),
            };
            let mut by_mitre = std::collections::BTreeMap::<String, usize>::new();
            let mut by_owasp = std::collections::BTreeMap::<String, usize>::new();
            let mut by_action = std::collections::BTreeMap::<String, usize>::new();
            let mut honey_hits = 0usize;
            for ev in &events {
                let ext = &ev.matesec_ext;
                if !ext.action.is_empty() {
                    *by_action.entry(ext.action.clone()).or_insert(0) += 1;
                }
                if ext.honey_loot_triggered {
                    honey_hits += 1;
                }
                if !ext.mitre_technique.is_empty() {
                    *by_mitre.entry(ext.mitre_technique.clone()).or_insert(0) += 1;
                }
                if !ext.owasp_llm.is_empty() {
                    *by_owasp.entry(ext.owasp_llm.clone()).or_insert(0) += 1;
                }
            }
            IpcResponse::ok(
                "ok",
                serde_json::json!({
                    "total_events_analyzed": events.len(),
                    "honey_loot_hits": honey_hits,
                    "by_mitre_technique": by_mitre,
                    "by_owasp_llm": by_owasp,
                    "by_action": by_action,
                }),
            )
        }
        IpcRequest::CompactStorage { max_events } => match store.compact_and_prune(max_events, 0) {
            Ok(pruned) => {
                let stats = store.storage_stats().unwrap_or_default();
                IpcResponse::ok(
                    format!("pruned {pruned} row(s)"),
                    serde_json::json!({
                        "pruned": pruned,
                        "db_bytes": stats.db_bytes,
                        "wal_bytes": stats.wal_bytes,
                        "event_count": stats.event_count,
                    }),
                )
            }
            Err(e) => IpcResponse::err(format!("compact failed: {e}")),
        },
        IpcRequest::DryRunGuard {
            method,
            path,
            tool,
            body,
            session_id,
        } => {
            let body_str = body.unwrap_or_default();
            let tool_name = tool.unwrap_or_default();
            let mcp_method = if tool_name.is_empty() {
                String::new()
            } else {
                "tools/call".to_string()
            };
            let ctx = matesec_engine::RequestContext {
                method,
                path,
                source_ip: "127.0.0.1".to_string(),
                session_id,
                user_agent: "matesec-ipc-dryrun".to_string(),
                headers_joined: String::new(),
                body: body_str.clone(),
                mcp_method,
                mcp_tool: tool_name,
                mcp_args: body_str,
            };
            let d = engine.evaluate(&ctx);
            IpcResponse::ok(
                "ok",
                serde_json::json!({
                    "action": d.action.as_str(),
                    "stage": d.stage.as_str(),
                    "severity_id": d.severity_id,
                    "matched_rules": d.matched_rules,
                    "matched_tags": d.matched_tags,
                    "latency_us": d.latency_us,
                    "reason": d.reason,
                }),
            )
        }
    }
}
