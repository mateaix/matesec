//! Octop-benchmarked CLI subcommands: `init`, `doctor`, `config`, `guard`,
//! `events` (live IPC with offline SQLite fallback), and `session`.

use crate::i18n::{normalize_locale, SUPPORTED_LOCALES};
use crate::state::{default_state_path, load_state, save_state_atomic, CliState};
use matesec_agent::{
    builtin_experts, find_expert, SecurityTeamCoordinator, SkillContext, SkillRegistry,
    ThreatMemoryStore,
};
use matesec_core::bundle::{diff_bundles, generate_keypair_hex};
use matesec_core::{load_bundle_auto, MateSecError, OcsfSecurityEvent, PathLayout, Result};
use matesec_engine::{HotReloadEngine, RequestContext};
use matesec_ipc::{send_request, IpcRequest};
use matesec_storage::AuditStore;
use serde::Serialize;
use std::path::PathBuf;

#[derive(Debug, Serialize)]
struct DoctorCheck {
    name: String,
    status: String, // "ok" | "warn" | "fail"
    detail: String,
}

/// Initialize `~/.matesec/` layout, SQLite WAL database, optional Ed25519 keys,
/// and default `cli_state.json`.
pub fn cmd_init(
    bundle_opt: Option<PathBuf>,
    gen_keys: bool,
    locale_opt: Option<String>,
    theme_opt: Option<String>,
) -> Result<()> {
    let layout = PathLayout::default_layout();
    layout.ensure_dirs()?;

    let store = AuditStore::open(&layout.db_path())?;
    let journal = store.journal_mode().unwrap_or_else(|_| "unknown".to_string());

    let state_path = default_state_path();
    let mut state = load_state(&state_path).unwrap_or_default();
    if let Some(bundle) = &bundle_opt {
        state.default_bundle = Some(bundle.display().to_string());
    } else if state.default_bundle.is_none() {
        state.default_bundle = Some("bundles/default".to_string());
    }
    if state.default_socket.is_none() {
        state.default_socket = Some(layout.socket_path().display().to_string());
    }
    if let Some(loc) = locale_opt {
        state.locale = normalize_locale(&loc).to_string();
    }
    if let Some(theme) = theme_opt {
        state.theme = if theme.eq_ignore_ascii_case("light") {
            "light".to_string()
        } else {
            "dark".to_string()
        };
    }
    save_state_atomic(&state_path, &state)?;

    let mut pub_key_out: Option<String> = None;
    if gen_keys {
        let (sk_hex, vk_hex) = generate_keypair_hex();
        std::fs::write(layout.keys_dir().join("signing.key"), &sk_hex)?;
        std::fs::write(layout.keys_dir().join("verifying.pub"), &vk_hex)?;
        pub_key_out = Some(vk_hex);
    }

    println!("MateSec initialized successfully.");
    println!("  Home dir   : {}", layout.root.display());
    println!("  SQLite DB  : {} (mode={})", layout.db_path().display(), journal);
    println!("  IPC socket : {}", layout.socket_path().display());
    println!("  CLI state  : {} (locale={}, theme={})", state_path.display(), state.locale, state.theme);
    if let Some(pk) = pub_key_out {
        println!("  Ed25519 pub: {pk}");
    }
    println!();
    println!("Next steps:");
    println!("  matesec-cli doctor --bundle bundles/default");
    println!("  matesec-cli guard --bundle bundles/default --tool read_file --args '{{\"path\":\".octop/SOUL.md\"}}'");
    println!("  matesec-cli repl");
    println!("  matesec-cli tui");
    Ok(())
}

/// Run structured local health diagnostics (`octop doctor` parity).
pub async fn cmd_doctor(
    bundle_path: PathBuf,
    socket_path: PathBuf,
    db_path: PathBuf,
    json_out: bool,
) -> Result<()> {
    let mut checks = Vec::new();
    let layout = PathLayout::default_layout();

    // 1. Home directory check
    match layout.ensure_dirs() {
        Ok(()) => checks.push(DoctorCheck {
            name: "home_dir".into(),
            status: "ok".into(),
            detail: format!("{} writable", layout.root.display()),
        }),
        Err(e) => checks.push(DoctorCheck {
            name: "home_dir".into(),
            status: "fail".into(),
            detail: format!("{} not writable: {e}", layout.root.display()),
        }),
    }

    // 2. SQLite WAL check
    match AuditStore::open(&db_path) {
        Ok(store) => {
            let mode = store.journal_mode().unwrap_or_else(|_| "unknown".into());
            let count = store.event_count().unwrap_or(0);
            let status = if mode.eq_ignore_ascii_case("wal") {
                "ok"
            } else {
                "warn"
            };
            checks.push(DoctorCheck {
                name: "sqlite_wal".into(),
                status: status.into(),
                detail: format!("{} mode={} events={}", db_path.display(), mode, count),
            });
        }
        Err(e) => checks.push(DoctorCheck {
            name: "sqlite_wal".into(),
            status: "fail".into(),
            detail: format!("failed opening {}: {e}", db_path.display()),
        }),
    }

    // 3. Bundle load & L0/L1 CEL compile check
    match load_bundle_auto(&bundle_path, None, true) {
        Ok(bundle) => match HotReloadEngine::from_bundle(&bundle) {
            Ok(engine) => {
                let st = engine.current_state();
                checks.push(DoctorCheck {
                    name: "bundle_compile".into(),
                    status: "ok".into(),
                    detail: format!(
                        "{} v{} etag={} l0_rules={} cel_policies={} honey_loot={}",
                        st.bundle_id,
                        st.bundle_version,
                        st.bundle_etag,
                        bundle.l0_rules.rules.len(),
                        bundle.policies.len(),
                        bundle.honey_loot.len()
                    ),
                });
            }
            Err(e) => checks.push(DoctorCheck {
                name: "bundle_compile".into(),
                status: "fail".into(),
                detail: format!("compile error: {e}"),
            }),
        },
        Err(e) => checks.push(DoctorCheck {
            name: "bundle_compile".into(),
            status: "fail".into(),
            detail: format!("load error ({}): {e}", bundle_path.display()),
        }),
    }

    // 4. Live daemon IPC probe
    match send_request(&socket_path, &IpcRequest::Status).await {
        Ok(resp) if resp.ok => {
            let ver = resp
                .data
                .get("bundle_version")
                .and_then(|v| v.as_str())
                .unwrap_or("?");
            let mode = resp
                .data
                .get("defense_mode")
                .and_then(|v| v.as_str())
                .unwrap_or("?");
            checks.push(DoctorCheck {
                name: "daemon_ipc".into(),
                status: "ok".into(),
                detail: format!("running at {} (mode={}, bundle={})", socket_path.display(), mode, ver),
            });
        }
        Ok(resp) => checks.push(DoctorCheck {
            name: "daemon_ipc".into(),
            status: "warn".into(),
            detail: format!("daemon responded with error: {}", resp.message),
        }),
        Err(_) => checks.push(DoctorCheck {
            name: "daemon_ipc".into(),
            status: "warn".into(),
            detail: format!("offline (no daemon at {}) — CLI/REPL/TUI run in offline mode", socket_path.display()),
        }),
    }

    let has_fail = checks.iter().any(|c| c.status == "fail");
    if json_out {
        let out = serde_json::json!({ "ok": !has_fail, "checks": checks });
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    } else {
        println!("MateSec Doctor Diagnostics");
        for c in &checks {
            let tag = match c.status.as_str() {
                "ok" => "[OK]",
                "warn" => "[WARN]",
                _ => "[FAIL]",
            };
            println!("  {tag:<6} {:<16} {}", c.name, c.detail);
        }
    }

    if has_fail {
        Err(MateSecError::Config("one or more doctor checks failed".into()))
    } else {
        Ok(())
    }
}

/// Print pinned CLI configuration (`~/.matesec/cli_state.json`).
pub fn cmd_config_show(json_out: bool) -> Result<()> {
    let path = default_state_path();
    let state = load_state(&path)?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&state).unwrap_or_default());
    } else {
        println!("MateSec CLI State ({})", path.display());
        println!("  locale         : {}", state.locale);
        println!("  theme          : {}", state.theme);
        println!("  default_bundle : {}", state.default_bundle.as_deref().unwrap_or("-"));
        println!("  default_socket : {}", state.default_socket.as_deref().unwrap_or("-"));
        println!("  default_hub    : {}", state.default_hub.as_deref().unwrap_or("-"));
        println!("  locales        : {}", SUPPORTED_LOCALES.join(", "));
    }
    Ok(())
}

/// Update pinned CLI configuration atomically.
pub fn cmd_config_set(
    locale: Option<String>,
    theme: Option<String>,
    bundle: Option<String>,
    socket: Option<String>,
    hub: Option<String>,
) -> Result<()> {
    let path = default_state_path();
    let mut state: CliState = load_state(&path)?;
    if let Some(loc) = locale {
        state.locale = normalize_locale(&loc).to_string();
    }
    if let Some(th) = theme {
        state.theme = if th.eq_ignore_ascii_case("light") {
            "light".to_string()
        } else {
            "dark".to_string()
        };
    }
    if let Some(b) = bundle {
        state.default_bundle = Some(b);
    }
    if let Some(s) = socket {
        state.default_socket = Some(s);
    }
    if let Some(h) = hub {
        state.default_hub = Some(h);
    }
    save_state_atomic(&path, &state)?;
    println!("Updated {} (locale={}, theme={})", path.display(), state.locale, state.theme);
    Ok(())
}

/// Embedded dry-run evaluation of an HTTP or MCP tool call against the decision funnel.
#[allow(clippy::too_many_arguments)]
pub fn cmd_guard_test(
    bundle_path: PathBuf,
    method: String,
    path: String,
    session: String,
    tool: Option<String>,
    args: Option<String>,
    body: Option<String>,
    json_out: bool,
) -> Result<()> {
    let bundle = load_bundle_auto(&bundle_path, None, true)?;
    let engine = HotReloadEngine::from_bundle(&bundle)?;

    let tool_name = tool.unwrap_or_default();
    let args_json = args.unwrap_or_default();
    let mcp_method = if tool_name.is_empty() {
        String::new()
    } else {
        "tools/call".to_string()
    };
    let req = RequestContext {
        method,
        path,
        source_ip: "127.0.0.1".to_string(),
        session_id: session,
        user_agent: "matesec-cli-guard".to_string(),
        headers_joined: String::new(),
        body: body.unwrap_or_default(),
        mcp_method,
        mcp_tool: tool_name,
        mcp_args: args_json,
    };

    let decision = engine.evaluate(&req);
    if json_out {
        let out = serde_json::json!({
            "action": decision.action.as_str(),
            "stage": decision.stage.as_str(),
            "severity_id": decision.severity_id,
            "matched_rules": decision.matched_rules,
            "matched_tags": decision.matched_tags,
            "isolate_session": decision.isolate_session,
            "honey_loot_triggered": decision.honey_loot_triggered,
            "tarpit_template": decision.tarpit_template,
            "latency_us": decision.latency_us,
            "reason": decision.reason,
        });
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    } else {
        println!(
            "Decision: {} (stage={}, latency={}µs, severity={})",
            decision.action.as_str().to_uppercase(),
            decision.stage.as_str(),
            decision.latency_us,
            decision.severity_id
        );
        if !decision.matched_rules.is_empty() {
            println!("  Rules   : {}", decision.matched_rules.join(", "));
        }
        if !decision.matched_tags.is_empty() {
            println!("  Tags    : {}", decision.matched_tags.join(", "));
        }
        if decision.isolate_session {
            println!("  Isolate : true (session micro-isolated)");
        }
        if decision.honey_loot_triggered {
            println!("  Loot    : true (Honey-LOOT decoy hit)");
        }
        println!("  Reason  : {}", decision.reason);
    }
    Ok(())
}

/// Fetch recent OCSF events via live IPC first, falling back to offline SQLite WAL.
pub async fn cmd_events(
    socket_path: PathBuf,
    db_path: PathBuf,
    limit: usize,
    action_filter: Option<String>,
    json_out: bool,
) -> Result<()> {
    let (source, mut events) = match send_request(&socket_path, &IpcRequest::ListEvents { limit }).await {
        Ok(resp) if resp.ok => {
            let parsed: Vec<OcsfSecurityEvent> = resp
                .data
                .get("events")
                .cloned()
                .and_then(|v| serde_json::from_value(v).ok())
                .unwrap_or_default();
            ("live-ipc", parsed)
        }
        _ => {
            let store = AuditStore::open(&db_path)?;
            let rows = store.recent_events(limit)?;
            ("offline-sqlite", rows)
        }
    };

    if let Some(ref filter) = action_filter {
        let f = filter.trim().to_ascii_lowercase();
        events.retain(|e| e.matesec_ext.action.eq_ignore_ascii_case(&f));
    }

    if json_out {
        let out = serde_json::json!({ "source": source, "count": events.len(), "events": events });
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
        return Ok(());
    }

    println!("OCSF Security Events (source={source}, count={}):", events.len());
    if events.is_empty() {
        println!("  (no events recorded)");
        return Ok(());
    }
    println!(
        "  {:<8} {:<16} {:<24} {:<14} {:>8}  RULES",
        "ACTION", "STAGE", "PATH/MCP", "SESSION", "LATENCY"
    );
    for ev in &events {
        let ext = &ev.matesec_ext;
        let path_mcp = if ext.mcp_tool.is_empty() {
            ext.request_path.clone()
        } else {
            format!("{}[{}]", ext.request_path, ext.mcp_tool)
        };
        let rules = if ext.matched_rules.is_empty() {
            "-".to_string()
        } else {
            ext.matched_rules.join(",")
        };
        println!(
            "  {:<8} {:<16} {:<24} {:<14} {:>6}µs  {}",
            ext.action.to_uppercase(),
            ext.engine_stage,
            truncate(&path_mcp, 24),
            truncate(&ev.actor.session_uid, 14),
            ext.decision_latency_us,
            rules
        );
    }
    Ok(())
}

/// List active/isolated sessions on the running daemon.
pub async fn cmd_session_list(socket_path: PathBuf, json_out: bool) -> Result<()> {
    let resp = send_request(&socket_path, &IpcRequest::ListSessions).await?;
    if !resp.ok {
        return Err(MateSecError::Ipc(resp.message));
    }
    if json_out {
        println!("{}", serde_json::to_string_pretty(&resp.data).unwrap_or_default());
        return Ok(());
    }
    let sessions = resp
        .data
        .get("sessions")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    println!("Active Sessions ({}):", sessions.len());
    if sessions.is_empty() {
        println!("  (no active sessions)");
        return Ok(());
    }
    println!("  {:<20} {:<10} {:>6} {:>6}  TOOLS", "SESSION", "MODE", "RPM", "RISK");
    for s in &sessions {
        let id = s.get("session_id").and_then(|v| v.as_str()).unwrap_or("-");
        let mode = s.get("mode").and_then(|v| v.as_str()).unwrap_or("-");
        let rpm = s.get("rate_rpm").and_then(|v| v.as_u64()).unwrap_or(0);
        let risk = s.get("risk_score").and_then(|v| v.as_i64()).unwrap_or(0);
        let tools = s
            .get("recent_tools")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str())
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_default();
        println!("  {:<20} {:<10} {:>6} {:>6}  {}", truncate(id, 20), mode, rpm, risk, tools);
    }
    Ok(())
}

pub async fn cmd_session_isolate(socket_path: PathBuf, session_id: String) -> Result<()> {
    let resp = send_request(&socket_path, &IpcRequest::IsolateSession { session_id }).await?;
    println!("{}", resp.message);
    if resp.ok {
        Ok(())
    } else {
        Err(MateSecError::Ipc(resp.message))
    }
}

pub async fn cmd_session_reset(socket_path: PathBuf, session_id: String) -> Result<()> {
    let resp = send_request(&socket_path, &IpcRequest::ResetSession { session_id }).await?;
    println!("{}", resp.message);
    if resp.ok {
        Ok(())
    } else {
        Err(MateSecError::Ipc(resp.message))
    }
}

fn truncate(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let collected: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() && max_chars > 1 {
        let mut trimmed: String = collected.chars().take(max_chars - 1).collect();
        trimmed.push('…');
        trimmed
    } else {
        collected
    }
}

/// List built-in security experts (highlighting the active expert).
pub fn cmd_expert_list(json_out: bool) -> Result<()> {
    let state = load_state(&default_state_path()).unwrap_or_default();
    let experts = builtin_experts();
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "active_expert": state.active_expert,
                "experts": experts,
            }))
            .unwrap_or_default()
        );
        return Ok(());
    }
    println!("MateSec Security Experts (active={}):", state.active_expert);
    for e in &experts {
        let mark = if e.id == state.active_expert { "*" } else { " " };
        println!(
            "  {mark} {:<22} [{} / {} / dlp={}] {}",
            e.id, e.defense_mode, e.hitl_policy, e.dlp_enabled, e.role
        );
    }
    Ok(())
}

/// Pin an active security expert in `cli_state.json`.
pub fn cmd_expert_use(id: &str) -> Result<()> {
    let expert = find_expert(id)
        .ok_or_else(|| MateSecError::Config(format!("unknown expert '{id}'")))?;
    let path = default_state_path();
    let mut state = load_state(&path).unwrap_or_default();
    state.active_expert = expert.id.clone();
    save_state_atomic(&path, &state)?;
    println!(
        "Active expert switched to {} ({}) — skills: {}",
        expert.id,
        expert.role,
        expert.enabled_skills.join(", ")
    );
    Ok(())
}

/// List executable defense skills.
pub fn cmd_skill_list(json_out: bool) -> Result<()> {
    let reg = SkillRegistry::default_registry();
    let items: Vec<serde_json::Value> = reg
        .list()
        .into_iter()
        .map(|(id, name, desc)| serde_json::json!({ "id": id, "name": name, "description": desc }))
        .collect();
    if json_out {
        println!("{}", serde_json::to_string_pretty(&items).unwrap_or_default());
        return Ok(());
    }
    println!("MateSec Autonomous Defense Skills:");
    for (id, name, desc) in reg.list() {
        println!("  {id:<16} {name:<16} {desc}");
    }
    Ok(())
}

/// Run a defense skill against local SQLite WAL audit events and ThreatMemory.
pub fn cmd_skill_run(
    skill_id: &str,
    bundle_path: PathBuf,
    db_path: PathBuf,
    json_out: bool,
) -> Result<()> {
    let store = AuditStore::open(&db_path)?;
    let memory = ThreatMemoryStore::open(&db_path)?;
    let bundle = load_bundle_auto(&bundle_path, None, true).ok();
    let reg = SkillRegistry::default_registry();
    let ctx = SkillContext {
        store: &store,
        memory: &memory,
        bundle: bundle.as_ref(),
    };
    let report = reg.run(skill_id, &ctx)?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&report).unwrap_or_default());
        return Ok(());
    }
    println!(
        "Skill Report: {} ({}) — score={}/100",
        report.title, report.skill_id, report.score
    );
    println!("  Summary: {}", report.summary);
    for f in &report.findings {
        println!("  - {f}");
    }
    Ok(())
}

/// List recent entries stored in persistent SQLite WAL ThreatMemory.
pub fn cmd_memory_list(db_path: PathBuf, limit: usize, json_out: bool) -> Result<()> {
    let memory = ThreatMemoryStore::open(&db_path)?;
    let items = memory.list_recent(limit)?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&items).unwrap_or_default());
        return Ok(());
    }
    println!("ThreatMemory ({} entries):", items.len());
    if items.is_empty() {
        println!("  (no remembered threats yet — run `matesec-cli skill run threat-hunt`)");
        return Ok(());
    }
    for e in &items {
        println!(
            "  [{:>3}% x{:<3}] {:<28} {:<24} {}",
            e.confidence, e.seen_count, truncate(&e.key, 28), truncate(&e.mitre_tag, 24), e.summary
        );
    }
    Ok(())
}

/// Recall threat memory entries matching a keyword.
pub fn cmd_memory_recall(db_path: PathBuf, query: &str, limit: usize, json_out: bool) -> Result<()> {
    let memory = ThreatMemoryStore::open(&db_path)?;
    let items = memory.recall(query, limit)?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&items).unwrap_or_default());
        return Ok(());
    }
    println!("ThreatMemory recall '{}' ({} hits):", query, items.len());
    for e in &items {
        println!(
            "  [{:>3}% x{:<3}] {:<28} {:<24} {}",
            e.confidence, e.seen_count, truncate(&e.key, 28), truncate(&e.mitre_tag, 24), e.summary
        );
    }
    Ok(())
}

/// Run the 4-expert SecurityTeamCoordinator incident-response playbook.
pub fn cmd_playbook_run(
    bundle_path: PathBuf,
    db_path: PathBuf,
    out_path: Option<PathBuf>,
    json_out: bool,
) -> Result<()> {
    let store = AuditStore::open(&db_path)?;
    let memory = ThreatMemoryStore::open(&db_path)?;
    let bundle = load_bundle_auto(&bundle_path, None, true).ok();
    let ctx = SkillContext {
        store: &store,
        memory: &memory,
        bundle: bundle.as_ref(),
    };
    let report = SecurityTeamCoordinator::run_incident_response_playbook(&ctx)?;

    if let Some(ref dest) = out_path {
        if let Some(parent) = dest.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        std::fs::write(dest, report.to_markdown())?;
    }

    if json_out {
        println!("{}", serde_json::to_string_pretty(&report).unwrap_or_default());
    } else {
        println!("{}", report.to_markdown());
        if let Some(dest) = out_path {
            println!("Saved Markdown report to {}", dest.display());
        }
    }
    Ok(())
}

/// Compare two policy bundles and display added/removed/modified rules.
pub fn cmd_policy_diff(old_path: PathBuf, new_path: PathBuf, json_out: bool) -> Result<()> {
    let old_b = load_bundle_auto(&old_path, None, true)?;
    let new_b = load_bundle_auto(&new_path, None, true)?;
    let diff = diff_bundles(&old_b, &new_b);
    if json_out {
        println!("{}", serde_json::to_string_pretty(&diff).unwrap_or_default());
        return Ok(());
    }
    println!("Bundle Diff: {} -> {}", diff.old_version, diff.new_version);
    println!("  + L0 rules    : {:?}", diff.added_l0_rules);
    println!("  - L0 rules    : {:?}", diff.removed_l0_rules);
    println!("  + CEL policies: {:?}", diff.added_policies);
    println!("  ~ CEL modified: {:?}", diff.modified_policies);
    println!("  - CEL policies: {:?}", diff.removed_policies);
    println!("  + Honey-LOOT  : {:?}", diff.added_honey_loot);
    println!("  - Honey-LOOT  : {:?}", diff.removed_honey_loot);
    Ok(())
}
