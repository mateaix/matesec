//! Octop-benchmarked CLI commands for Model Registry, Agent Harness, Experts, and Security Teams.

use crate::state::{default_state_path, load_state, save_state_atomic};
use matesec_agent::{
    builtin_provider_presets, probe_provider, ExpertStore, HarnessDryRunInput, HarnessRunner,
    HarnessStore, ModelConfigStore, ModelRef, ModelSpec, ProviderConfig, SecurityExpert,
    SecurityTeamCoordinator, SecurityTeamProfile, SkillContext, TeamStore, ThreatMemoryStore,
};
use matesec_core::{load_bundle_auto, MateSecError, Result};
use matesec_storage::AuditStore;
use std::path::PathBuf;

// ---------------------------------------------------------------------------
// Model & Provider Registry commands
// ---------------------------------------------------------------------------

pub fn cmd_model_presets(json_out: bool) -> Result<()> {
    let presets = builtin_provider_presets();
    if json_out {
        println!("{}", serde_json::to_string_pretty(&presets).unwrap_or_default());
        return Ok(());
    }
    println!("MateSec Model Provider Presets ({}):", presets.len());
    for p in &presets {
        let auth = if p.requires_api_key { "api-key" } else { "no-key" };
        let region = if p.region.is_empty() { p.category.as_str() } else { p.region.as_str() };
        println!(
            "  {:<20} [{:<6} / {:<17} / {:<7}] {}",
            p.id, region, p.protocol, auth, p.name
        );
    }
    Ok(())
}

pub fn cmd_model_list(db_path: PathBuf, json_out: bool) -> Result<()> {
    let store = ModelConfigStore::open(&db_path)?;
    let pool = store.get_pool()?;
    let providers: Vec<ProviderConfig> = store
        .list_providers()?
        .into_iter()
        .map(|p| p.redacted())
        .collect();
    if json_out {
        let out = serde_json::json!({ "pool": pool, "providers": providers });
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
        return Ok(());
    }
    println!(
        "Active Model Pool: primary={}/{} fast={}/{}",
        pool.primary.provider_id, pool.primary.model_id, pool.fast.provider_id, pool.fast.model_id
    );
    println!("Configured Providers ({}):", providers.len());
    for p in &providers {
        let state = if p.enabled { "enabled" } else { "disabled" };
        let key_tag = if p.api_key.is_empty() { "none" } else { &p.api_key };
        println!(
            "  {:<20} [{:<8} / {:<8} / {}ms] key={} models={}",
            p.id,
            state,
            p.health_status,
            p.last_latency_ms,
            key_tag,
            p.models.len()
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn cmd_model_add(
    db_path: PathBuf,
    id: String,
    preset_id: String,
    name: Option<String>,
    base_url: Option<String>,
    api_key: Option<String>,
    model_id: Option<String>,
) -> Result<()> {
    let store = ModelConfigStore::open(&db_path)?;
    let preset = builtin_provider_presets()
        .into_iter()
        .find(|p| p.id == preset_id)
        .ok_or_else(|| MateSecError::Config(format!("unknown preset '{preset_id}'")))?;
    let mut models = preset.models;
    if let Some(mid) = model_id {
        let trimmed = mid.trim();
        if !trimmed.is_empty() && !models.iter().any(|m| m.id == trimmed) {
            models.insert(
                0,
                ModelSpec {
                    id: trimmed.to_string(),
                    display_name: trimmed.to_string(),
                    capabilities: vec!["chat".to_string(), "tools".to_string()],
                    context_window: 65_536,
                    max_output_tokens: 4_096,
                    supports_reasoning: false,
                    reasoning_efforts: vec![],
                    default_effort: None,
                },
            );
        }
    }
    let cfg = ProviderConfig {
        id: id.trim().to_string(),
        preset_id: preset.id,
        name: name.unwrap_or(preset.name),
        protocol: preset.protocol,
        base_url: base_url.unwrap_or(preset.default_base_url),
        api_key: api_key.unwrap_or_default(),
        enabled: true,
        timeout_ms: 5_000,
        models,
        health_status: "unknown".to_string(),
        last_latency_ms: 0,
        last_checked_ms: 0,
    };
    let saved = store.upsert_provider(&cfg)?;
    println!("Saved provider '{}' ({})", saved.id, saved.base_url);
    Ok(())
}

pub fn cmd_model_remove(db_path: PathBuf, id: String) -> Result<()> {
    let store = ModelConfigStore::open(&db_path)?;
    let removed = store.delete_provider(&id)?;
    if removed {
        println!("Removed provider '{id}'.");
    } else {
        println!("Provider '{id}' not found.");
    }
    Ok(())
}

pub fn cmd_model_set_active(
    db_path: PathBuf,
    slot: String,
    provider_id: String,
    model_id: String,
) -> Result<()> {
    let store = ModelConfigStore::open(&db_path)?;
    let mut pool = store.get_pool()?;
    let target = ModelRef {
        provider_id: provider_id.trim().to_string(),
        model_id: model_id.trim().to_string(),
    };
    match slot.trim().to_ascii_lowercase().as_str() {
        "primary" => pool.primary = target.clone(),
        "fast" => pool.fast = target.clone(),
        "embedding" => pool.embedding = Some(target.clone()),
        other => {
            return Err(MateSecError::Config(format!(
                "invalid slot '{other}' (expected primary | fast | embedding)"
            )))
        }
    }
    store.save_pool(&pool)?;
    println!(
        "Updated slot '{}' -> {}/{}",
        slot, target.provider_id, target.model_id
    );
    Ok(())
}

pub async fn cmd_model_probe(db_path: PathBuf, id: String, json_out: bool) -> Result<()> {
    let store = ModelConfigStore::open(&db_path)?;
    let cfg = store
        .get_provider(&id)?
        .ok_or_else(|| MateSecError::Config(format!("provider '{id}' not found")))?;
    let res = probe_provider(&cfg).await;
    store.update_health(&cfg.id, &res)?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
    } else {
        println!(
            "Probe '{}' -> status={} ok={} latency={}ms ({})",
            cfg.id, res.status, res.ok, res.latency_ms, res.message
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Expert Store commands
// ---------------------------------------------------------------------------

pub fn cmd_expert_list_store(db_path: PathBuf, json_out: bool) -> Result<()> {
    let state = load_state(&default_state_path()).unwrap_or_default();
    let store = ExpertStore::open(&db_path)?;
    let experts = store.list()?;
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
    println!(
        "MateSec Security Experts ({}, active={}):",
        experts.len(),
        state.active_expert
    );
    for e in &experts {
        let active_mark = if e.id == state.active_expert { "*" } else { " " };
        let origin = if e.builtin { "builtin" } else { "custom" };
        let en = if e.enabled { "on" } else { "off" };
        println!(
            "  {active_mark} {:<22} [{:<7}/{:<3}] model={}({}) mode={}/{}",
            e.id, origin, en, e.model_profile, e.reasoning_effort, e.defense_mode, e.hitl_policy
        );
    }
    Ok(())
}

pub fn cmd_expert_show(db_path: PathBuf, id: String, json_out: bool) -> Result<()> {
    let store = ExpertStore::open(&db_path)?;
    let exp = store
        .get(&id)?
        .ok_or_else(|| MateSecError::Config(format!("expert '{id}' not found")))?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&exp).unwrap_or_default());
    } else {
        println!("Expert: {} ({})", exp.name, exp.id);
        println!("  Role   : {}", exp.role);
        println!("  Posture: mode={} hitl={} dlp={}", exp.defense_mode, exp.hitl_policy, exp.dlp_enabled);
        println!("  Model  : {} (effort={})", exp.model_profile, exp.reasoning_effort);
        println!("  Skills : {}", exp.enabled_skills.join(", "));
        println!("  Prompt : {}", exp.system_prompt);
    }
    Ok(())
}

pub fn cmd_expert_use_store(db_path: PathBuf, id: &str) -> Result<()> {
    let store = ExpertStore::open(&db_path)?;
    let expert = store
        .get(id)?
        .ok_or_else(|| MateSecError::Config(format!("unknown expert '{id}'")))?;
    let path = default_state_path();
    let mut state = load_state(&path).unwrap_or_default();
    state.active_expert = expert.id.clone();
    save_state_atomic(&path, &state)?;
    println!(
        "Active expert switched to {} ({}) — model={} skills={}",
        expert.id,
        expert.role,
        expert.model_profile,
        expert.enabled_skills.join(", ")
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn cmd_expert_create(
    db_path: PathBuf,
    id: String,
    name: String,
    role: String,
    defense_mode: String,
    hitl_policy: String,
    model_profile: String,
    system_prompt: String,
) -> Result<()> {
    let store = ExpertStore::open(&db_path)?;
    let exp = SecurityExpert {
        id,
        name,
        role,
        defense_mode,
        hitl_policy,
        dlp_enabled: true,
        description: "Custom autonomous security expert.".to_string(),
        enabled_skills: vec!["threat-hunt".to_string(), "posture-audit".to_string()],
        builtin: false,
        enabled: true,
        avatar_color: "#0284c7".to_string(),
        system_prompt,
        model_profile,
        reasoning_effort: "medium".to_string(),
        temperature: Some(0.2),
        max_iters: Some(32),
        tool_call_run_limit: Some(40),
        allowed_tools: vec!["read_file".to_string(), "search".to_string()],
        mcp_servers: vec![],
        tags: vec!["custom".to_string()],
        updated_at_ms: 0,
    };
    let saved = store.upsert(&exp)?;
    println!("Created expert '{}' ({})", saved.id, saved.name);
    Ok(())
}

pub fn cmd_expert_clone(
    db_path: PathBuf,
    source_id: String,
    new_id: String,
    new_name: Option<String>,
) -> Result<()> {
    let store = ExpertStore::open(&db_path)?;
    let cloned = store.clone_expert(&source_id, &new_id, new_name.as_deref().unwrap_or(""))?;
    println!("Cloned '{}' -> '{}' ({})", source_id, cloned.id, cloned.name);
    Ok(())
}

pub fn cmd_expert_toggle(db_path: PathBuf, id: String, enabled: bool) -> Result<()> {
    let store = ExpertStore::open(&db_path)?;
    let updated = store.set_enabled(&id, enabled)?;
    println!(
        "Expert '{}' is now {}.",
        updated.id,
        if updated.enabled { "enabled" } else { "disabled" }
    );
    Ok(())
}

pub fn cmd_expert_bind_model(
    db_path: PathBuf,
    id: String,
    model_profile: String,
    reasoning_effort: String,
) -> Result<()> {
    let store = ExpertStore::open(&db_path)?;
    let updated = store.bind_model(&id, &model_profile, &reasoning_effort)?;
    println!(
        "Bound expert '{}' -> model={} (effort={})",
        updated.id, updated.model_profile, updated.reasoning_effort
    );
    Ok(())
}

pub fn cmd_expert_delete(db_path: PathBuf, id: String) -> Result<()> {
    let store = ExpertStore::open(&db_path)?;
    let deleted = store.delete(&id)?;
    if deleted {
        println!("Deleted expert '{id}'.");
    } else {
        println!("Expert '{id}' not found.");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Team Squad commands
// ---------------------------------------------------------------------------

pub fn cmd_team_list(db_path: PathBuf, json_out: bool) -> Result<()> {
    let store = TeamStore::open(&db_path)?;
    let teams = store.list()?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&teams).unwrap_or_default());
        return Ok(());
    }
    println!("MateSec Security Teams ({}):", teams.len());
    for t in &teams {
        let origin = if t.builtin { "builtin" } else { "custom" };
        println!(
            "  {:<24} [{:<7} / {:<10}] lead={} members={}",
            t.id,
            origin,
            t.routing_strategy,
            t.lead_expert_id,
            t.member_expert_ids.join(",")
        );
    }
    Ok(())
}

pub fn cmd_team_create(
    db_path: PathBuf,
    id: String,
    name: String,
    lead: String,
    members: String,
    strategy: String,
) -> Result<()> {
    let store = TeamStore::open(&db_path)?;
    let member_list: Vec<String> = members
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    let saved = store.upsert(&SecurityTeamProfile {
        id,
        name,
        description: "Custom multi-expert response squad.".to_string(),
        lead_expert_id: lead,
        member_expert_ids: member_list,
        routing_strategy: strategy,
        builtin: false,
        enabled: true,
        updated_at_ms: 0,
    })?;
    println!("Saved team '{}' ({})", saved.id, saved.name);
    Ok(())
}

pub fn cmd_team_delete(db_path: PathBuf, id: String) -> Result<()> {
    let store = TeamStore::open(&db_path)?;
    let deleted = store.delete(&id)?;
    if deleted {
        println!("Deleted team '{id}'.");
    } else {
        println!("Team '{id}' not found.");
    }
    Ok(())
}

pub fn cmd_team_run(
    db_path: PathBuf,
    bundle_path: PathBuf,
    id: String,
    json_out: bool,
) -> Result<()> {
    let t_store = TeamStore::open(&db_path)?;
    let team = t_store
        .get(&id)?
        .ok_or_else(|| MateSecError::Config(format!("team '{id}' not found")))?;
    let audit = AuditStore::open(&db_path)?;
    let mem = ThreatMemoryStore::open(&db_path)?;
    let bundle = load_bundle_auto(&bundle_path, None, true).ok();
    let ctx = SkillContext {
        store: &audit,
        memory: &mem,
        bundle: bundle.as_ref(),
    };
    let report = SecurityTeamCoordinator::run_incident_response_playbook(&ctx)?;
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "team": team,
                "report": report,
            }))
            .unwrap_or_default()
        );
    } else {
        println!("Squad '{}' ({}) executed.", team.name, team.routing_strategy);
        println!("{}", report.to_markdown());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Agent Harness commands
// ---------------------------------------------------------------------------

pub fn cmd_harness_status(db_path: PathBuf, json_out: bool) -> Result<()> {
    let store = HarnessStore::open(&db_path)?;
    let cfg = store.get_config()?;
    let traces = store.list_traces(5)?;
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "config": cfg,
                "recent_traces": traces,
            }))
            .unwrap_or_default()
        );
        return Ok(());
    }
    let enabled_rules = cfg.tool_guard_rules.iter().filter(|r| r.enabled).count();
    println!("MateSec Agent Harness:");
    println!("  HITL Mode        : {}", cfg.hitl_mode);
    println!("  Sandbox Mode     : {}", cfg.sandbox_mode);
    println!(
        "  Runtime Limits   : max_iters={} max_input_tokens={} tool_run_limit={} (enabled={})",
        cfg.runtime_limits.max_iters,
        cfg.runtime_limits.max_input_tokens,
        cfg.runtime_limits.tool_call_run_limit,
        cfg.runtime_limits.tool_call_limit_enabled
    );
    println!(
        "  Compaction       : enabled={} threshold={:.0}% keep_recent_turns={}",
        cfg.compaction.enabled,
        cfg.compaction.threshold_ratio * 100.0,
        cfg.compaction.keep_recent_turns
    );
    println!(
        "  Tool Guard Rules : {}/{} enabled",
        enabled_rules,
        cfg.tool_guard_rules.len()
    );
    println!("  Recent Traces    : {}", traces.len());
    Ok(())
}

pub fn cmd_harness_config(
    db_path: PathBuf,
    max_iters: Option<u32>,
    tool_call_limit: Option<u32>,
    hitl_mode: Option<String>,
    sandbox_mode: Option<String>,
    compaction: Option<bool>,
) -> Result<()> {
    let store = HarnessStore::open(&db_path)?;
    let mut cfg = store.get_config()?;
    if let Some(v) = max_iters {
        cfg.runtime_limits.max_iters = v.max(1);
    }
    if let Some(v) = tool_call_limit {
        cfg.runtime_limits.tool_call_run_limit = v.max(1);
    }
    if let Some(v) = hitl_mode {
        cfg.hitl_mode = v;
    }
    if let Some(v) = sandbox_mode {
        cfg.sandbox_mode = v;
    }
    if let Some(v) = compaction {
        cfg.compaction.enabled = v;
    }
    store.save_config(&cfg)?;
    println!(
        "Updated Harness config: hitl={} sandbox={} max_iters={} tool_run_limit={} compaction={}",
        cfg.hitl_mode,
        cfg.sandbox_mode,
        cfg.runtime_limits.max_iters,
        cfg.runtime_limits.tool_call_run_limit,
        cfg.compaction.enabled
    );
    Ok(())
}

pub fn cmd_harness_guard_list(db_path: PathBuf, json_out: bool) -> Result<()> {
    let store = HarnessStore::open(&db_path)?;
    let cfg = store.get_config()?;
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&cfg.tool_guard_rules).unwrap_or_default()
        );
        return Ok(());
    }
    println!("Tool Guard Rules ({}):", cfg.tool_guard_rules.len());
    for r in &cfg.tool_guard_rules {
        let state = if r.enabled { "on" } else { "off" };
        println!(
            "  {:<8} [{:<3} / {:<7} / {:<8}] {:<24} pattern=\"{}\"",
            r.id,
            state,
            r.action.as_str(),
            r.severity,
            r.name,
            r.pattern
        );
    }
    Ok(())
}

pub fn cmd_harness_dry_run(
    db_path: PathBuf,
    tool: String,
    cmd: String,
    repeats: u32,
    tokens: u32,
    json_out: bool,
) -> Result<()> {
    let store = HarnessStore::open(&db_path)?;
    let cfg = store.get_config()?;
    let trace = HarnessRunner::dry_run(
        &cfg,
        &HarnessDryRunInput {
            tool_name: tool,
            command_or_args: cmd,
            consecutive_calls: repeats,
            estimated_input_tokens: tokens,
            expert_id: None,
        },
    );
    store.record_trace(&trace)?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&trace).unwrap_or_default());
        return Ok(());
    }
    println!(
        "Harness Dry-Run: outcome={} compacted={} rule={} latency={}µs",
        trace.outcome.to_uppercase(),
        trace.compacted,
        trace.blocked_by_rule.as_deref().unwrap_or("-"),
        trace.total_duration_us
    );
    for s in &trace.steps {
        println!(
            "  [{:<7}] {:<28} {} ({}µs)",
            s.status.to_uppercase(),
            s.middleware,
            s.detail,
            s.latency_us
        );
    }
    Ok(())
}
