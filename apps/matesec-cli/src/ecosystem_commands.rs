//! CLI commands for Security SLMs, Global/CN Security Vendor Connectors, and Real-Time MCP Bridge.

use matesec_agent::{
    builtin_security_slms, builtin_vendor_catalog, format_vendor_payload, EcosystemStore,
    HarnessStore, McpRealtimeRequest, McpServerBinding, SecurityFusionEngine, SlmRegistryStore,
    VendorConnectorConfig,
};
use matesec_core::{MateSecError, Result};
use matesec_engine::SlmMcpClassifier;
use std::path::PathBuf;

// ---------------------------------------------------------------------------
// SLM Commands
// ---------------------------------------------------------------------------

pub fn cmd_slm_list(db_path: PathBuf, json_out: bool) -> Result<()> {
    let store = SlmRegistryStore::open(&db_path)?;
    let active = store.get_active()?;
    let catalog = builtin_security_slms();
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "active": active,
                "catalog": catalog,
            }))
            .unwrap_or_default()
        );
        return Ok(());
    }
    println!(
        "MateSec Real-Time Security SLMs ({}, active={}):",
        catalog.len(),
        active.active_model_id
    );
    for s in &catalog {
        let mark = if s.id == active.active_model_id { "*" } else { " " };
        println!(
            "  {mark} {:<26} [{:<9} / {:>4}MB / {:>2}ms] {}",
            s.id, s.runtime, s.size_mb, s.est_cpu_latency_ms, s.name
        );
    }
    Ok(())
}

pub fn cmd_slm_set_active(
    db_path: PathBuf,
    model_id: String,
    endpoint: Option<String>,
) -> Result<()> {
    let exists = builtin_security_slms().iter().any(|s| s.id == model_id.trim());
    if !exists {
        return Err(MateSecError::Config(format!(
            "unknown security SLM '{model_id}' (run `matesec-cli slm list`)"
        )));
    }
    let store = SlmRegistryStore::open(&db_path)?;
    let mut cfg = store.get_active()?;
    cfg.active_model_id = model_id.trim().to_string();
    if let Some(ep) = endpoint {
        cfg.endpoint_override = ep;
    }
    store.save_active(&cfg)?;
    println!("Active MCP Guard SLM set to '{}'.", cfg.active_model_id);
    Ok(())
}

pub fn cmd_slm_inspect(
    db_path: PathBuf,
    tool: String,
    payload: String,
    model: Option<String>,
    json_out: bool,
) -> Result<()> {
    let active = SlmRegistryStore::open(&db_path)?.get_active()?;
    let model_id = model.unwrap_or(active.active_model_id);
    let clf = SlmMcpClassifier::with_model(model_id);
    let verdict = clf.inspect_mcp(&tool, &payload);
    if json_out {
        println!("{}", serde_json::to_string_pretty(&verdict).unwrap_or_default());
        return Ok(());
    }
    println!(
        "SLM Inspect [{}] -> action={} risk={}/100 latency={}µs",
        verdict.model_id,
        verdict.action.to_uppercase(),
        verdict.risk_score,
        verdict.latency_us
    );
    println!("  {}", verdict.explanation);
    for cat in &verdict.categories {
        println!("    - {:<20} {:.2}", cat.category, cat.score);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Security Vendor Connector Commands (30 CN / Global / OSS products)
// ---------------------------------------------------------------------------

pub fn cmd_vendor_catalog(region: Option<String>, json_out: bool) -> Result<()> {
    let mut list = builtin_vendor_catalog();
    if let Some(ref reg) = region {
        let f = reg.trim().to_ascii_lowercase();
        list.retain(|v| v.region.eq_ignore_ascii_case(&f));
    }
    if json_out {
        println!("{}", serde_json::to_string_pretty(&list).unwrap_or_default());
        return Ok(());
    }
    println!("MateSec Security Vendor Catalog ({}):", list.len());
    for v in &list {
        let mcp = if v.supports_mcp { "MCP" } else { "   " };
        println!(
            "  {:<24} [{:<6}/{:<9}/{:<4}/{mcp}] {} — {}",
            v.id, v.region, v.category, v.default_format, v.vendor, v.product
        );
    }
    Ok(())
}

pub fn cmd_vendor_list(db_path: PathBuf, json_out: bool) -> Result<()> {
    let store = EcosystemStore::open(&db_path)?;
    let list: Vec<VendorConnectorConfig> = store
        .list_vendors()?
        .into_iter()
        .map(|v| v.redacted())
        .collect();
    if json_out {
        println!("{}", serde_json::to_string_pretty(&list).unwrap_or_default());
        return Ok(());
    }
    println!("Configured Security Vendor Connectors ({}):", list.len());
    for v in &list {
        println!(
            "  {:<22} [{:<6}/{:<4}/{}] {} ({})",
            v.id,
            v.region,
            v.format,
            if v.enabled { "on" } else { "off" },
            v.product,
            v.endpoint
        );
    }
    Ok(())
}

pub fn cmd_vendor_add(
    db_path: PathBuf,
    id: String,
    vendor_id: String,
    endpoint: Option<String>,
    token: Option<String>,
    format: Option<String>,
) -> Result<()> {
    let tmpl = builtin_vendor_catalog()
        .into_iter()
        .find(|v| v.id == vendor_id.trim())
        .ok_or_else(|| MateSecError::Config(format!("unknown vendor template '{vendor_id}'")))?;
    let store = EcosystemStore::open(&db_path)?;
    let saved = store.upsert_vendor(&VendorConnectorConfig {
        id,
        vendor_id: tmpl.id,
        name: tmpl.product.clone(),
        vendor: tmpl.vendor,
        product: tmpl.product,
        region: tmpl.region,
        category: tmpl.category,
        endpoint: endpoint.unwrap_or(tmpl.default_endpoint),
        format: format.unwrap_or(tmpl.default_format),
        api_token: token.unwrap_or_default(),
        enabled: true,
        auto_dispatch: true,
        health_status: "unknown".to_string(),
        last_latency_ms: 0,
        dispatched_count: 0,
        updated_at_ms: 0,
    })?;
    println!("Connected vendor '{}' ({}) -> {}", saved.id, saved.product, saved.endpoint);
    Ok(())
}

pub fn cmd_vendor_remove(db_path: PathBuf, id: String) -> Result<()> {
    let removed = EcosystemStore::open(&db_path)?.delete_vendor(&id)?;
    println!(
        "{}",
        if removed {
            format!("Removed vendor connector '{id}'.")
        } else {
            format!("Vendor connector '{id}' not found.")
        }
    );
    Ok(())
}

pub fn cmd_vendor_test_dispatch(
    db_path: PathBuf,
    id: String,
    summary: String,
    mitre: String,
) -> Result<()> {
    let store = EcosystemStore::open(&db_path)?;
    let conn = store
        .get_vendor(&id)?
        .ok_or_else(|| MateSecError::Config(format!("vendor connector '{id}' not found")))?;
    let payload = format_vendor_payload(&conn, &summary, 5, &mitre, "sess-cli-test");
    println!("Formatted [{}] payload for {}:\n{}", conn.format, conn.product, payload);
    Ok(())
}

// ---------------------------------------------------------------------------
// Real-Time MCP Bridge Commands
// ---------------------------------------------------------------------------

pub fn cmd_mcp_list(db_path: PathBuf, json_out: bool) -> Result<()> {
    let list = EcosystemStore::open(&db_path)?.list_mcp_servers()?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&list).unwrap_or_default());
        return Ok(());
    }
    println!("SLM-Guarded MCP Servers ({}):", list.len());
    for s in &list {
        println!(
            "  {:<22} [{:<15} / slm={} / action={}] {}",
            s.id, s.transport, s.bound_slm_id, s.defense_action, s.endpoint
        );
    }
    Ok(())
}

pub fn cmd_mcp_add(
    db_path: PathBuf,
    id: String,
    name: String,
    transport: String,
    endpoint: String,
    slm: String,
    action: String,
) -> Result<()> {
    let saved = EcosystemStore::open(&db_path)?.upsert_mcp_server(&McpServerBinding {
        id,
        name,
        transport,
        endpoint,
        bound_slm_id: slm,
        defense_action: action,
        guard_tool_poisoning: true,
        guard_rug_pull: true,
        enabled: true,
        tools: vec![],
        health_status: "unknown".to_string(),
        last_latency_ms: 0,
        inspected_count: 0,
        blocked_count: 0,
        updated_at_ms: 0,
    })?;
    println!("Saved MCP server binding '{}' (slm={}).", saved.id, saved.bound_slm_id);
    Ok(())
}

pub fn cmd_mcp_remove(db_path: PathBuf, id: String) -> Result<()> {
    let removed = EcosystemStore::open(&db_path)?.delete_mcp_server(&id)?;
    println!(
        "{}",
        if removed {
            format!("Removed MCP server '{id}'.")
        } else {
            format!("MCP server '{id}' not found.")
        }
    );
    Ok(())
}

pub fn cmd_mcp_inspect(
    db_path: PathBuf,
    server_id: String,
    tool: String,
    payload: String,
    json_out: bool,
) -> Result<()> {
    let eco = EcosystemStore::open(&db_path)?;
    let slm_cfg = SlmRegistryStore::open(&db_path)?.get_active()?;
    let harness_cfg = HarnessStore::open(&db_path)?.get_config()?;
    let vendors = eco.list_vendors()?;
    let req = McpRealtimeRequest {
        server_id,
        method: "tools/call".to_string(),
        tool_name: tool,
        payload,
        slm_model_id: None,
        session_id: "cli-mcp-inspect".to_string(),
    };
    let decision = SecurityFusionEngine::evaluate_mcp_realtime(
        &req,
        &slm_cfg.active_model_id,
        &harness_cfg,
        &vendors,
    );
    if json_out {
        println!("{}", serde_json::to_string_pretty(&decision).unwrap_or_default());
        return Ok(());
    }
    println!(
        "MCP Fusion Decision: action={} risk={}/100 harness={} expert={} ({})",
        decision.slm_verdict.action.to_uppercase(),
        decision.slm_verdict.risk_score,
        decision.harness_outcome,
        decision.assigned_expert_name,
        decision.assigned_expert_id
    );
    println!("  {}", decision.slm_verdict.explanation);
    for step in &decision.recommended_playbook {
        println!("  - {step}");
    }
    if !decision.vendor_fanout.is_empty() {
        println!("  Vendor Fan-Out ({}):", decision.vendor_fanout.len());
        for f in &decision.vendor_fanout {
            println!("    * {} [{}]: {}", f.product, f.format, f.payload_preview);
        }
    }
    Ok(())
}
