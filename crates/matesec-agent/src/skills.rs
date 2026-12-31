//! Executable autonomous defense skills (benchmarked from Octop's Skills system).
//!
//! Built-in skills:
//! - `threat-hunt`: Correlate OCSF events by session, IP, and MITRE technique; persist learnings.
//! - `ioc-extract`: Extract structured IoC JSON (hostile sessions, IPs, Honey-LOOT hits, tools).
//! - `posture-audit`: Score rule bundle & OWASP LLM Top 10 coverage (0–100).
//! - `auto-harden`: Synthesize candidate CEL rules from live attack patterns and validate with `L1PolicyEngine::compile`.

use crate::memory::ThreatMemoryStore;
use matesec_core::{CelPolicyRule, MateSecError, Result, RuleBundle};
use matesec_engine::L1PolicyEngine;
use matesec_storage::AuditStore;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Structured output produced by running any defense skill.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkillReport {
    pub skill_id: String,
    pub title: String,
    pub score: i32,
    pub summary: String,
    pub findings: Vec<String>,
    pub artifacts: serde_json::Value,
}

/// Shared execution context passed to every skill.
pub struct SkillContext<'a> {
    pub store: &'a AuditStore,
    pub memory: &'a ThreatMemoryStore,
    pub bundle: Option<&'a RuleBundle>,
}

/// Trait implemented by every executable MateSec defense skill.
pub trait DefenseSkill: Send + Sync {
    fn id(&self) -> &'static str;
    fn name(&self) -> &'static str;
    fn description(&self) -> &'static str;
    fn run(&self, ctx: &SkillContext<'_>) -> Result<SkillReport>;
}

/// Registry holding all built-in defense skills.
pub struct SkillRegistry {
    skills: Vec<Box<dyn DefenseSkill>>,
}

impl Default for SkillRegistry {
    fn default() -> Self {
        Self::default_registry()
    }
}

impl SkillRegistry {
    pub fn default_registry() -> Self {
        Self {
            skills: vec![
                Box::new(ThreatHuntSkill),
                Box::new(IocExtractSkill),
                Box::new(PostureAuditSkill),
                Box::new(AutoHardenSkill),
            ],
        }
    }

    pub fn list(&self) -> Vec<(&'static str, &'static str, &'static str)> {
        self.skills
            .iter()
            .map(|s| (s.id(), s.name(), s.description()))
            .collect()
    }

    pub fn run(&self, skill_id: &str, ctx: &SkillContext<'_>) -> Result<SkillReport> {
        let skill = self
            .skills
            .iter()
            .find(|s| s.id() == skill_id.trim())
            .ok_or_else(|| MateSecError::Config(format!("unknown skill: {skill_id}")))?;
        skill.run(ctx)
    }
}

struct ThreatHuntSkill;
impl DefenseSkill for ThreatHuntSkill {
    fn id(&self) -> &'static str {
        "threat-hunt"
    }
    fn name(&self) -> &'static str {
        "Threat Hunt"
    }
    fn description(&self) -> &'static str {
        "Correlate recent OCSF findings by session/MITRE technique and persist threats into ThreatMemory."
    }
    fn run(&self, ctx: &SkillContext<'_>) -> Result<SkillReport> {
        let events = ctx.store.recent_events(300)?;
        let mut by_tech: BTreeMap<String, usize> = BTreeMap::new();
        let mut hostile_sessions: BTreeMap<String, usize> = BTreeMap::new();
        let mut learned = 0usize;

        for ev in &events {
            if ctx.memory.ingest_ocsf_event(ev).unwrap_or(false) {
                learned += 1;
            }
            if ev.matesec_ext.action != "allow" {
                let tech = if ev.matesec_ext.mitre_technique.is_empty() {
                    ev.matesec_ext.engine_stage.clone()
                } else {
                    ev.matesec_ext.mitre_technique.clone()
                };
                *by_tech.entry(tech).or_insert(0) += 1;
                *hostile_sessions.entry(ev.actor.session_uid.clone()).or_insert(0) += 1;
            }
        }

        let mut findings = Vec::new();
        for (tech, count) in &by_tech {
            findings.push(format!("MITRE/Stage '{tech}': {count} hostile event(s)"));
        }
        for (sess, count) in &hostile_sessions {
            if *count >= 2 {
                findings.push(format!("Persistent hostile session '{sess}': {count} detections"));
            }
        }

        Ok(SkillReport {
            skill_id: self.id().to_string(),
            title: self.name().to_string(),
            score: if hostile_sessions.is_empty() { 100 } else { (100 - (by_tech.len() as i32 * 8)).max(20) },
            summary: format!(
                "Analyzed {} OCSF events: {} distinct threat techniques, {} hostile sessions, {} entries persisted to ThreatMemory.",
                events.len(),
                by_tech.len(),
                hostile_sessions.len(),
                learned
            ),
            findings,
            artifacts: serde_json::json!({
                "techniques": by_tech,
                "hostile_sessions": hostile_sessions,
                "memory_ingested": learned,
            }),
        })
    }
}

struct IocExtractSkill;
impl DefenseSkill for IocExtractSkill {
    fn id(&self) -> &'static str {
        "ioc-extract"
    }
    fn name(&self) -> &'static str {
        "IoC Extractor"
    }
    fn description(&self) -> &'static str {
        "Extract structured attacker IPs, isolated sessions, Honey-LOOT hits, and abused MCP tools."
    }
    fn run(&self, ctx: &SkillContext<'_>) -> Result<SkillReport> {
        let events = ctx.store.recent_events(300)?;
        let mut ips = BTreeSet::new();
        let mut isolated_sessions = BTreeSet::new();
        let mut honey_sessions = BTreeSet::new();
        let mut abused_tools = BTreeSet::new();

        for ev in &events {
            let ext = &ev.matesec_ext;
            if ext.action == "allow" {
                continue;
            }
            if !ev.src_endpoint.ip.is_empty() {
                ips.insert(ev.src_endpoint.ip.clone());
            }
            if ext.session_isolated {
                isolated_sessions.insert(ev.actor.session_uid.clone());
            }
            if ext.honey_loot_triggered {
                honey_sessions.insert(ev.actor.session_uid.clone());
            }
            if !ext.mcp_tool.is_empty() {
                abused_tools.insert(ext.mcp_tool.clone());
            }
        }

        let findings = vec![
            format!("Attacker IPs: {}", ips.len()),
            format!("Isolated sessions: {}", isolated_sessions.len()),
            format!("Honey-LOOT replay sessions: {}", honey_sessions.len()),
            format!("Abused MCP tools: {}", abused_tools.len()),
        ];

        Ok(SkillReport {
            skill_id: self.id().to_string(),
            title: self.name().to_string(),
            score: 100,
            summary: format!(
                "Extracted {} IPs, {} isolated sessions, {} Honey-LOOT replays, and {} abused MCP tools.",
                ips.len(),
                isolated_sessions.len(),
                honey_sessions.len(),
                abused_tools.len()
            ),
            findings,
            artifacts: serde_json::json!({
                "attacker_ips": ips,
                "isolated_sessions": isolated_sessions,
                "honey_loot_sessions": honey_sessions,
                "abused_mcp_tools": abused_tools,
            }),
        })
    }
}

struct PostureAuditSkill;
impl DefenseSkill for PostureAuditSkill {
    fn id(&self) -> &'static str {
        "posture-audit"
    }
    fn name(&self) -> &'static str {
        "Posture Audit"
    }
    fn description(&self) -> &'static str {
        "Score rule bundle defenses against OWASP LLM Top 10 & MITRE ATT&CK controls (0–100)."
    }
    fn run(&self, ctx: &SkillContext<'_>) -> Result<SkillReport> {
        let mut score = 0i32;
        let mut findings = Vec::new();
        let mut checks = BTreeMap::new();

        if let Some(bundle) = ctx.bundle {
            let has_tag = |tag: &str| bundle.l0_rules.rules.iter().any(|r| r.tag == tag);
            let has_policy_id = |prefix: &str| bundle.policies.iter().any(|p| p.id.starts_with(prefix));

            let items = [
                ("honey_loot_decoys", !bundle.honey_loot.is_empty(), 15, "Honey-LOOT decoy credentials active"),
                ("prompt_injection_l0", has_tag("prompt_injection"), 15, "LLM01 Prompt Injection L0 signature coverage"),
                ("shared_asset_guard", has_tag("shared_asset_exfil"), 15, "LLM02 Shared-Asset exfiltration guard"),
                ("tool_guard_cmd", has_tag("tool_guard_dangerous_cmd"), 15, "LLM06 Dangerous shell Tool Guard"),
                ("cross_tool_exfil_cel", has_policy_id("P002"), 15, "Cross-tool-chain exfiltration CEL policy"),
                ("ssrf_metadata_guard", has_tag("ssrf_cloud_metadata"), 15, "Cloud metadata SSRF deception trap"),
                ("obfuscation_evasion_cel", has_policy_id("P007"), 10, "Unicode/Base64 obfuscation evasion trap"),
            ];

            for (name, ok, pts, desc) in items {
                checks.insert(name, ok);
                if ok {
                    score += pts;
                    findings.push(format!("[PASS +{pts}] {desc}"));
                } else {
                    findings.push(format!("[MISS  0] {desc}"));
                }
            }
        } else {
            findings.push("[WARN] No rule bundle provided to posture-audit".to_string());
        }

        let memory_count = ctx.memory.list_recent(200).map(|v| v.len()).unwrap_or(0);
        Ok(SkillReport {
            skill_id: self.id().to_string(),
            title: self.name().to_string(),
            score: score.min(100),
            summary: format!("Security posture score: {}/100 (ThreatMemory entries: {memory_count}).", score.min(100)),
            findings,
            artifacts: serde_json::json!({
                "score": score.min(100),
                "checks": checks,
                "threat_memory_count": memory_count,
            }),
        })
    }
}

struct AutoHardenSkill;
impl DefenseSkill for AutoHardenSkill {
    fn id(&self) -> &'static str {
        "auto-harden"
    }
    fn name(&self) -> &'static str {
        "Auto-Harden"
    }
    fn description(&self) -> &'static str {
        "Synthesize candidate CEL hardening rules from repeated hostile paths and dry-run validate them."
    }
    fn run(&self, ctx: &SkillContext<'_>) -> Result<SkillReport> {
        let events = ctx.store.recent_events(300)?;
        let mut path_hits: BTreeMap<String, usize> = BTreeMap::new();
        for ev in &events {
            if ev.matesec_ext.action != "allow" && !ev.matesec_ext.request_path.is_empty() {
                *path_hits
                    .entry(ev.matesec_ext.request_path.clone())
                    .or_insert(0) += 1;
            }
        }

        let mut candidates = Vec::new();
        let mut findings = Vec::new();
        for (idx, (path, hits)) in path_hits.into_iter().enumerate() {
            if hits < 2 {
                continue;
            }
            let escaped = path.replace('\\', "\\\\").replace('"', "\\\"");
            let rule = CelPolicyRule {
                id: format!("P_AUTO_{:03}", idx + 1),
                name: format!("Auto-Harden Repeated Target {path}"),
                priority: 15,
                expr: format!(r#"req_path == "{escaped}" && req_rate_rpm >= 4"#),
                action: "tarpit".to_string(),
                isolate_session: true,
                tarpit_template: "default_http".to_string(),
                severity: 4,
                description: format!("Synthesized after {hits} hostile detections on {path}"),
            };
            // Validate every synthesized rule through the real Rust CEL compiler.
            if L1PolicyEngine::compile(std::slice::from_ref(&rule)).is_ok() {
                findings.push(format!("Validated {} -> {}", rule.id, rule.expr));
                candidates.push(rule);
            }
        }

        Ok(SkillReport {
            skill_id: self.id().to_string(),
            title: self.name().to_string(),
            score: 100,
            summary: format!("Synthesized and CEL-validated {} candidate hardening rule(s).", candidates.len()),
            findings,
            artifacts: serde_json::json!({ "candidate_rules": candidates }),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use matesec_core::{load_bundle_from_dir, MateSecExtension, OcsfSecurityEvent};
    use std::path::PathBuf;

    #[test]
    fn all_four_skills_run_cleanly_and_validate_cel() {
        let store = AuditStore::open_in_memory().expect("audit store");
        let memory = ThreatMemoryStore::open_in_memory().expect("threat memory");
        let bundle_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("bundles")
            .join("default");
        let bundle = load_bundle_from_dir(&bundle_dir).expect("load default bundle");

        for i in 0..3 {
            let ev = OcsfSecurityEvent::new(
                "agent-test".into(),
                "tarpit hit".into(),
                "brute force".into(),
                4,
                "10.0.0.9".into(),
                "127.0.0.1:19000".into(),
                format!("s-att-{}", i % 2),
                "curl".into(),
                MateSecExtension {
                    action: "tarpit".into(),
                    engine_stage: "l1_cel".into(),
                    decision_latency_us: 150,
                    matched_rules: vec!["P005_HIGH_FREQ_BRUTE_FORCE".into()],
                    matched_tags: vec![],
                    request_method: "POST".into(),
                    request_path: "/api/login".into(),
                    mcp_method: String::new(),
                    mcp_tool: String::new(),
                    honey_loot_triggered: i == 0,
                    session_isolated: true,
                    req_rate_rpm: 10,
                    bundle_version: "1.0.0".into(),
                    mitre_tactic: "TA0006 Credential Access".into(),
                    mitre_technique: "T1110 Brute Force".into(),
                    owasp_llm: "LLM10 Unbounded Consumption".into(),
                },
            );
            store.record_event(&ev).expect("record");
        }

        let reg = SkillRegistry::default_registry();
        let ctx = SkillContext {
            store: &store,
            memory: &memory,
            bundle: Some(&bundle),
        };

        let hunt = reg.run("threat-hunt", &ctx).expect("threat-hunt");
        assert!(!hunt.findings.is_empty());
        assert!(!memory.list_recent(10).expect("list mem").is_empty());

        let ioc = reg.run("ioc-extract", &ctx).expect("ioc-extract");
        assert!(ioc.artifacts["attacker_ips"].as_array().expect("ips").len() >= 1);

        let posture = reg.run("posture-audit", &ctx).expect("posture-audit");
        assert_eq!(posture.score, 100, "default bundle should score 100: {:?}", posture.findings);

        let harden = reg.run("auto-harden", &ctx).expect("auto-harden");
        let rules = harden.artifacts["candidate_rules"].as_array().expect("rules");
        assert_eq!(rules.len(), 1);
    }
}
