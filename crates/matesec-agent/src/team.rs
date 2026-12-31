//! Multi-agent incident-response team coordinator (benchmarked from Octop's AgentTeams).
//!
//! Orchestrates all 4 specialist skills (`threat-hunt`, `ioc-extract`,
//! `posture-audit`, `auto-harden`) into a single unified [`IncidentPlaybookReport`]
//! with computed threat level, executive summary, prioritized actions, and
//! Markdown export.

use crate::skills::{SkillContext, SkillRegistry, SkillReport};
use chrono::Utc;
use matesec_core::{MateSecError, Result};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::{Arc, Mutex};

/// Configurable squad of collaborating security experts (benchmarked from Octop Teams).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecurityTeamProfile {
    pub id: String,
    pub name: String,
    pub description: String,
    pub lead_expert_id: String,
    pub member_expert_ids: Vec<String>,
    /// `sequential` | `parallel` | `supervisor`
    pub routing_strategy: String,
    #[serde(default)]
    pub builtin: bool,
    #[serde(default = "default_team_enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub updated_at_ms: i64,
}

fn default_team_enabled() -> bool {
    true
}

/// Built-in MateSec security expert squads.
pub fn builtin_teams() -> Vec<SecurityTeamProfile> {
    let now_ms = Utc::now().timestamp_millis();
    vec![
        SecurityTeamProfile {
            id: "zero-trust-soc-squad".to_string(),
            name: "Zero-Trust SOC Squad".to_string(),
            description: "Primary defense team pairing Zero-Trust enforcement, offline low-latency WAF, and continuous OWASP/CEL rule auditing.".to_string(),
            lead_expert_id: "sentinel-zero-trust".to_string(),
            member_expert_ids: vec![
                "sentinel-zero-trust".to_string(),
                "intranet-waf".to_string(),
                "redteam-auditor".to_string(),
            ],
            routing_strategy: "supervisor".to_string(),
            builtin: true,
            enabled: true,
            updated_at_ms: now_ms,
        },
        SecurityTeamProfile {
            id: "deception-redblue-squad".to_string(),
            name: "Deception Red/Blue Squad".to_string(),
            description: "Counter-intelligence team focused on Tarpit entrapment, Honey-LOOT replay tracking, and adversarial posture scoring.".to_string(),
            lead_expert_id: "deception-hunter".to_string(),
            member_expert_ids: vec![
                "deception-hunter".to_string(),
                "redteam-auditor".to_string(),
            ],
            routing_strategy: "sequential".to_string(),
            builtin: true,
            enabled: true,
            updated_at_ms: now_ms,
        },
    ]
}

/// Persistent SQLite WAL store for security expert squads.
#[derive(Clone)]
pub struct TeamStore {
    conn: Arc<Mutex<Connection>>,
}

impl TeamStore {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path)
            .map_err(|e| MateSecError::Storage(format!("failed opening teams db: {e}")))?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()
            .map_err(|e| MateSecError::Storage(format!("failed opening teams memory db: {e}")))?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS agent_teams (
                 id TEXT PRIMARY KEY,
                 builtin INTEGER NOT NULL DEFAULT 0,
                 enabled INTEGER NOT NULL DEFAULT 1,
                 payload_json TEXT NOT NULL,
                 updated_at_ms INTEGER NOT NULL
             );",
        )
        .map_err(|e| MateSecError::Storage(format!("agent_teams schema failed: {e}")))?;

        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        for team in builtin_teams() {
            if store.get(&team.id)?.is_none() {
                store.upsert(&team)?;
            }
        }
        Ok(store)
    }

    fn lock_conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn list(&self) -> Result<Vec<SecurityTeamProfile>> {
        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare("SELECT payload_json FROM agent_teams ORDER BY builtin DESC, id ASC")
            .map_err(|e| MateSecError::Storage(format!("failed listing teams: {e}")))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|e| MateSecError::Storage(format!("failed mapping teams: {e}")))?;
        let mut out = Vec::new();
        for raw in rows.flatten() {
            if let Ok(team) = serde_json::from_str::<SecurityTeamProfile>(&raw) {
                out.push(team);
            }
        }
        Ok(out)
    }

    pub fn get(&self, id: &str) -> Result<Option<SecurityTeamProfile>> {
        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare("SELECT payload_json FROM agent_teams WHERE id = ?1")
            .map_err(|e| MateSecError::Storage(format!("failed preparing team get: {e}")))?;
        let mut rows = stmt
            .query(params![id.trim()])
            .map_err(|e| MateSecError::Storage(format!("failed querying team: {e}")))?;
        if let Some(row) = rows
            .next()
            .map_err(|e| MateSecError::Storage(format!("failed reading team row: {e}")))?
        {
            let raw: String = row
                .get(0)
                .map_err(|e| MateSecError::Storage(format!("invalid team row: {e}")))?;
            let team = serde_json::from_str::<SecurityTeamProfile>(&raw)
                .map_err(|e| MateSecError::Storage(format!("invalid team json: {e}")))?;
            Ok(Some(team))
        } else {
            Ok(None)
        }
    }

    pub fn upsert(&self, incoming: &SecurityTeamProfile) -> Result<SecurityTeamProfile> {
        let id = incoming.id.trim();
        if id.is_empty() {
            return Err(MateSecError::Config("team id cannot be empty".to_string()));
        }
        let mut team = incoming.clone();
        team.id = id.to_string();
        team.updated_at_ms = Utc::now().timestamp_millis();
        if let Some(existing) = self.get(id)? {
            team.builtin = existing.builtin;
        }
        let json = serde_json::to_string(&team)
            .map_err(|e| MateSecError::Storage(format!("failed serializing team: {e}")))?;
        let conn = self.lock_conn();
        conn.execute(
            "INSERT INTO agent_teams (id, builtin, enabled, payload_json, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET
               enabled = excluded.enabled,
               payload_json = excluded.payload_json,
               updated_at_ms = excluded.updated_at_ms",
            params![
                team.id,
                if team.builtin { 1i64 } else { 0i64 },
                if team.enabled { 1i64 } else { 0i64 },
                json,
                team.updated_at_ms
            ],
        )
        .map_err(|e| MateSecError::Storage(format!("failed saving team: {e}")))?;
        Ok(team)
    }

    pub fn delete(&self, id: &str) -> Result<bool> {
        if let Some(team) = self.get(id)? {
            if team.builtin {
                return Err(MateSecError::Config(format!(
                    "cannot delete built-in team '{id}'"
                )));
            }
        }
        let conn = self.lock_conn();
        let affected = conn
            .execute("DELETE FROM agent_teams WHERE id = ?1", params![id.trim()])
            .map_err(|e| MateSecError::Storage(format!("failed deleting team: {e}")))?;
        Ok(affected > 0)
    }
}

/// Unified report produced by [`SecurityTeamCoordinator::run_incident_response_playbook`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncidentPlaybookReport {
    pub generated_at: String,
    /// `LOW` | `ELEVATED` | `HIGH` | `CRITICAL`
    pub threat_level: String,
    pub posture_score: i32,
    pub executive_summary: String,
    pub skill_reports: Vec<SkillReport>,
    pub recommended_actions: Vec<String>,
}

impl IncidentPlaybookReport {
    /// Render a crisp Markdown executive report suitable for SOC tickets or PRs.
    pub fn to_markdown(&self) -> String {
        let mut md = String::new();
        md.push_str("# MateSec Autonomous Incident-Response Playbook Report\n\n");
        md.push_str(&format!("- **Generated At**: `{}`\n", self.generated_at));
        md.push_str(&format!("- **Threat Level**: **{}**\n", self.threat_level));
        md.push_str(&format!("- **Posture Score**: `{}/100`\n\n", self.posture_score));
        md.push_str("## Executive Summary\n\n");
        md.push_str(&format!("{}\n\n", self.executive_summary));

        md.push_str("## Specialist Skill Findings\n\n");
        for rep in &self.skill_reports {
            md.push_str(&format!(
                "### {} (`{}`) — Score: {}/100\n\n{}\n\n",
                rep.title, rep.skill_id, rep.score, rep.summary
            ));
            for f in &rep.findings {
                md.push_str(&format!("- {f}\n"));
            }
            md.push('\n');
        }

        md.push_str("## Recommended Remediation Actions\n\n");
        for (i, act) in self.recommended_actions.iter().enumerate() {
            md.push_str(&format!("{}. {}\n", i + 1, act));
        }
        md
    }
}

/// Coordinator running a full multi-expert security incident response playbook.
pub struct SecurityTeamCoordinator;

impl SecurityTeamCoordinator {
    pub fn run_incident_response_playbook(
        ctx: &SkillContext<'_>,
    ) -> Result<IncidentPlaybookReport> {
        let registry = SkillRegistry::default_registry();
        let order = ["threat-hunt", "ioc-extract", "posture-audit", "auto-harden"];
        let mut reports = Vec::with_capacity(order.len());
        for skill_id in order {
            reports.push(registry.run(skill_id, ctx)?);
        }

        let posture_score = reports
            .iter()
            .find(|r| r.skill_id == "posture-audit")
            .map(|r| r.score)
            .unwrap_or(0);
        let honey_count = reports
            .iter()
            .find(|r| r.skill_id == "ioc-extract")
            .and_then(|r| r.artifacts.get("honey_loot_sessions"))
            .and_then(|v| v.as_array())
            .map(|a| a.len())
            .unwrap_or(0);
        let isolated_count = reports
            .iter()
            .find(|r| r.skill_id == "ioc-extract")
            .and_then(|r| r.artifacts.get("isolated_sessions"))
            .and_then(|v| v.as_array())
            .map(|a| a.len())
            .unwrap_or(0);
        let tech_count = reports
            .iter()
            .find(|r| r.skill_id == "threat-hunt")
            .and_then(|r| r.artifacts.get("techniques"))
            .and_then(|v| v.as_object())
            .map(|m| m.len())
            .unwrap_or(0);
        let candidate_count = reports
            .iter()
            .find(|r| r.skill_id == "auto-harden")
            .and_then(|r| r.artifacts.get("candidate_rules"))
            .and_then(|v| v.as_array())
            .map(|a| a.len())
            .unwrap_or(0);

        let threat_level = if honey_count > 0 {
            "CRITICAL"
        } else if isolated_count >= 2 || tech_count >= 3 {
            "HIGH"
        } else if tech_count >= 1 {
            "ELEVATED"
        } else {
            "LOW"
        }
        .to_string();

        let mut actions = Vec::new();
        if honey_count > 0 {
            actions.push(format!(
                "Rotate exposed internal credentials and investigate {honey_count} Honey-LOOT replay session(s) immediately."
            ));
        }
        if isolated_count > 0 {
            actions.push(format!(
                "Audit and keep {isolated_count} micro-isolated session(s) contained until root-cause review completes."
            ));
        }
        if candidate_count > 0 {
            actions.push(format!(
                "Review and hot-reload {candidate_count} CEL-validated candidate rule(s) generated by auto-harden."
            ));
        }
        if posture_score < 90 {
            actions.push(format!(
                "Close OWASP LLM / MITRE coverage gaps flagged by posture-audit (current score {posture_score}/100)."
            ));
        }
        if actions.is_empty() {
            actions.push("No active threats detected. Continue passive ThreatMemory patrol.".to_string());
        }

        let summary = format!(
            "Threat level {threat_level}: {tech_count} distinct MITRE techniques observed, {isolated_count} session(s) isolated, {honey_count} Honey-LOOT replay(s), posture score {posture_score}/100."
        );

        Ok(IncidentPlaybookReport {
            generated_at: Utc::now().to_rfc3339(),
            threat_level,
            posture_score,
            executive_summary: summary,
            skill_reports: reports,
            recommended_actions: actions,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::ThreatMemoryStore;
    use matesec_core::{load_bundle_from_dir, MateSecExtension, OcsfSecurityEvent};
    use matesec_storage::AuditStore;
    use std::path::PathBuf;

    #[test]
    fn coordinator_runs_all_specialists_and_exports_markdown() {
        let store = AuditStore::open_in_memory().expect("store");
        let memory = ThreatMemoryStore::open_in_memory().expect("mem");
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("bundles")
            .join("default");
        let bundle = load_bundle_from_dir(&dir).expect("bundle");

        let ev = OcsfSecurityEvent::new(
            "agent-t".into(),
            "Honey-LOOT replay".into(),
            "replay".into(),
            5,
            "10.0.0.8".into(),
            "127.0.0.1:19000".into(),
            "s-red".into(),
            "curl".into(),
            MateSecExtension {
                action: "tarpit".into(),
                engine_stage: "l1_cel".into(),
                decision_latency_us: 180,
                matched_rules: vec!["P001_HONEY_LOOT_REPLAY".into()],
                matched_tags: vec!["honey_loot_replay".into()],
                request_method: "GET".into(),
                request_path: "/api/data".into(),
                mcp_method: String::new(),
                mcp_tool: String::new(),
                honey_loot_triggered: true,
                session_isolated: true,
                req_rate_rpm: 2,
                bundle_version: "1.0.0".into(),
                mitre_tactic: "TA0006 Credential Access".into(),
                mitre_technique: "T1078 Valid Accounts".into(),
                owasp_llm: "LLM02 Sensitive Info Disclosure".into(),
            },
        );
        store.record_event(&ev).expect("record");

        let ctx = SkillContext {
            store: &store,
            memory: &memory,
            bundle: Some(&bundle),
        };
        let report = SecurityTeamCoordinator::run_incident_response_playbook(&ctx)
            .expect("playbook succeeds");
        assert_eq!(report.threat_level, "CRITICAL");
        assert_eq!(report.skill_reports.len(), 4);
        assert_eq!(report.posture_score, 100);
        let md = report.to_markdown();
        assert!(md.contains("MateSec Autonomous Incident-Response Playbook Report"));
        assert!(md.contains("CRITICAL"));
    }

    #[test]
    fn team_store_seeds_creates_and_protects_builtins() {
        let store = TeamStore::open_in_memory().expect("open team store");
        let list = store.list().expect("list teams");
        assert_eq!(list.len(), 2);

        let err = store.delete("zero-trust-soc-squad").unwrap_err();
        assert!(err.to_string().contains("built-in"));

        store
            .upsert(&SecurityTeamProfile {
                id: "custom-triage".to_string(),
                name: "Custom Triage".to_string(),
                description: "Rapid triage squad".to_string(),
                lead_expert_id: "intranet-waf".to_string(),
                member_expert_ids: vec!["intranet-waf".to_string()],
                routing_strategy: "parallel".to_string(),
                builtin: false,
                enabled: true,
                updated_at_ms: 0,
            })
            .expect("create team");
        assert_eq!(store.list().expect("list").len(), 3);
        assert!(store.delete("custom-triage").expect("delete custom"));
    }
}
