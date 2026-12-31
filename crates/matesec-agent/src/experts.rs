//! Built-in security expert catalog & persistent SQLite WAL ExpertStore
//! (benchmarked from Octop's Experts Library & composer).

use chrono::Utc;
use matesec_core::{MateSecError, Result};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::{Arc, Mutex};

fn default_true() -> bool {
    true
}

fn default_avatar_color() -> String {
    "#2563eb".to_string()
}

fn default_model_profile() -> String {
    "slot:primary".to_string()
}

fn default_reasoning_effort() -> String {
    "medium".to_string()
}

/// Pre-configured autonomous security expert persona binding defense posture, model profile,
/// harness overrides, and executable skills.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityExpert {
    pub id: String,
    pub name: String,
    pub role: String,
    /// Recommended proxy defense mode (`active` | `monitor`).
    pub defense_mode: String,
    /// Recommended HITL/session approval posture (`smart` | `strict` | `deception`).
    pub hitl_policy: String,
    pub dlp_enabled: bool,
    pub description: String,
    pub enabled_skills: Vec<String>,
    #[serde(default)]
    pub builtin: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_avatar_color")]
    pub avatar_color: String,
    #[serde(default)]
    pub system_prompt: String,
    #[serde(default = "default_model_profile")]
    pub model_profile: String,
    #[serde(default = "default_reasoning_effort")]
    pub reasoning_effort: String,
    #[serde(default)]
    pub temperature: Option<f32>,
    #[serde(default)]
    pub max_iters: Option<u32>,
    #[serde(default)]
    pub tool_call_run_limit: Option<u32>,
    #[serde(default)]
    pub allowed_tools: Vec<String>,
    #[serde(default)]
    pub mcp_servers: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub updated_at_ms: i64,
}

/// Return all built-in MateSec security experts.
pub fn builtin_experts() -> Vec<SecurityExpert> {
    let now_ms = Utc::now().timestamp_millis();
    vec![
        SecurityExpert {
            id: "sentinel-zero-trust".to_string(),
            name: "Sentinel Zero-Trust".to_string(),
            role: "Zero-Trust AI Gateway Guardian".to_string(),
            defense_mode: "active".to_string(),
            hitl_policy: "strict".to_string(),
            dlp_enabled: true,
            description: "Balanced active defense for enterprise AI Agents and MCP gateways with egress DLP redaction, MITRE tagging, and session micro-isolation.".to_string(),
            enabled_skills: vec![
                "threat-hunt".to_string(),
                "ioc-extract".to_string(),
                "posture-audit".to_string(),
                "auto-harden".to_string(),
            ],
            builtin: true,
            enabled: true,
            avatar_color: "#2563eb".to_string(),
            system_prompt: "You are Sentinel Zero-Trust, an autonomous security guardian protecting HTTP, SSE, WebSocket, and MCP gateways. Prioritize least-privilege enforcement, DLP redaction, MITRE/OWASP attribution, and verifiable remediation playbooks.".to_string(),
            model_profile: "slot:primary".to_string(),
            reasoning_effort: "high".to_string(),
            temperature: Some(0.1),
            max_iters: Some(32),
            tool_call_run_limit: Some(30),
            allowed_tools: vec![
                "read_file".to_string(),
                "search".to_string(),
                "threat_hunt".to_string(),
                "isolate_session".to_string(),
                "policy_diff".to_string(),
            ],
            mcp_servers: vec!["matesec-gateway".to_string()],
            tags: vec!["zero-trust".to_string(), "mcp".to_string(), "dlp".to_string()],
            updated_at_ms: now_ms,
        },
        SecurityExpert {
            id: "deception-hunter".to_string(),
            name: "Deception Hunter".to_string(),
            role: "Active Counter-Intelligence & Honeypot Operator".to_string(),
            defense_mode: "active".to_string(),
            hitl_policy: "deception".to_string(),
            dlp_enabled: true,
            description: "Maximizes AI Tarpit trapping, Honey-LOOT canary planting, and lateral replay attribution against persistent adversaries.".to_string(),
            enabled_skills: vec!["threat-hunt".to_string(), "ioc-extract".to_string()],
            builtin: true,
            enabled: true,
            avatar_color: "#d97706".to_string(),
            system_prompt: "You are Deception Hunter. Divert suspicious automated probing and credential replay attempts into low-risk Tarpit decoys, plant Honey-LOOT canaries, and extract high-confidence IoCs without alerting the attacker.".to_string(),
            model_profile: "slot:primary".to_string(),
            reasoning_effort: "medium".to_string(),
            temperature: Some(0.3),
            max_iters: Some(24),
            tool_call_run_limit: Some(40),
            allowed_tools: vec![
                "read_file".to_string(),
                "threat_hunt".to_string(),
                "ioc_extract".to_string(),
                "tarpit_inspect".to_string(),
            ],
            mcp_servers: vec!["matesec-gateway".to_string()],
            tags: vec!["deception".to_string(), "tarpit".to_string(), "honeyloot".to_string()],
            updated_at_ms: now_ms,
        },
        SecurityExpert {
            id: "intranet-waf".to_string(),
            name: "Intranet WAF".to_string(),
            role: "Offline Low-Latency Intranet Reverse-Proxy Guard".to_string(),
            defense_mode: "active".to_string(),
            hitl_policy: "smart".to_string(),
            dlp_enabled: true,
            description: "Ultra-low-latency L0/L1 protection for air-gapped intranet HTTP/SSE/WebSocket services without GPU requirements.".to_string(),
            enabled_skills: vec!["posture-audit".to_string(), "auto-harden".to_string()],
            builtin: true,
            enabled: true,
            avatar_color: "#059669".to_string(),
            system_prompt: "You are Intranet WAF. Operate strictly offline using deterministic L0/L1 checks, de-obfuscation, and fast-path heuristics to keep gateway decision latency well under 2ms.".to_string(),
            model_profile: "slot:fast".to_string(),
            reasoning_effort: "low".to_string(),
            temperature: Some(0.0),
            max_iters: Some(16),
            tool_call_run_limit: Some(20),
            allowed_tools: vec![
                "read_file".to_string(),
                "posture_audit".to_string(),
                "auto_harden".to_string(),
            ],
            mcp_servers: vec![],
            tags: vec!["offline".to_string(), "waf".to_string(), "low-latency".to_string()],
            updated_at_ms: now_ms,
        },
        SecurityExpert {
            id: "redteam-auditor".to_string(),
            name: "Red-Team Auditor".to_string(),
            role: "Observe-Only Security Posture & Rule Synthesizer".to_string(),
            defense_mode: "monitor".to_string(),
            hitl_policy: "smart".to_string(),
            dlp_enabled: false,
            description: "Observes live traffic without disrupting production, continuously scoring OWASP LLM coverage and synthesizing validated CEL hardening rules.".to_string(),
            enabled_skills: vec![
                "posture-audit".to_string(),
                "auto-harden".to_string(),
                "threat-hunt".to_string(),
            ],
            builtin: true,
            enabled: true,
            avatar_color: "#7c3aed".to_string(),
            system_prompt: "You are Red-Team Auditor. Never interrupt live production traffic. Continuously analyze OWASP LLM / MITRE ATT&CK blind spots and propose CEL-validated hardening rules for human sign-off.".to_string(),
            model_profile: "slot:primary".to_string(),
            reasoning_effort: "high".to_string(),
            temperature: Some(0.2),
            max_iters: Some(40),
            tool_call_run_limit: Some(40),
            allowed_tools: vec![
                "read_file".to_string(),
                "search".to_string(),
                "posture_audit".to_string(),
                "auto_harden".to_string(),
                "threat_hunt".to_string(),
            ],
            mcp_servers: vec!["matesec-gateway".to_string()],
            tags: vec!["red-team".to_string(), "owasp-llm".to_string(), "audit".to_string()],
            updated_at_ms: now_ms,
        },
    ]
}

/// Look up a built-in expert by ID.
pub fn find_expert(id: &str) -> Option<SecurityExpert> {
    let target = id.trim();
    builtin_experts().into_iter().find(|e| e.id == target)
}

/// Persistent SQLite WAL store for built-in and custom security experts.
#[derive(Clone)]
pub struct ExpertStore {
    conn: Arc<Mutex<Connection>>,
}

impl ExpertStore {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path)
            .map_err(|e| MateSecError::Storage(format!("failed opening experts db: {e}")))?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()
            .map_err(|e| MateSecError::Storage(format!("failed opening experts memory db: {e}")))?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS agent_experts (
                 id TEXT PRIMARY KEY,
                 builtin INTEGER NOT NULL DEFAULT 0,
                 enabled INTEGER NOT NULL DEFAULT 1,
                 payload_json TEXT NOT NULL,
                 updated_at_ms INTEGER NOT NULL
             );",
        )
        .map_err(|e| MateSecError::Storage(format!("agent_experts schema failed: {e}")))?;

        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        for exp in builtin_experts() {
            if store.get(&exp.id)?.is_none() {
                store.upsert(&exp)?;
            }
        }
        Ok(store)
    }

    fn lock_conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn list(&self) -> Result<Vec<SecurityExpert>> {
        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare("SELECT payload_json FROM agent_experts ORDER BY builtin DESC, id ASC")
            .map_err(|e| MateSecError::Storage(format!("failed listing experts: {e}")))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|e| MateSecError::Storage(format!("failed mapping experts: {e}")))?;
        let mut out = Vec::new();
        for raw in rows.flatten() {
            if let Ok(exp) = serde_json::from_str::<SecurityExpert>(&raw) {
                out.push(exp);
            }
        }
        Ok(out)
    }

    pub fn get(&self, id: &str) -> Result<Option<SecurityExpert>> {
        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare("SELECT payload_json FROM agent_experts WHERE id = ?1")
            .map_err(|e| MateSecError::Storage(format!("failed preparing expert get: {e}")))?;
        let mut rows = stmt
            .query(params![id.trim()])
            .map_err(|e| MateSecError::Storage(format!("failed querying expert: {e}")))?;
        if let Some(row) = rows
            .next()
            .map_err(|e| MateSecError::Storage(format!("failed reading expert row: {e}")))?
        {
            let raw: String = row
                .get(0)
                .map_err(|e| MateSecError::Storage(format!("invalid expert row: {e}")))?;
            let exp = serde_json::from_str::<SecurityExpert>(&raw)
                .map_err(|e| MateSecError::Storage(format!("invalid expert json: {e}")))?;
            Ok(Some(exp))
        } else {
            Ok(None)
        }
    }

    pub fn upsert(&self, incoming: &SecurityExpert) -> Result<SecurityExpert> {
        let id = incoming.id.trim();
        if id.is_empty() {
            return Err(MateSecError::Config("expert id cannot be empty".to_string()));
        }
        let mut exp = incoming.clone();
        exp.id = id.to_string();
        exp.updated_at_ms = Utc::now().timestamp_millis();
        if let Some(existing) = self.get(id)? {
            // Preserve built-in protection flag on updates.
            exp.builtin = existing.builtin;
        }
        let json = serde_json::to_string(&exp)
            .map_err(|e| MateSecError::Storage(format!("failed serializing expert: {e}")))?;
        let conn = self.lock_conn();
        conn.execute(
            "INSERT INTO agent_experts (id, builtin, enabled, payload_json, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET
               enabled = excluded.enabled,
               payload_json = excluded.payload_json,
               updated_at_ms = excluded.updated_at_ms",
            params![
                exp.id,
                if exp.builtin { 1i64 } else { 0i64 },
                if exp.enabled { 1i64 } else { 0i64 },
                json,
                exp.updated_at_ms
            ],
        )
        .map_err(|e| MateSecError::Storage(format!("failed saving expert: {e}")))?;
        Ok(exp)
    }

    pub fn clone_expert(&self, source_id: &str, new_id: &str, new_name: &str) -> Result<SecurityExpert> {
        let source = self
            .get(source_id)?
            .ok_or_else(|| MateSecError::Config(format!("expert '{source_id}' not found")))?;
        let clean_id = new_id.trim();
        if clean_id.is_empty() {
            return Err(MateSecError::Config("new expert id cannot be empty".to_string()));
        }
        let mut cloned = source;
        cloned.id = clean_id.to_string();
        cloned.name = if new_name.trim().is_empty() {
            format!("{} (Copy)", cloned.name)
        } else {
            new_name.trim().to_string()
        };
        cloned.builtin = false;
        cloned.enabled = true;
        self.upsert(&cloned)
    }

    pub fn set_enabled(&self, id: &str, enabled: bool) -> Result<SecurityExpert> {
        let mut exp = self
            .get(id)?
            .ok_or_else(|| MateSecError::Config(format!("expert '{id}' not found")))?;
        exp.enabled = enabled;
        self.upsert(&exp)
    }

    pub fn bind_model(
        &self,
        id: &str,
        model_profile: &str,
        reasoning_effort: &str,
    ) -> Result<SecurityExpert> {
        let mut exp = self
            .get(id)?
            .ok_or_else(|| MateSecError::Config(format!("expert '{id}' not found")))?;
        if !model_profile.trim().is_empty() {
            exp.model_profile = model_profile.trim().to_string();
        }
        if !reasoning_effort.trim().is_empty() {
            exp.reasoning_effort = reasoning_effort.trim().to_string();
        }
        self.upsert(&exp)
    }

    pub fn delete(&self, id: &str) -> Result<bool> {
        if let Some(exp) = self.get(id)? {
            if exp.builtin {
                return Err(MateSecError::Config(format!(
                    "cannot delete built-in expert '{id}'"
                )));
            }
        }
        let conn = self.lock_conn();
        let affected = conn
            .execute("DELETE FROM agent_experts WHERE id = ?1", params![id.trim()])
            .map_err(|e| MateSecError::Storage(format!("failed deleting expert: {e}")))?;
        Ok(affected > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expert_store_seeds_clones_binds_and_protects_builtins() {
        let store = ExpertStore::open_in_memory().expect("open expert store");
        let list = store.list().expect("list experts");
        assert_eq!(list.len(), 4);

        let err = store.delete("sentinel-zero-trust").unwrap_err();
        assert!(err.to_string().contains("built-in"));

        let cloned = store
            .clone_expert("deception-hunter", "custom-honey-ops", "Honey Ops Lab")
            .expect("clone expert");
        assert!(!cloned.builtin);
        assert_eq!(cloned.name, "Honey Ops Lab");

        let bound = store
            .bind_model("custom-honey-ops", "ollama/qwen2.5:14b", "high")
            .expect("bind model");
        assert_eq!(bound.model_profile, "ollama/qwen2.5:14b");
        assert_eq!(bound.reasoning_effort, "high");

        let disabled = store
            .set_enabled("custom-honey-ops", false)
            .expect("disable expert");
        assert!(!disabled.enabled);

        assert!(store.delete("custom-honey-ops").expect("delete custom"));
    }
}
