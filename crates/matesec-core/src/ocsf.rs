//! Open Cybersecurity Schema Framework (OCSF) Detection Finding event schema.
//!
//! Aligns with `proto/matesec/v1/event.proto` so events emitted by the Rust data
//! plane flow unchanged through SQLite WAL storage, local IPC, Go Hub gRPC
//! ingestion, and external SIEM/Syslog connectors.

use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// OCSF `finding_info` object identifying the detection rule/finding.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OcsfFindingInfo {
    /// Unique finding event identifier (UUID v4).
    pub uid: String,
    /// Short human-readable title of the decision.
    pub title: String,
    /// Detailed context about why the decision was taken.
    pub desc: String,
    /// Analytics / engine stages / rule IDs that fired.
    pub analytic_names: Vec<String>,
}

/// OCSF network endpoint description (`src_endpoint` / `dst_endpoint`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OcsfEndpoint {
    pub ip: String,
    pub port: i32,
    pub domain: String,
}

/// OCSF actor attribution capturing session and client metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OcsfActor {
    pub session_uid: String,
    pub user_agent: String,
    pub process_name: String,
}

/// MateSec-specific active-defense telemetry attached to every OCSF event.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MateSecExtension {
    /// Final enforcement action: `allow`, `warn`, `block`, or `tarpit`.
    pub action: String,
    /// Pipeline stage where the decision terminated (`panic`, `l0_fast`, `l1_cel`, ...).
    pub engine_stage: String,
    /// End-to-end decision pipeline latency in microseconds (target: `< 2000 µs`).
    pub decision_latency_us: u64,
    /// Rule IDs that matched during evaluation.
    pub matched_rules: Vec<String>,
    /// L0 tags (e.g. `prompt_injection`, `shared_asset_exfil`).
    pub matched_tags: Vec<String>,
    /// HTTP request method (`GET`, `POST`, ...).
    pub request_method: String,
    /// HTTP request path (without sensitive query secrets if redacted upstream).
    pub request_path: String,
    /// Parsed MCP JSON-RPC method (e.g. `tools/call`), if applicable.
    pub mcp_method: String,
    /// Parsed MCP tool name (e.g. `read_file`, `bash`, `http_post`), if applicable.
    pub mcp_tool: String,
    /// True if a planted Honey-LOOT decoy token was detected in the request.
    pub honey_loot_triggered: bool,
    /// True if this event placed or matched the session in micro-isolation.
    pub session_isolated: bool,
    /// Observed sliding-window request rate (requests per minute).
    pub req_rate_rpm: u64,
    /// Active rule bundle version that produced this decision.
    pub bundle_version: String,
    /// Mapped MITRE ATT&CK tactic (e.g. `TA0010 Exfiltration`).
    #[serde(default)]
    pub mitre_tactic: String,
    /// Mapped MITRE ATT&CK technique (e.g. `T1041 Exfiltration Over C2`).
    #[serde(default)]
    pub mitre_technique: String,
    /// Mapped OWASP LLM Top 10 risk (e.g. `LLM01 Prompt Injection`).
    #[serde(default)]
    pub owasp_llm: String,
}

/// Top-level OCSF Detection Finding event (`class_uid = 2004`, `category_uid = 2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OcsfSecurityEvent {
    /// OCSF Class UID: 2004 (Detection Finding).
    pub class_uid: i32,
    /// OCSF Category UID: 2 (Findings).
    pub category_uid: i32,
    /// Activity ID: 1=Create, 2=Update, 3=Close.
    pub activity_id: i32,
    /// Severity ID: 1=Informational, 2=Low, 3=Medium, 4=High, 5=Critical.
    pub severity_id: i32,
    /// Disposition ID: 1=Allowed, 2=Blocked, 4=Quarantined/Tarpitted, 15=Detected/Warned.
    pub disposition_id: i32,
    /// Event timestamp in Unix epoch milliseconds.
    pub time_ms: i64,
    /// Originating MateSec agent identifier.
    pub agent_id: String,
    pub finding_info: OcsfFindingInfo,
    pub src_endpoint: OcsfEndpoint,
    pub dst_endpoint: OcsfEndpoint,
    pub actor: OcsfActor,
    pub matesec_ext: MateSecExtension,
}

impl OcsfSecurityEvent {
    /// Map MateSec action string to OCSF `disposition_id`.
    pub fn disposition_for_action(action: &str) -> i32 {
        match action {
            "allow" => 1,
            "block" => 2,
            "tarpit" => 4,
            "warn" => 15,
            _ => 0,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new(
        agent_id: String,
        title: String,
        desc: String,
        severity_id: i32,
        src_ip: String,
        dst_domain: String,
        session_id: String,
        user_agent: String,
        ext: MateSecExtension,
    ) -> Self {
        let disposition_id = Self::disposition_for_action(&ext.action);
        let analytic_names = if ext.matched_rules.is_empty() {
            vec![ext.engine_stage.clone()]
        } else {
            ext.matched_rules.clone()
        };
        Self {
            class_uid: 2004,
            category_uid: 2,
            activity_id: 1,
            severity_id,
            disposition_id,
            time_ms: Utc::now().timestamp_millis(),
            agent_id,
            finding_info: OcsfFindingInfo {
                uid: Uuid::new_v4().to_string(),
                title,
                desc,
                analytic_names,
            },
            src_endpoint: OcsfEndpoint {
                ip: src_ip,
                port: 0,
                domain: String::new(),
            },
            dst_endpoint: OcsfEndpoint {
                ip: String::new(),
                port: 0,
                domain: dst_domain,
            },
            actor: OcsfActor {
                session_uid: session_id,
                user_agent,
                process_name: "matesec-proxy".to_string(),
            },
            matesec_ext: ext,
        }
    }
}
