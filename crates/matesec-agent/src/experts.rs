//! Built-in security expert catalog (benchmarked from Octop's Experts Library).

use serde::{Deserialize, Serialize};

/// Pre-configured autonomous security expert persona binding defense posture and skills.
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
}

/// Return all built-in MateSec security experts.
pub fn builtin_experts() -> Vec<SecurityExpert> {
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
        },
    ]
}

/// Look up a built-in expert by ID.
pub fn find_expert(id: &str) -> Option<SecurityExpert> {
    let target = id.trim();
    builtin_experts().into_iter().find(|e| e.id == target)
}
