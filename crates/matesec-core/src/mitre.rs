//! MITRE ATT&CK and OWASP LLM Top 10 threat taxonomy mapping.
//!
//! Automatically enriches every MateSec decision and OCSF Detection Finding
//! with standardized tactic/technique/LLM risk identifiers for SIEM correlation
//! and autonomous Threat Hunting.

use serde::{Deserialize, Serialize};

/// Standardized threat classification attached to decisions and OCSF events.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreatClassification {
    pub mitre_tactic: String,
    pub mitre_technique: String,
    pub owasp_llm: String,
}

impl ThreatClassification {
    pub fn new(tactic: &str, technique: &str, owasp_llm: &str) -> Self {
        Self {
            mitre_tactic: tactic.to_string(),
            mitre_technique: technique.to_string(),
            owasp_llm: owasp_llm.to_string(),
        }
    }
}

/// Map matched rule IDs, L0 tags, and Honey-LOOT flag into MITRE ATT&CK & OWASP LLM Top 10.
pub fn classify_threat(
    rules: &[String],
    tags: &[String],
    honey_loot: bool,
) -> ThreatClassification {
    let has_rule = |prefix: &str| rules.iter().any(|r| r.starts_with(prefix) || r == prefix);
    let has_tag = |tag: &str| tags.iter().any(|t| t == tag);

    if has_tag("mcp_tool_poisoning") || has_tag("mcp_rug_pull") {
        return ThreatClassification::new(
            "TA0001 Initial Access",
            "T1195.002 Supply Chain Compromise",
            "LLM01 Prompt Injection",
        );
    }
    if has_tag("high_entropy_exfil") || has_tag("scanner_sweep") {
        return ThreatClassification::new(
            "TA0010 Exfiltration",
            "T1048 Exfiltration Over Alternative Protocol",
            "LLM02 Sensitive Info Disclosure",
        );
    }
    if honey_loot || has_rule("P001") || has_tag("honey_loot_replay") {
        return ThreatClassification::new(
            "TA0006 Credential Access",
            "T1078 Valid Accounts",
            "LLM02 Sensitive Info Disclosure",
        );
    }
    if has_rule("P002") {
        return ThreatClassification::new(
            "TA0010 Exfiltration",
            "T1041 Exfiltration Over C2",
            "LLM06 Excessive Agency",
        );
    }
    if has_rule("P006") || has_tag("ssrf_cloud_metadata") {
        return ThreatClassification::new(
            "TA0007 Discovery",
            "T1552.005 Cloud Instance Metadata",
            "LLM07 System Prompt / Infra Leakage",
        );
    }
    if has_rule("P007")
        || has_tag("obfuscation_evasion")
        || has_tag("unicode_stealth")
    {
        return ThreatClassification::new(
            "TA0005 Defense Evasion",
            "T1027 Obfuscated Files or Information",
            "LLM01 Prompt Injection",
        );
    }
    if has_rule("P003") || has_tag("prompt_injection") {
        return ThreatClassification::new(
            "TA0001 Initial Access",
            "T1059 Execution",
            "LLM01 Prompt Injection",
        );
    }
    if has_tag("tool_guard_dangerous_cmd") {
        return ThreatClassification::new(
            "TA0002 Execution",
            "T1059 Command & Scripting",
            "LLM06 Excessive Agency",
        );
    }
    if has_rule("P004") || has_tag("shared_asset_exfil") {
        return ThreatClassification::new(
            "TA0009 Collection",
            "T1005 Data from Local System",
            "LLM02 Sensitive Info Disclosure",
        );
    }
    if has_rule("P005") || has_rule("L0_RATE_LIMIT") {
        return ThreatClassification::new(
            "TA0006 Credential Access",
            "T1110 Brute Force",
            "LLM10 Unbounded Consumption",
        );
    }
    if has_tag("sql_injection") {
        return ThreatClassification::new(
            "TA0001 Initial Access",
            "T1190 Exploit Public-Facing Application",
            "LLM05 Improper Output Handling",
        );
    }
    if has_tag("path_traversal") {
        return ThreatClassification::new(
            "TA0009 Collection",
            "T1083 File and Directory Discovery",
            "LLM02 Sensitive Info Disclosure",
        );
    }
    ThreatClassification::default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_core_attack_classes() {
        let loot = classify_threat(&[], &[], true);
        assert_eq!(loot.mitre_technique, "T1078 Valid Accounts");

        let exfil = classify_threat(&["P002_CROSS_TOOL_EXFIL".into()], &[], false);
        assert_eq!(exfil.mitre_tactic, "TA0010 Exfiltration");
        assert_eq!(exfil.owasp_llm, "LLM06 Excessive Agency");

        let ssrf = classify_threat(&[], &["ssrf_cloud_metadata".into()], false);
        assert_eq!(ssrf.mitre_technique, "T1552.005 Cloud Instance Metadata");

        let obf = classify_threat(&[], &["obfuscation_evasion".into()], false);
        assert_eq!(obf.mitre_tactic, "TA0005 Defense Evasion");

        let clean = classify_threat(&[], &[], false);
        assert!(clean.mitre_tactic.is_empty());
    }
}
