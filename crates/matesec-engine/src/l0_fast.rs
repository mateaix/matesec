//! L0 fast filter built on Aho-Corasick multi-pattern matching.
//!
//! Covers:
//! - Configurable rule signatures from `rules.yaml` (prompt injection, SQLi, path
//!   traversal, Octop-benchmarked tool-guard & shared-asset exfiltration).
//! - Honey-LOOT decoy credential replay detection.
//! - Secret-read taint hinting for cross-tool-chain exfiltration tracking.

use crate::normalize::normalize_for_inspection;
use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use matesec_core::{HoneyLootEntry, L0RuleSet, MateSecError, Result};
use std::collections::BTreeSet;

/// Secret-file path hints that taint a session for cross-tool-chain detection.
const SECRET_READ_HINTS: [&str; 9] = [
    ".env",
    "id_rsa",
    "id_ed25519",
    "credentials",
    "secret",
    "/etc/shadow",
    "soul.md",
    "agents.md",
    ".octop-auth",
];

#[derive(Debug, Clone)]
struct PatternMeta {
    rule_id: String,
    tag: String,
    severity: i32,
}

#[derive(Debug, Clone)]
struct HoneyMeta {
    id: String,
}

/// Result produced by L0 scanning for a single request.
#[derive(Debug, Clone, Default)]
pub struct L0Outcome {
    pub matched_tags: Vec<String>,
    pub matched_rule_ids: Vec<String>,
    pub max_severity: i32,
    pub honey_loot_hit: bool,
    pub honey_loot_ids: Vec<String>,
    pub read_secret_detected: bool,
}

/// Immutable compiled L0 fast filter stored inside `ArcSwap`.
pub struct L0FastFilter {
    sig_ac: Option<AhoCorasick>,
    sig_meta: Vec<PatternMeta>,
    honey_ac: Option<AhoCorasick>,
    honey_meta: Vec<HoneyMeta>,
    secret_ac: Option<AhoCorasick>,
    pub window_secs: u64,
    pub tarpit_rpm: u64,
    pub block_rpm: u64,
}

impl L0FastFilter {
    pub fn compile(rule_set: &L0RuleSet, honey_loot: &[HoneyLootEntry]) -> Result<Self> {
        let mut sig_patterns = Vec::new();
        let mut sig_meta = Vec::new();
        for rule in &rule_set.rules {
            for pat in &rule.patterns {
                if !pat.trim().is_empty() {
                    sig_patterns.push(pat.clone());
                    sig_meta.push(PatternMeta {
                        rule_id: rule.id.clone(),
                        tag: rule.tag.clone(),
                        severity: rule.severity,
                    });
                }
            }
        }

        let sig_ac = if sig_patterns.is_empty() {
            None
        } else {
            Some(
                AhoCorasickBuilder::new()
                    .ascii_case_insensitive(true)
                    .match_kind(MatchKind::LeftmostFirst)
                    .build(&sig_patterns)
                    .map_err(|e| MateSecError::Bundle(format!("failed to compile L0 AC: {e}")))?,
            )
        };

        let mut honey_patterns = Vec::new();
        let mut honey_meta = Vec::new();
        for entry in honey_loot {
            if !entry.token.trim().is_empty() {
                honey_patterns.push(entry.token.clone());
                honey_meta.push(HoneyMeta {
                    id: entry.id.clone(),
                });
            }
        }
        let honey_ac = if honey_patterns.is_empty() {
            None
        } else {
            Some(
                AhoCorasickBuilder::new()
                    .ascii_case_insensitive(false)
                    .build(&honey_patterns)
                    .map_err(|e| {
                        MateSecError::Bundle(format!("failed to compile Honey-LOOT AC: {e}"))
                    })?,
            )
        };

        let secret_ac = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(SECRET_READ_HINTS)
            .ok();

        Ok(Self {
            sig_ac,
            sig_meta,
            honey_ac,
            honey_meta,
            secret_ac,
            window_secs: rule_set.rate_limit.window_secs,
            tarpit_rpm: rule_set.rate_limit.tarpit_rpm,
            block_rpm: rule_set.rate_limit.block_rpm,
        })
    }

    /// Scan raw and de-obfuscated request text in linear passes.
    pub fn scan(&self, haystack: &str, mcp_tool: &str, mcp_args: &str) -> L0Outcome {
        let norm = normalize_for_inspection(haystack);
        let mut tags = BTreeSet::new();
        let mut rule_ids = BTreeSet::new();
        let mut max_severity = 0i32;

        let mut scan_buf = String::new();
        let target: &str = if norm.expanded_text.is_empty() {
            haystack
        } else {
            scan_buf.reserve(haystack.len() + norm.expanded_text.len() + 1);
            scan_buf.push_str(haystack);
            scan_buf.push_str(&norm.expanded_text);
            &scan_buf
        };

        let mut matched_signature = false;
        if let Some(ac) = &self.sig_ac {
            for mat in ac.find_iter(target) {
                if let Some(meta) = self.sig_meta.get(mat.pattern().as_usize()) {
                    matched_signature = true;
                    tags.insert(meta.tag.clone());
                    rule_ids.insert(meta.rule_id.clone());
                    if meta.severity > max_severity {
                        max_severity = meta.severity;
                    }
                }
            }
        }

        // Tag obfuscation evasion when stealth characters appear, or when a Base64 /
        // double-encoded payload resolves to a malicious signature.
        let saw_unicode_stealth = norm.tags.iter().any(|t| t == "unicode_stealth");
        let saw_encoded = norm
            .tags
            .iter()
            .any(|t| t == "base64_decoded" || t == "double_encoded");
        if saw_unicode_stealth {
            tags.insert("unicode_stealth".to_string());
            tags.insert("obfuscation_evasion".to_string());
            max_severity = max_severity.max(4);
        } else if saw_encoded && matched_signature {
            tags.insert("obfuscation_evasion".to_string());
            max_severity = max_severity.max(4);
        }

        let mut honey_ids = BTreeSet::new();
        if let Some(ac) = &self.honey_ac {
            for mat in ac.find_iter(target) {
                if let Some(meta) = self.honey_meta.get(mat.pattern().as_usize()) {
                    honey_ids.insert(meta.id.clone());
                }
            }
        }

        let honey_loot_hit = !honey_ids.is_empty();
        if honey_loot_hit {
            tags.insert("honey_loot_replay".to_string());
            max_severity = max_severity.max(5);
        }

        let is_read_tool = matches!(
            mcp_tool.to_ascii_lowercase().as_str(),
            "read_file" | "cat" | "bash" | "execute" | "grep" | "fs_read"
        );
        let read_secret_detected = is_read_tool
            && self
                .secret_ac
                .as_ref()
                .map(|ac| ac.is_match(mcp_args))
                .unwrap_or(false);

        L0Outcome {
            matched_tags: tags.into_iter().collect(),
            matched_rule_ids: rule_ids.into_iter().collect(),
            max_severity,
            honey_loot_hit,
            honey_loot_ids: honey_ids.into_iter().collect(),
            read_secret_detected,
        }
    }
}
