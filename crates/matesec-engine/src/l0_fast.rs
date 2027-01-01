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
use std::net::IpAddr;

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

#[derive(Debug, Clone)]
enum IpAllowRule {
    Exact(IpAddr),
    V4Cidr { net: u32, mask: u32 },
    V6Cidr { net: u128, mask: u128 },
}

impl IpAllowRule {
    fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim();
        if s.is_empty() {
            return None;
        }
        if let Some((ip_part, bits_part)) = s.split_once('/') {
            let ip: IpAddr = ip_part.trim().parse().ok()?;
            let bits: u32 = bits_part.trim().parse().ok()?;
            match ip {
                IpAddr::V4(v4) if bits <= 32 => {
                    let mask = if bits == 0 {
                        0
                    } else {
                        u32::MAX << (32 - bits)
                    };
                    let net = u32::from(v4) & mask;
                    Some(Self::V4Cidr { net, mask })
                }
                IpAddr::V6(v6) if bits <= 128 => {
                    let mask = if bits == 0 {
                        0
                    } else {
                        u128::MAX << (128 - bits)
                    };
                    let net = u128::from(v6) & mask;
                    Some(Self::V6Cidr { net, mask })
                }
                _ => None,
            }
        } else {
            let ip: IpAddr = s.parse().ok()?;
            Some(Self::Exact(ip))
        }
    }

    fn matches(&self, addr: IpAddr) -> bool {
        match (self, addr) {
            (Self::Exact(expected), actual) => *expected == actual,
            (Self::V4Cidr { net, mask }, IpAddr::V4(v4)) => (u32::from(v4) & *mask) == *net,
            (Self::V6Cidr { net, mask }, IpAddr::V6(v6)) => (u128::from(v6) & *mask) == *net,
            _ => false,
        }
    }
}

/// Immutable compiled L0 fast filter stored inside `ArcSwap`.
pub struct L0FastFilter {
    sig_ac: Option<AhoCorasick>,
    sig_meta: Vec<PatternMeta>,
    honey_ac: Option<AhoCorasick>,
    honey_meta: Vec<HoneyMeta>,
    secret_ac: Option<AhoCorasick>,
    allow_ips: Vec<IpAllowRule>,
    allow_prefixes: Vec<String>,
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

        let allow_ips = rule_set
            .allowlist
            .ips
            .iter()
            .filter_map(|raw| IpAllowRule::parse(raw))
            .collect();
        let allow_prefixes = rule_set
            .allowlist
            .path_prefixes
            .iter()
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty())
            .collect();

        Ok(Self {
            sig_ac,
            sig_meta,
            honey_ac,
            honey_meta,
            secret_ac,
            allow_ips,
            allow_prefixes,
            window_secs: rule_set.rate_limit.window_secs,
            tarpit_rpm: rule_set.rate_limit.tarpit_rpm,
            block_rpm: rule_set.rate_limit.block_rpm,
        })
    }

    /// Return true if the source IP (exact or CIDR) or request path prefix matches the allowlist.
    pub fn is_allowlisted(&self, source_ip: &str, path: &str) -> bool {
        if !self.allow_prefixes.is_empty()
            && self
                .allow_prefixes
                .iter()
                .any(|prefix| path.starts_with(prefix.as_str()))
        {
            return true;
        }
        if !self.allow_ips.is_empty() {
            if let Ok(ip) = source_ip.trim().parse::<IpAddr>() {
                if self.allow_ips.iter().any(|rule| rule.matches(ip)) {
                    return true;
                }
            }
        }
        false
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

#[cfg(test)]
mod tests {
    use super::*;
    use matesec_core::AllowlistConfig;

    #[test]
    fn allowlist_matches_exact_ip_cidr_and_path_prefix() {
        let rs = L0RuleSet {
            allowlist: AllowlistConfig {
                ips: vec![
                    "10.20.0.0/16".to_string(),
                    "192.168.1.9".to_string(),
                    "fd00::/16".to_string(),
                ],
                path_prefixes: vec!["/healthz".to_string(), "/metrics".to_string()],
            },
            ..Default::default()
        };
        let filter = L0FastFilter::compile(&rs, &[]).expect("compile filter");
        assert!(filter.is_allowlisted("10.20.5.42", "/api/login"));
        assert!(filter.is_allowlisted("192.168.1.9", "/api/secret"));
        assert!(filter.is_allowlisted("fd00::abcd", "/mcp"));
        assert!(filter.is_allowlisted("203.0.113.5", "/healthz"));
        assert!(filter.is_allowlisted("203.0.113.5", "/metrics/prometheus"));
        assert!(!filter.is_allowlisted("10.21.0.1", "/api/login"));
        assert!(!filter.is_allowlisted("192.168.1.10", "/api/login"));
        assert!(!filter.is_allowlisted("203.0.113.5", "/api/metrics"));
    }
}
