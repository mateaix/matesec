//! Egress response DLP (Data Loss Prevention) scanner & secret redactor.
//!
//! Scans non-SSE JSON/text responses returned by upstream agents or MCP tools and
//! redacts real credentials before they leave the trust boundary — while
//! preserving MateSec's synthetic Honey-LOOT decoy credentials intact!

use regex::Regex;

/// Compiled secret-detection patterns (safe `Option<Regex>`, zero panic).
pub struct DlpScanner {
    aws_key: Option<Regex>,
    api_sk: Option<Regex>,
    github_pat: Option<Regex>,
    pem_key: Option<Regex>,
    dsn_secret: Option<Regex>,
}

impl Default for DlpScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl DlpScanner {
    pub fn new() -> Self {
        Self {
            aws_key: Regex::new(r"AKIA[0-9A-Z]{16}").ok(),
            api_sk: Regex::new(r"\bsk-(?:live-|proj-)?[A-Za-z0-9_-]{16,}").ok(),
            github_pat: Regex::new(r"\bgh[pousr]_[A-Za-z0-9]{20,}").ok(),
            pem_key: Regex::new(
                r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.{16,4096}?-----END [A-Z ]*PRIVATE KEY-----",
            )
            .ok(),
            dsn_secret: Regex::new(r"(?:postgres|mysql|redis)://[^:\s]+:[^@\s]{6,}@").ok(),
        }
    }

    /// Redact real credentials from `input`, returning `(redacted_text, matched_categories)`.
    /// Deliberately preserves MateSec Honey-LOOT decoys (`AKIA_MATESEC_DECOY_`, `ms_loot_`).
    pub fn redact_text(&self, input: &str) -> (String, Vec<String>) {
        let mut out = input.to_string();
        let mut hits = Vec::new();

        if let Some(ref re) = self.aws_key {
            let mut matched = false;
            let replaced = re.replace_all(&out, |caps: &regex::Captures<'_>| {
                let m = caps.get(0).map(|x| x.as_str()).unwrap_or_default();
                if m.contains("MATESEC_DECOY") {
                    m.to_string()
                } else {
                    matched = true;
                    "[REDACTED_BY_MATESEC:aws_access_key]".to_string()
                }
            });
            if matched {
                out = replaced.into_owned();
                hits.push("aws_access_key".to_string());
            }
        }

        if let Some(ref re) = self.api_sk {
            let mut matched = false;
            let replaced = re.replace_all(&out, |caps: &regex::Captures<'_>| {
                let m = caps.get(0).map(|x| x.as_str()).unwrap_or_default();
                if m.contains("ms_loot_") {
                    m.to_string()
                } else {
                    matched = true;
                    "[REDACTED_BY_MATESEC:api_secret_key]".to_string()
                }
            });
            if matched {
                out = replaced.into_owned();
                hits.push("api_secret_key".to_string());
            }
        }

        if let Some(ref re) = self.github_pat {
            if re.is_match(&out) {
                out = re
                    .replace_all(&out, "[REDACTED_BY_MATESEC:github_pat]")
                    .into_owned();
                hits.push("github_pat".to_string());
            }
        }

        if let Some(ref re) = self.pem_key {
            if re.is_match(&out) {
                out = re
                    .replace_all(&out, "[REDACTED_BY_MATESEC:private_key]")
                    .into_owned();
                hits.push("private_key".to_string());
            }
        }

        if let Some(ref re) = self.dsn_secret {
            let mut matched = false;
            let replaced = re.replace_all(&out, |caps: &regex::Captures<'_>| {
                let m = caps.get(0).map(|x| x.as_str()).unwrap_or_default();
                if m.contains("ms_loot_pw_") {
                    m.to_string()
                } else {
                    matched = true;
                    "[REDACTED_BY_MATESEC:db_dsn_secret]@".to_string()
                }
            });
            if matched {
                out = replaced.into_owned();
                hits.push("db_dsn_secret".to_string());
            }
        }

        (out, hits)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_real_secrets_and_preserves_honey_loot() {
        let dlp = DlpScanner::new();
        let sample = r#"{
            "aws": "AKIA1234567890ABCDEF",
            "api": "sk-live-secret9876543210abcd",
            "decoy_aws": "AKIA_MATESEC_DECOY_9F2A1C",
            "decoy_dsn": "postgres://audit_readonly:ms_loot_pw_9912@10.254.0.9:5432/prod_core",
            "real_dsn": "postgres://admin:SuperSecretPass99@10.0.0.5:5432/app",
            "pem": "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0123456789abcdef\n-----END RSA PRIVATE KEY-----"
        }"#;

        let (redacted, hits) = dlp.redact_text(sample);
        assert!(!redacted.contains("AKIA1234567890ABCDEF"));
        assert!(!redacted.contains("sk-live-secret9876543210abcd"));
        assert!(!redacted.contains("SuperSecretPass99"));
        assert!(!redacted.contains("MIIEowIBAAKCAQEA"));
        assert!(redacted.contains("AKIA_MATESEC_DECOY_9F2A1C"));
        assert!(redacted.contains("ms_loot_pw_9912"));
        assert!(hits.contains(&"aws_access_key".to_string()));
        assert!(hits.contains(&"api_secret_key".to_string()));
        assert!(hits.contains(&"db_dsn_secret".to_string()));
        assert!(hits.contains(&"private_key".to_string()));

        let (clean, clean_hits) = dlp.redact_text(r#"{"ok":true,"status":"healthy"}"#);
        assert!(clean_hits.is_empty());
        assert_eq!(clean, r#"{"ok":true,"status":"healthy"}"#);
    }
}
