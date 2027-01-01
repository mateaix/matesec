//! Optional single-file YAML configuration for `matesec-cli up --config agent.yaml`.
//! CLI flags always override values loaded from the YAML file.

use matesec_core::{MateSecError, Result};
use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AgentFileConfig {
    pub listen: Option<String>,
    pub upstream: Option<String>,
    pub bundle: Option<PathBuf>,
    pub socket: Option<PathBuf>,
    pub db: Option<PathBuf>,
    pub verifying_key: Option<String>,
    pub allow_unsigned: Option<bool>,
    pub demo_headers: Option<bool>,
    pub hub: Option<String>,
    pub join_token: Option<String>,
    pub agent_name: Option<String>,
    pub sync_secs: Option<u64>,
    pub patrol_secs: Option<u64>,
    pub mode: Option<String>,
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    pub upstream_timeout_secs: Option<u64>,
    pub max_body_bytes: Option<usize>,
    // Unified `matesec-cli agent` optional planes
    pub egress_listen: Option<String>,
    #[serde(default)]
    pub egress_block_domains: Vec<String>,
    #[serde(default)]
    pub egress_allow_domains: Vec<String>,
    pub watch_interval_secs: Option<u64>,
    pub fanout_threshold: Option<usize>,
    pub watch_persistence: Option<bool>,
    #[serde(default)]
    pub tags: Vec<String>,
}

impl AgentFileConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path).map_err(|e| {
            MateSecError::Config(format!("failed to read config '{}': {e}", path.display()))
        })?;
        serde_yaml::from_str(&raw).map_err(|e| {
            MateSecError::Config(format!("failed to parse YAML '{}': {e}", path.display()))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_minimal_and_full_agent_yaml() {
        let minimal: AgentFileConfig = serde_yaml::from_str(
            "listen: 0.0.0.0:8080\nupstream: http://127.0.0.1:3000\nmode: monitor\n",
        )
        .expect("parse minimal yaml");
        assert_eq!(minimal.listen.as_deref(), Some("0.0.0.0:8080"));
        assert_eq!(minimal.mode.as_deref(), Some("monitor"));
        assert!(minimal.trusted_proxies.is_empty());

        let full: AgentFileConfig = serde_yaml::from_str(
            r#"
listen: 0.0.0.0:8080
upstream: http://127.0.0.1:3000
bundle: /etc/matesec/active.tar.zst
hub: http://hub.internal:9443
agent_name: prod-api-01
mode: monitor
trusted_proxies:
  - 127.0.0.1
  - 10.0.0.0/8
upstream_timeout_secs: 45
max_body_bytes: 4194304
"#,
        )
        .expect("parse full yaml");
        assert_eq!(full.agent_name.as_deref(), Some("prod-api-01"));
        assert_eq!(full.trusted_proxies.len(), 2);
        assert_eq!(full.upstream_timeout_secs, Some(45));
        assert_eq!(full.max_body_bytes, Some(4_194_304));
    }
}
