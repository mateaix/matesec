//! Self-hosted filesystem layout (`~/.matesec/`) and runtime configuration,
//! following Octop's single-root local layout convention.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Standardized on-disk layout rooted at `MATESEC_HOME` (defaults to `~/.matesec`).
#[derive(Debug, Clone)]
pub struct PathLayout {
    pub root: PathBuf,
}

impl PathLayout {
    /// Resolve `MATESEC_HOME` env var or fall back to `~/.matesec` (or `./.matesec`).
    pub fn default_layout() -> Self {
        if let Ok(custom) = std::env::var("MATESEC_HOME") {
            if !custom.trim().is_empty() {
                return Self {
                    root: PathBuf::from(custom),
                };
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            return Self {
                root: PathBuf::from(home).join(".matesec"),
            };
        }
        Self {
            root: PathBuf::from(".matesec"),
        }
    }

    pub fn from_root(root: PathBuf) -> Self {
        Self { root }
    }

    pub fn db_path(&self) -> PathBuf {
        self.root.join("matesec.db")
    }

    pub fn socket_path(&self) -> PathBuf {
        self.root.join("matesec.sock")
    }

    pub fn bundles_dir(&self) -> PathBuf {
        self.root.join("bundles")
    }

    pub fn node_file(&self) -> PathBuf {
        self.root.join("node.json")
    }

    pub fn keys_dir(&self) -> PathBuf {
        self.root.join("keys")
    }

    pub fn ensure_dirs(&self) -> std::io::Result<()> {
        std::fs::create_dir_all(&self.root)?;
        std::fs::create_dir_all(self.bundles_dir())?;
        std::fs::create_dir_all(self.keys_dir())?;
        Ok(())
    }
}

/// Global defense operating mode for the data-plane proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DefenseMode {
    /// Normal active defense: Allow / Warn / Block / Tarpit / Honey-LOOT.
    Active,
    /// Observe-only mode: evaluates all layers and records OCSF events, forwards traffic.
    Monitor,
    /// Circuit breaker: immediately blocks all traffic with 503/403.
    PanicBlockAll,
    /// Circuit breaker bypass: passes all traffic through without blocking (fail-open).
    PanicPassthrough,
}

impl DefenseMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            DefenseMode::Active => "active",
            DefenseMode::Monitor => "monitor",
            DefenseMode::PanicBlockAll => "panic_block_all",
            DefenseMode::PanicPassthrough => "panic_passthrough",
        }
    }

    pub fn parse_mode(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "monitor" => DefenseMode::Monitor,
            "panic_block_all" | "block_all" => DefenseMode::PanicBlockAll,
            "panic_passthrough" | "passthrough" => DefenseMode::PanicPassthrough,
            _ => DefenseMode::Active,
        }
    }

    pub fn is_panic(&self) -> bool {
        matches!(
            self,
            DefenseMode::PanicBlockAll | DefenseMode::PanicPassthrough
        )
    }
}

/// Configuration for the local proxy daemon (`matesec up`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentConfig {
    pub listen_addr: String,
    pub upstream_url: String,
    pub bundle_path: PathBuf,
    pub socket_path: PathBuf,
    pub db_path: PathBuf,
    pub verifying_key_hex: Option<String>,
    pub allow_unsigned: bool,
    pub demo_headers: bool,
    pub agent_id: String,
}

impl AgentConfig {
    pub fn new(listen_addr: String, upstream_url: String, bundle_path: PathBuf) -> Self {
        let layout = PathLayout::default_layout();
        Self {
            listen_addr,
            upstream_url,
            bundle_path,
            socket_path: layout.socket_path(),
            db_path: layout.db_path(),
            verifying_key_hex: None,
            allow_unsigned: true,
            demo_headers: false,
            agent_id: uuid::Uuid::new_v4().to_string(),
        }
    }
}
