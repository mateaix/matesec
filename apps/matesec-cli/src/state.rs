//! Persistent CLI state (`~/.matesec/cli_state.json`), benchmarked from
//! Octop's `cli/support/state.py` with atomic temp-file + rename writes.

use matesec_core::{MateSecError, PathLayout, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// User-pinned CLI/REPL/TUI preferences stored under `~/.matesec/cli_state.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CliState {
    #[serde(default)]
    pub default_bundle: Option<String>,
    #[serde(default)]
    pub default_socket: Option<String>,
    #[serde(default)]
    pub default_hub: Option<String>,
    #[serde(default = "default_locale")]
    pub locale: String,
    #[serde(default = "default_theme")]
    pub theme: String,
    #[serde(default = "default_expert")]
    pub active_expert: String,
}

fn default_locale() -> String {
    "zh-CN".to_string()
}

fn default_theme() -> String {
    "dark".to_string()
}

fn default_expert() -> String {
    "sentinel-zero-trust".to_string()
}

impl Default for CliState {
    fn default() -> Self {
        Self {
            default_bundle: None,
            default_socket: None,
            default_hub: None,
            locale: default_locale(),
            theme: default_theme(),
            active_expert: default_expert(),
        }
    }
}

/// Default location for `cli_state.json` under `MATESEC_HOME` / `~/.matesec`.
pub fn default_state_path() -> PathBuf {
    PathLayout::default_layout().root.join("cli_state.json")
}

/// Load pinned CLI defaults. An absent file yields [`CliState::default()`];
/// a corrupt JSON file returns a typed configuration error.
pub fn load_state(path: &Path) -> Result<CliState> {
    if !path.exists() {
        return Ok(CliState::default());
    }
    let raw = std::fs::read_to_string(path).map_err(|e| {
        MateSecError::Config(format!("failed to read {}: {e}", path.display()))
    })?;
    if raw.trim().is_empty() {
        return Ok(CliState::default());
    }
    serde_json::from_str::<CliState>(&raw).map_err(|e| {
        MateSecError::Config(format!("corrupt cli_state.json at {}: {e}", path.display()))
    })
}

/// Persist [`CliState`] atomically via a sibling `.tmp` file + rename so an
/// interrupted write can never truncate or corrupt user configuration.
pub fn save_state_atomic(path: &Path, state: &CliState) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let payload = serde_json::to_string_pretty(state)
        .map_err(|e| MateSecError::Config(format!("failed to encode cli_state.json: {e}")))?;
    let tmp_path = path.with_extension("json.tmp");
    std::fs::write(&tmp_path, payload)?;
    std::fs::rename(&tmp_path, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_atomic_roundtrip_and_absent_default() {
        let dir = std::env::temp_dir().join(format!("matesec-state-{}", uuid::Uuid::new_v4()));
        let file = dir.join("cli_state.json");

        let empty = load_state(&file).expect("absent file yields default");
        assert_eq!(empty.locale, "zh-CN");
        assert_eq!(empty.theme, "dark");

        let updated = CliState {
            default_bundle: Some("bundles/default".into()),
            default_socket: Some("/tmp/matesec.sock".into()),
            default_hub: Some("http://127.0.0.1:9443".into()),
            locale: "en".into(),
            theme: "light".into(),
            active_expert: "deception-hunter".into(),
        };
        save_state_atomic(&file, &updated).expect("atomic save succeeds");

        let reloaded = load_state(&file).expect("reload succeeds");
        assert_eq!(reloaded, updated);

        // Corrupt JSON must return a typed error.
        std::fs::write(&file, "{not valid json").expect("write corrupt");
        assert!(load_state(&file).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
