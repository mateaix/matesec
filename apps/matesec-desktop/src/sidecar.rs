//! Local `matesec-cli` sidecar process supervisor and persistent desktop config.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;

/// User-configured desktop bridge & local AI bodyguard settings.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DesktopConfig {
    #[serde(default = "default_listen_addr")]
    pub listen_addr: String,
    #[serde(default = "default_upstream_addr")]
    pub upstream_addr: String,
    #[serde(default = "default_bundle_path")]
    pub bundle_path: String,
    #[serde(default)]
    pub hub_url: String,
    #[serde(default)]
    pub auto_start_daemon: bool,
}

fn default_listen_addr() -> String {
    "127.0.0.1:18080".to_string()
}

fn default_upstream_addr() -> String {
    "127.0.0.1:19000".to_string()
}

fn default_bundle_path() -> String {
    "bundles/default".to_string()
}

impl Default for DesktopConfig {
    fn default() -> Self {
        Self {
            listen_addr: default_listen_addr(),
            upstream_addr: default_upstream_addr(),
            bundle_path: default_bundle_path(),
            hub_url: String::new(),
            auto_start_daemon: false,
        }
    }
}

/// Live status snapshot of the supervised local `matesec-cli` daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub running: bool,
    pub managed_pid: Option<u32>,
    pub socket_reachable: bool,
    pub binary_path: Option<String>,
    pub listen_addr: String,
    pub upstream_addr: String,
    pub hub_url: String,
}

pub fn default_matesec_home() -> PathBuf {
    if let Ok(home) = std::env::var("MATESEC_HOME") {
        let p = PathBuf::from(home);
        if !p.as_os_str().is_empty() {
            return p;
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".matesec");
    }
    PathBuf::from("/tmp/.matesec")
}

pub fn default_config_path() -> PathBuf {
    default_matesec_home().join("desktop_config.json")
}

pub fn default_socket_path() -> PathBuf {
    if let Ok(path) = std::env::var("MATESEC_SOCKET") {
        if !path.trim().is_empty() {
            return PathBuf::from(path);
        }
    }
    default_matesec_home().join("matesec.sock")
}

pub fn load_config(path: &Path) -> DesktopConfig {
    if !path.exists() {
        return DesktopConfig::default();
    }
    let Ok(raw) = std::fs::read_to_string(path) else {
        return DesktopConfig::default();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

pub fn save_config_atomic(path: &Path, cfg: &DesktopConfig) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| format!("create config dir: {e}"))?;
        }
    }
    let encoded = serde_json::to_string_pretty(cfg).map_err(|e| format!("encode config: {e}"))?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, encoded).map_err(|e| format!("write temp config: {e}"))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("rename config: {e}"))?;
    Ok(())
}

/// Build CLI arguments passed when launching `matesec-cli up`.
pub fn build_daemon_args(cfg: &DesktopConfig) -> Vec<String> {
    let mut args = vec![
        "up".to_string(),
        "--listen".to_string(),
        cfg.listen_addr.clone(),
        "--upstream".to_string(),
        cfg.upstream_addr.clone(),
        "--bundle".to_string(),
        cfg.bundle_path.clone(),
    ];
    let hub = cfg.hub_url.trim();
    if !hub.is_empty() {
        args.push("--hub".to_string());
        args.push(hub.to_string());
    }
    args
}

/// Locate a usable `matesec-cli` binary (sidecar -> sibling -> PATH -> dev target/debug).
pub fn discover_cli_binary() -> Option<PathBuf> {
    let bin_name = if cfg!(windows) {
        "matesec-cli.exe"
    } else {
        "matesec-cli"
    };

    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let candidates = [
                dir.join("binaries").join(bin_name),
                dir.join(bin_name),
            ];
            for c in candidates {
                if c.is_file() {
                    return Some(c);
                }
            }
        }
    }

    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(bin_name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    // Dev workspace fallback.
    let dev_candidates = [
        PathBuf::from("target/debug").join(bin_name),
        PathBuf::from("../../target/debug").join(bin_name),
        PathBuf::from("target/release").join(bin_name),
    ];
    for c in dev_candidates {
        if c.is_file() {
            return Some(c);
        }
    }

    None
}

struct SupervisorState {
    child: Option<Child>,
    binary_path: Option<PathBuf>,
    active_config: DesktopConfig,
}

/// Thread-safe lifecycle supervisor for the local `matesec-cli` sidecar.
pub struct DaemonSupervisor {
    state: Mutex<SupervisorState>,
    config_path: PathBuf,
}

impl Default for DaemonSupervisor {
    fn default() -> Self {
        Self::new(default_config_path())
    }
}

impl DaemonSupervisor {
    pub fn new(config_path: PathBuf) -> Self {
        let cfg = load_config(&config_path);
        Self {
            state: Mutex::new(SupervisorState {
                child: None,
                binary_path: discover_cli_binary(),
                active_config: cfg,
            }),
            config_path,
        }
    }

    pub fn get_config(&self) -> DesktopConfig {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.active_config.clone()
    }

    pub fn save_config(&self, cfg: DesktopConfig) -> Result<DesktopConfig, String> {
        save_config_atomic(&self.config_path, &cfg)?;
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.active_config = cfg.clone();
        Ok(cfg)
    }

    pub fn start(&self, override_cfg: Option<DesktopConfig>) -> Result<DaemonStatus, String> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cfg) = override_cfg {
            save_config_atomic(&self.config_path, &cfg)?;
            st.active_config = cfg;
        }
        // Reap exited child if any.
        if let Some(child) = st.child.as_mut() {
            if let Ok(Some(_)) = child.try_wait() {
                st.child = None;
            } else {
                return Ok(Self::build_status_locked(&st, default_socket_path()));
            }
        }
        let bin = st
            .binary_path
            .clone()
            .or_else(discover_cli_binary)
            .ok_or_else(|| "matesec-cli binary not found in binaries/, PATH, or target/debug".to_string())?;
        let args = build_daemon_args(&st.active_config);
        let child = Command::new(&bin)
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("failed to spawn {}: {e}", bin.display()))?;
        st.binary_path = Some(bin);
        st.child = Some(child);
        Ok(Self::build_status_locked(&st, default_socket_path()))
    }

    pub fn stop(&self) -> DaemonStatus {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(mut child) = st.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        Self::build_status_locked(&st, default_socket_path())
    }

    pub fn status(&self, socket_path: PathBuf, socket_reachable: bool) -> DaemonStatus {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(child) = st.child.as_mut() {
            if let Ok(Some(_)) = child.try_wait() {
                st.child = None;
            }
        }
        let mut status = Self::build_status_locked(&st, socket_path);
        status.socket_reachable = socket_reachable;
        status
    }

    fn build_status_locked(st: &SupervisorState, socket_path: PathBuf) -> DaemonStatus {
        let managed_pid = st.child.as_ref().map(|c| c.id());
        let socket_exists = socket_path.exists();
        DaemonStatus {
            running: managed_pid.is_some() || socket_exists,
            managed_pid,
            socket_reachable: socket_exists,
            binary_path: st.binary_path.as_ref().map(|p| p.display().to_string()),
            listen_addr: st.active_config.listen_addr.clone(),
            upstream_addr: st.active_config.upstream_addr.clone(),
            hub_url: st.active_config.hub_url.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_round_trips_atomically() {
        let dir = std::env::temp_dir().join(format!("matesec-desktop-test-{}", std::process::id()));
        let path = dir.join("desktop_config.json");
        let cfg = DesktopConfig {
            listen_addr: "127.0.0.1:28080".into(),
            upstream_addr: "127.0.0.1:29000".into(),
            bundle_path: "bundles/custom".into(),
            hub_url: "http://127.0.0.1:9443".into(),
            auto_start_daemon: true,
        };
        save_config_atomic(&path, &cfg).expect("save config");
        let loaded = load_config(&path);
        assert_eq!(loaded, cfg);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_daemon_args_includes_optional_hub() {
        let mut cfg = DesktopConfig::default();
        let args_no_hub = build_daemon_args(&cfg);
        assert!(!args_no_hub.contains(&"--hub".to_string()));
        assert_eq!(args_no_hub[0], "up");

        cfg.hub_url = "http://127.0.0.1:9443".into();
        let args_with_hub = build_daemon_args(&cfg);
        assert!(args_with_hub.contains(&"--hub".to_string()));
        assert!(args_with_hub.contains(&"http://127.0.0.1:9443".to_string()));
    }

    #[test]
    fn supervisor_default_status_reports_config() {
        let path = std::env::temp_dir().join("matesec-desktop-nonexistent-cfg.json");
        let sup = DaemonSupervisor::new(path);
        let st = sup.status(PathBuf::from("/tmp/no-such-matesec.sock"), false);
        assert_eq!(st.listen_addr, "127.0.0.1:18080");
        assert!(!st.socket_reachable);
        assert!(st.managed_pid.is_none());
    }
}
