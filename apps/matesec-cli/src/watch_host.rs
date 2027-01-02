//! `matesec-cli watch-host` — real-time side-door listener, outbound anomaly,
//! persistence/credential metadata integrity, and bypass connection watchdog.
//!
//! Runs completely unprivileged (zero `sudo`, zero kernel extensions) and strictly
//! inspects metadata only (NEVER opens or reads contents of user credentials,
//! shell RC files, or LaunchAgent plists).

use crate::audit_host::collect_host_audit_report;
use crate::hub_sync::{register_with_hub, AgentAuth};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::CONTENT_TYPE;
use hyper::{Method, Request, Uri};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use matesec_core::{MateSecExtension, OcsfSecurityEvent, PathLayout, Result};
use matesec_storage::AuditStore;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, UNIX_EPOCH};

#[derive(Debug, Clone, Default)]
pub struct HostAllowlist {
    pub processes: HashSet<String>,
    pub ports: HashSet<u16>,
    pub process_ports: HashSet<(String, u16)>,
}

impl HostAllowlist {
    pub fn is_listener_allowed(&self, process: &str, port: u16) -> bool {
        let p = process.to_ascii_lowercase();
        self.processes.contains(&p)
            || self.ports.contains(&port)
            || self.process_ports.contains(&(p, port))
    }

    pub fn is_process_allowed(&self, process: &str) -> bool {
        let p = process.to_ascii_lowercase();
        self.processes.contains(&p)
    }

    pub fn from_entries_json(val: &serde_json::Value) -> Self {
        let mut out = Self::default();
        if let Some(arr) = val.get("entries").and_then(|v| v.as_array()) {
            for item in arr {
                let kind = item.get("kind").and_then(|v| v.as_str()).unwrap_or_default();
                let value = item
                    .get("value")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .trim();
                match kind {
                    "process" => {
                        if !value.is_empty() {
                            out.processes.insert(value.to_ascii_lowercase());
                        }
                    }
                    "port" => {
                        if let Ok(p) = value.parse::<u16>() {
                            out.ports.insert(p);
                        }
                    }
                    "process_port" => {
                        if let Some((proc_name, port_str)) = value.rsplit_once(':') {
                            if let Ok(p) = port_str.parse::<u16>() {
                                out.process_ports
                                    .insert((proc_name.trim().to_ascii_lowercase(), p));
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        out
    }
}

fn is_protected_system_proc(proc_name: &str) -> bool {
    let p = proc_name.trim().to_ascii_lowercase();
    matches!(
        p.as_str(),
        "launchd"
            | "windowserver"
            | "loginwindow"
            | "kernel_task"
            | "sshd"
            | "systemd"
            | "init"
            | "matesec-cli"
            | "matesec-hub"
            | "rapportd"
            | "controlce"
    )
}

/// Safely terminate a target PID after verifying it is not protected and its live process name matches.
pub fn execute_host_kill(pid: u32, expected_process: &str) -> std::result::Result<String, String> {
    if pid <= 1 {
        return Err("refusing to terminate pid <= 1".to_string());
    }
    if pid == std::process::id() {
        return Err("refusing to terminate self".to_string());
    }
    let expected = expected_process.trim();
    if is_protected_system_proc(expected) {
        return Err(format!(
            "refusing to terminate protected system/self process '{expected}'"
        ));
    }

    let ps_out = Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "comm="])
        .output()
        .map_err(|e| format!("ps check failed: {e}"))?;
    let comm_raw = String::from_utf8_lossy(&ps_out.stdout).trim().to_string();
    if comm_raw.is_empty() {
        return Err(format!("pid {pid} not found (already exited)"));
    }
    let comm_base = Path::new(&comm_raw)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| comm_raw.clone());
    if is_protected_system_proc(&comm_base) {
        return Err(format!(
            "refusing to terminate protected live process '{comm_base}' (pid={pid})"
        ));
    }
    if !expected.is_empty()
        && !comm_base
            .to_ascii_lowercase()
            .contains(&expected.to_ascii_lowercase())
        && !expected
            .to_ascii_lowercase()
            .contains(&comm_base.to_ascii_lowercase())
    {
        return Err(format!(
            "pid {pid} process mismatch: live='{comm_base}', expected='{expected}'"
        ));
    }

    let status = Command::new("/bin/kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .map_err(|e| format!("kill invocation failed: {e}"))?;
    if status.success() {
        Ok(format!("sent SIGTERM to {comm_base} (pid={pid})"))
    } else {
        Err(format!("kill -TERM {pid} exited with status {status}"))
    }
}

#[derive(Debug, Clone)]
pub struct WatchHostConfig {
    pub interval_secs: u64,
    pub hub: Option<String>,
    pub db: Option<PathBuf>,
    pub egress_port: u16,
    pub protected_ports: Vec<u16>,
    pub fanout_threshold: usize,
    pub watch_persistence: bool,
    pub extra_watch_dirs: Vec<PathBuf>,
    pub tags: Vec<String>,
    pub once: bool,
    pub json: bool,
    pub agent_id_override: Option<String>,
    pub join_token: Option<String>,
    pub pre_auth: Option<AgentAuth>,
}

#[derive(Debug, Clone)]
pub struct WatchPolicy<'a> {
    pub egress_port: u16,
    pub protected_ports: &'a [u16],
    pub fanout_threshold: usize,
    pub allowlist: Option<&'a HostAllowlist>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveSocket {
    pub process: String,
    pub pid: String,
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileMeta {
    pub modified_secs: u64,
    pub len: u64,
    pub mode: u32,
}

pub type MetaSnapshot = BTreeMap<String, FileMeta>;

#[derive(Debug, Clone, Serialize)]
pub struct BypassAlert {
    pub id: String,
    pub dedup_key: String,
    pub severity: String, // "critical" | "high" | "medium"
    pub kind: String,
    pub process: String,
    pub pid: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub summary: String,
    pub detected_at: String,
}

fn split_host_port(endpoint: &str) -> Option<(String, u16)> {
    let s = endpoint.trim();
    if let Some(rest) = s.strip_prefix('[') {
        let (ip, after) = rest.split_once("]:")?;
        let port = after.parse::<u16>().ok()?;
        return Some((ip.to_string(), port));
    }
    let (ip, port_str) = s.rsplit_once(':')?;
    let port = port_str.parse::<u16>().ok()?;
    Some((ip.to_string(), port))
}

fn is_loopback_ip(ip: &str) -> bool {
    ip == "127.0.0.1" || ip == "::1" || ip.starts_with("127.") || ip == "localhost"
}

fn is_system_ephemeral_daemon(proc_name: &str) -> bool {
    matches!(
        proc_name,
        "rapportd" | "ControlCe" | "AirPlayXP" | "mDNSRespo" | "sharingd" | "identitys"
    )
}

fn is_browser_proc(proc_name: &str) -> bool {
    let p = proc_name.to_ascii_lowercase();
    [
        "google",
        "chrome",
        "safari",
        "firefox",
        "arc",
        "brave",
        "microsoft",
        "webkit",
        "com.apple",
    ]
    .iter()
    .any(|prefix| p == *prefix || p.starts_with(prefix))
}

fn is_script_or_agent_proc(proc_name: &str) -> bool {
    let p = proc_name.to_ascii_lowercase();
    matches!(
        p.as_str(),
        "curl"
            | "wget"
            | "python"
            | "python3"
            | "node"
            | "ruby"
            | "bash"
            | "zsh"
            | "nc"
            | "ncat"
            | "ollama"
            | "codex"
            | "claude"
    )
}

fn is_legit_cred_tool(proc_name: &str) -> bool {
    let p = proc_name.to_ascii_lowercase();
    matches!(
        p.as_str(),
        "ssh"
            | "ssh-agent"
            | "ssh-add"
            | "sshd"
            | "git"
            | "sftp"
            | "scp"
            | "kubectl"
            | "aws"
            | "limactl"
            | "lsof"
    )
}

fn is_suspicious_c2_port(port: u16) -> bool {
    matches!(port, 4444 | 5555 | 6666 | 1337 | 31337 | 9001)
}

fn is_protected_port(port: u16, protected_ports: &[u16]) -> bool {
    protected_ports.contains(&port) || matches!(port, 9443 | 9090 | 11435 | 18123)
}

fn is_stateful_alert_kind(kind: &str) -> bool {
    matches!(kind, "new_sidedoor" | "outbound_fanout")
}

fn mitre_for_kind(kind: &str) -> (&'static str, &'static str) {
    match kind {
        "persistence_change" => ("Persistence", "T1543.001"),
        "shell_rc_change" => ("Persistence", "T1546.004"),
        "cred_dir_change" | "cred_file_open" => ("Credential Access", "T1552"),
        "outbound_fanout" | "cleartext_egress" => ("Exfiltration", "T1041"),
        "suspicious_port" => ("Command and Control", "T1571"),
        _ => ("Command and Control", "T1071"),
    }
}

fn clean_proc_name(raw: &str) -> String {
    let mut s = raw.replace("\\x20", " ");
    s = s.trim().to_string();
    if s.is_empty() {
        raw.to_string()
    } else {
        s
    }
}

/// Pure parser for macOS `lsof -nP -iTCP -sTCP:ESTABLISHED`.
pub fn parse_established_sockets(output: &str) -> Vec<ActiveSocket> {
    let mut out = Vec::new();
    for line in output.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 9 {
            continue;
        }
        let process = clean_proc_name(cols[0]);
        let pid = cols[1].to_string();
        let conn_field = cols.iter().rev().nth(1).copied().unwrap_or_default();
        let Some((lhs, rhs)) = conn_field.split_once("->") else {
            continue;
        };
        let (Some((local_ip, local_port)), Some((remote_ip, remote_port))) =
            (split_host_port(lhs), split_host_port(rhs))
        else {
            continue;
        };
        out.push(ActiveSocket {
            process,
            pid,
            local_ip,
            local_port,
            remote_ip,
            remote_port,
        });
    }
    out
}

/// Pure parser returning `(wildcard_listeners_with_pid, all_listening_ports)` from `lsof -nP -iTCP -sTCP:LISTEN`.
#[cfg(test)]
pub fn parse_listening_snapshot(output: &str) -> (BTreeMap<(String, u16), String>, BTreeSet<u16>) {
    let mut wildcards = BTreeMap::new();
    let mut all_ports = BTreeSet::new();
    for line in output.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 9 {
            continue;
        }
        let proc_name = cols[0];
        let pid = cols[1];
        let name_field = cols.iter().rev().nth(1).copied().unwrap_or_default();
        let Some((_, port)) = split_host_port(name_field) else {
            continue;
        };
        all_ports.insert(port);
        if name_field.starts_with("*:")
            || name_field.starts_with("0.0.0.0:")
            || name_field.starts_with("[::]:")
        {
            wildcards
                .entry((proc_name.to_string(), port))
                .or_insert_with(|| pid.to_string());
        }
    }
    (wildcards, all_ports)
}

/// Extract `(process, pid)` from Linux `ss` `users:(("name",pid=123,fd=4))` field.
fn parse_ss_process(field: &str) -> (String, String) {
    let Some(start) = field.find("((\"") else {
        return ("unknown".to_string(), String::new());
    };
    let rest = &field[start + 3..];
    let proc_name = rest
        .split_once('"')
        .map(|(name, _)| name.to_string())
        .unwrap_or_else(|| "unknown".to_string());
    let pid = rest
        .split_once("pid=")
        .map(|(_, after)| {
            after
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect::<String>()
        })
        .unwrap_or_default();
    (proc_name, pid)
}

/// Pure parser for Linux `ss -tlnpH`.
#[cfg(test)]
pub fn parse_ss_listening_snapshot(
    output: &str,
) -> (BTreeMap<(String, u16), String>, BTreeSet<u16>) {
    let mut wildcards = BTreeMap::new();
    let mut all_ports = BTreeSet::new();
    for line in output.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let local_field = cols[3];
        let Some((ip, port)) = split_host_port(local_field) else {
            continue;
        };
        all_ports.insert(port);
        if ip == "*" || ip == "0.0.0.0" || ip == "::" || ip == "[::]" {
            let (proc_name, pid) = cols
                .get(5)
                .map(|f| parse_ss_process(f))
                .unwrap_or_else(|| ("unknown".to_string(), String::new()));
            wildcards.entry((proc_name, port)).or_insert(pid);
        }
    }
    (wildcards, all_ports)
}

/// Pure parser for Linux `ss -tnpH state established` (handles both with and without leading `ESTAB` column).
pub fn parse_ss_established_sockets(output: &str) -> Vec<ActiveSocket> {
    let mut out = Vec::new();
    for line in output.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        let has_state = cols
            .first()
            .map(|c| c.chars().all(|ch| ch.is_ascii_alphabetic() || ch == '-'))
            .unwrap_or(false);
        let base = if has_state { 3 } else { 2 };
        if cols.len() < base + 2 {
            continue;
        }
        let (Some((local_ip, local_port)), Some((remote_ip, remote_port))) =
            (split_host_port(cols[base]), split_host_port(cols[base + 1]))
        else {
            continue;
        };
        let (process, pid) = cols
            .get(base + 2)
            .map(|f| parse_ss_process(f))
            .unwrap_or_else(|| ("unknown".to_string(), String::new()));
        out.push(ActiveSocket {
            process,
            pid,
            local_ip,
            local_port,
            remote_ip,
            remote_port,
        });
    }
    out
}

/// Pure bypass & outbound anomaly detection logic comparing listeners & active sockets against policy.
pub fn detect_bypass_alerts(
    baseline_wildcards: &BTreeMap<(String, u16), String>,
    current_wildcards: &BTreeMap<(String, u16), String>,
    listening_ports: &BTreeSet<u16>,
    sockets: &[ActiveSocket],
    policy: &WatchPolicy<'_>,
) -> Vec<BypassAlert> {
    let now = chrono::Utc::now().to_rfc3339();
    let mut alerts = Vec::new();

    // 1. Newly opened wildcard side-door listeners (ignoring protected ports, allowlist & ephemeral OS daemons).
    for ((proc_name, port), pid) in current_wildcards {
        if baseline_wildcards.contains_key(&(proc_name.clone(), *port)) {
            continue;
        }
        if is_protected_port(*port, policy.protected_ports)
            || is_system_ephemeral_daemon(proc_name)
            || policy
                .allowlist
                .is_some_and(|al| al.is_listener_allowed(proc_name, *port))
        {
            continue;
        }
        alerts.push(BypassAlert {
            id: format!("WATCH_NEW_SIDEDOOR_{port}"),
            dedup_key: format!("sidedoor:{proc_name}:{port}"),
            severity: "high".into(),
            kind: "new_sidedoor".into(),
            process: proc_name.clone(),
            pid: pid.clone(),
            local_port: *port,
            remote_ip: "*".into(),
            summary: format!(
                "New wildcard side-door listener opened: {proc_name} (pid={pid}) on *:{port}"
            ),
            detected_at: now.clone(),
        });
    }

    // Track per-process distinct outbound peers for fan-out detection.
    let mut fanout_map: BTreeMap<(String, String), BTreeSet<(String, u16)>> = BTreeMap::new();

    // 2. Active connections bypassing MateSec proxies or exhibiting anomalous outbound behavior.
    for s in sockets {
        if is_loopback_ip(&s.remote_ip) {
            continue;
        }

        // Track outbound peers if this socket is not an inbound hit on a local listener.
        let is_inbound_listener = listening_ports.contains(&s.local_port);
        if !is_inbound_listener {
            fanout_map
                .entry((s.process.clone(), s.pid.clone()))
                .or_default()
                .insert((s.remote_ip.clone(), s.remote_port));
        }

        // Suspicious C2 / reverse-shell port (critical, applies to any process).
        if !is_inbound_listener && is_suspicious_c2_port(s.remote_port) {
            alerts.push(BypassAlert {
                id: format!("WATCH_SUSPICIOUS_PORT_{}", s.remote_port),
                dedup_key: format!("c2port:{}:{}:{}", s.process, s.remote_ip, s.remote_port),
                severity: "critical".into(),
                kind: "suspicious_port".into(),
                process: s.process.clone(),
                pid: s.pid.clone(),
                local_port: s.local_port,
                remote_ip: s.remote_ip.clone(),
                summary: format!(
                    "Suspicious outbound C2/reverse-shell port: {} (pid={}) connected to {}:{}",
                    s.process, s.pid, s.remote_ip, s.remote_port
                ),
                detected_at: now.clone(),
            });
        }

        // Inbound bypass: remote peer connected straight to an unprotected listening port.
        if is_inbound_listener
            && !is_protected_port(s.local_port, policy.protected_ports)
            && !is_system_ephemeral_daemon(&s.process)
            && !policy
                .allowlist
                .is_some_and(|al| al.is_listener_allowed(&s.process, s.local_port))
        {
            alerts.push(BypassAlert {
                id: format!("WATCH_INBOUND_BYPASS_{}", s.local_port),
                dedup_key: format!("inbound:{}:{}:{}", s.process, s.local_port, s.remote_ip),
                severity: "high".into(),
                kind: "inbound_bypass".into(),
                process: s.process.clone(),
                pid: s.pid.clone(),
                local_port: s.local_port,
                remote_ip: s.remote_ip.clone(),
                summary: format!(
                    "Inbound bypass: {} (pid={}) accepted direct connection from {}:{} on unprotected port {}",
                    s.process, s.pid, s.remote_ip, s.remote_port, s.local_port
                ),
                detected_at: now.clone(),
            });
            continue;
        }

        // Outbound bypass / SSRF / cleartext HTTP from scripting/Agent binaries.
        if is_script_or_agent_proc(&s.process)
            && s.remote_port != policy.egress_port
            && !policy
                .allowlist
                .is_some_and(|al| al.is_process_allowed(&s.process))
        {
            let is_meta = s.remote_ip == "169.254.169.254";
            if is_meta {
                alerts.push(BypassAlert {
                    id: "WATCH_OUTBOUND_METADATA_SSRF".into(),
                    dedup_key: format!("outbound:{}:{}", s.process, s.remote_ip),
                    severity: "critical".into(),
                    kind: "outbound_bypass".into(),
                    process: s.process.clone(),
                    pid: s.pid.clone(),
                    local_port: s.local_port,
                    remote_ip: s.remote_ip.clone(),
                    summary: format!(
                        "Outbound cloud metadata SSRF: {} (pid={}) connected directly to {}:{} (bypassing egress :{})",
                        s.process, s.pid, s.remote_ip, s.remote_port, policy.egress_port
                    ),
                    detected_at: now.clone(),
                });
            } else if s.remote_port == 80 {
                alerts.push(BypassAlert {
                    id: format!("WATCH_CLEARTEXT_HTTP_{}", s.process),
                    dedup_key: format!("cleartext:{}:{}", s.process, s.remote_ip),
                    severity: "high".into(),
                    kind: "cleartext_egress".into(),
                    process: s.process.clone(),
                    pid: s.pid.clone(),
                    local_port: s.local_port,
                    remote_ip: s.remote_ip.clone(),
                    summary: format!(
                        "Cleartext HTTP egress: {} (pid={}) connected directly to {}:80 (bypassing egress :{})",
                        s.process, s.pid, s.remote_ip, policy.egress_port
                    ),
                    detected_at: now.clone(),
                });
            } else {
                alerts.push(BypassAlert {
                    id: format!("WATCH_OUTBOUND_BYPASS_{}_{}", s.process, s.remote_port),
                    dedup_key: format!("outbound:{}:{}", s.process, s.remote_ip),
                    severity: "medium".into(),
                    kind: "outbound_bypass".into(),
                    process: s.process.clone(),
                    pid: s.pid.clone(),
                    local_port: s.local_port,
                    remote_ip: s.remote_ip.clone(),
                    summary: format!(
                        "Outbound bypass: {} (pid={}) connected directly to {}:{} (bypassing egress :{})",
                        s.process, s.pid, s.remote_ip, s.remote_port, policy.egress_port
                    ),
                    detected_at: now.clone(),
                });
            }
        }
    }

    // 3. High outbound fan-out per non-browser process.
    if policy.fanout_threshold > 0 {
        for ((proc_name, pid), peers) in fanout_map {
            if is_browser_proc(&proc_name)
                || peers.len() < policy.fanout_threshold
                || policy
                    .allowlist
                    .is_some_and(|al| al.is_process_allowed(&proc_name))
            {
                continue;
            }
            let sample_ports: BTreeSet<u16> = peers.iter().map(|(_, port)| *port).collect();
            let ports_str = sample_ports
                .iter()
                .take(5)
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(",");
            alerts.push(BypassAlert {
                id: format!("WATCH_OUTBOUND_FANOUT_{proc_name}"),
                dedup_key: format!("fanout:{proc_name}:{pid}"),
                severity: "medium".into(),
                kind: "outbound_fanout".into(),
                process: proc_name.clone(),
                pid: pid.clone(),
                local_port: 0,
                remote_ip: format!("{} peers", peers.len()),
                summary: format!(
                    "High outbound fan-out: {proc_name} (pid={pid}) connected to {} distinct remote peers (sample ports: {ports_str})",
                    peers.len()
                ),
                detected_at: now.clone(),
            });
        }
    }

    alerts
}

fn file_meta(path: &Path) -> Option<FileMeta> {
    let meta = std::fs::metadata(path).ok()?;
    let modified_secs = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode()
    };
    #[cfg(not(unix))]
    let mode = 0u32;
    Some(FileMeta {
        modified_secs,
        len: meta.len(),
        mode,
    })
}

/// Metadata-only snapshot of entries inside a directory (never reads file contents).
pub fn snapshot_dir_meta(dir: &Path) -> MetaSnapshot {
    let mut out = BTreeMap::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if let Some(m) = file_meta(&path) {
            out.insert(path.to_string_lossy().to_string(), m);
        }
    }
    out
}

/// Metadata-only snapshot of explicit file paths (never reads file contents).
pub fn snapshot_files_meta(files: &[PathBuf]) -> MetaSnapshot {
    let mut out = BTreeMap::new();
    for path in files {
        if let Some(m) = file_meta(path) {
            out.insert(path.to_string_lossy().to_string(), m);
        }
    }
    out
}

fn snapshot_dirs_meta(dirs: &[PathBuf]) -> MetaSnapshot {
    let mut out = BTreeMap::new();
    for dir in dirs {
        out.extend(snapshot_dir_meta(dir));
    }
    out
}

/// Pure diff of metadata snapshots for persistence, shell RC, and credential directories.
pub fn diff_meta_snapshots(
    category: &str,
    severity: &str,
    baseline: &MetaSnapshot,
    current: &MetaSnapshot,
) -> Vec<BypassAlert> {
    let (id, kind, label) = match category {
        "persistence" => (
            "WATCH_PERSISTENCE_CHANGED",
            "persistence_change",
            "Persistence entry",
        ),
        "shell_rc" => (
            "WATCH_SHELL_RC_MODIFIED",
            "shell_rc_change",
            "Shell RC file",
        ),
        "cred_dir" => (
            "WATCH_CRED_DIR_CHANGED",
            "cred_dir_change",
            "Credential directory entry",
        ),
        _ => ("WATCH_META_CHANGED", "meta_change", "Watched file"),
    };

    let now = chrono::Utc::now().to_rfc3339();
    let mut alerts = Vec::new();

    for (path, cur_meta) in current {
        let name = Path::new(path)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| path.clone());
        match baseline.get(path) {
            None => alerts.push(BypassAlert {
                id: id.to_string(),
                dedup_key: format!("meta:{category}:added:{path}"),
                severity: severity.to_string(),
                kind: kind.to_string(),
                process: "fs-watch".to_string(),
                pid: String::new(),
                local_port: 0,
                remote_ip: "local".to_string(),
                summary: format!(
                    "{label} added: {name} ({path}, size={}, mode={:o})",
                    cur_meta.len, cur_meta.mode
                ),
                detected_at: now.clone(),
            }),
            Some(prev_meta) if prev_meta != cur_meta => alerts.push(BypassAlert {
                id: id.to_string(),
                dedup_key: format!("meta:{category}:modified:{path}"),
                severity: severity.to_string(),
                kind: kind.to_string(),
                process: "fs-watch".to_string(),
                pid: String::new(),
                local_port: 0,
                remote_ip: "local".to_string(),
                summary: format!(
                    "{label} modified: {name} ({path}, size {}->{}, mode {:o}->{:o})",
                    prev_meta.len, cur_meta.len, prev_meta.mode, cur_meta.mode
                ),
                detected_at: now.clone(),
            }),
            _ => {}
        }
    }

    if category != "cred_dir" {
        for path in baseline.keys() {
            if !current.contains_key(path) {
                let name = Path::new(path)
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| path.clone());
                alerts.push(BypassAlert {
                    id: id.to_string(),
                    dedup_key: format!("meta:{category}:removed:{path}"),
                    severity: severity.to_string(),
                    kind: kind.to_string(),
                    process: "fs-watch".to_string(),
                    pid: String::new(),
                    local_port: 0,
                    remote_ip: "local".to_string(),
                    summary: format!("{label} removed: {name} ({path})"),
                    detected_at: now.clone(),
                });
            }
        }
    }

    alerts
}

/// Pure parser for `lsof -nP +d <cred_dirs...>` detecting unexpected processes holding credential files open.
pub fn parse_cred_openers(output: &str) -> Vec<BypassAlert> {
    let now = chrono::Utc::now().to_rfc3339();
    let mut alerts = Vec::new();
    for line in output.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 9 {
            continue;
        }
        let process = cols[0];
        let pid = cols[1];
        let file_type = cols[4];
        if file_type != "REG" || is_legit_cred_tool(process) {
            continue;
        }
        let Some(full_path) = cols.last().copied() else {
            continue;
        };
        let filename = Path::new(full_path)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| full_path.to_string());
        alerts.push(BypassAlert {
            id: "WATCH_CRED_FILE_OPENED".to_string(),
            dedup_key: format!("credopen:{process}:{pid}:{filename}"),
            severity: "critical".to_string(),
            kind: "cred_file_open".to_string(),
            process: process.to_string(),
            pid: pid.to_string(),
            local_port: 0,
            remote_ip: "local".to_string(),
            summary: format!(
                "Unexpected process holding credential file open: {process} (pid={pid}) -> {filename}"
            ),
            detected_at: now.clone(),
        });
    }
    alerts
}

pub type ListenerSeenMap = HashMap<(String, String, u16), i64>;
pub type ConnSeenMap = HashMap<(String, String, u16, String, u16), i64>;

#[derive(Debug, Clone, Serialize)]
pub struct TelemetryListener {
    pub process: String,
    pub pid: String,
    pub bind_addr: String,
    pub port: u16,
    pub exposure: String, // "wildcard" | "loopback"
    pub protected: bool,
    pub system_daemon: bool,
    pub risk: String, // "high" | "medium" | "safe"
    pub note: String,
    pub first_seen_ms: i64,
    pub observed_at_ms: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct TelemetryOutbound {
    pub direction: String, // "inbound" | "outbound"
    pub process: String,
    pub pid: String,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
    pub via_egress: bool,
    pub risk: String, // "critical" | "high" | "medium" | "normal"
    pub risk_reason: String,
    pub first_seen_ms: i64,
    pub observed_at_ms: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct TelemetryProcessFanout {
    pub process: String,
    pub pid: String,
    pub peer_count: usize,
    pub sample_ports: Vec<u16>,
    pub cleartext_count: usize,
    pub is_browser: bool,
    pub is_script_agent: bool,
    pub exceeds_fanout: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct TelemetryMetaItem {
    pub name: String,
    pub path: String,
    pub category: String,
    pub size: u64,
    pub mode_octal: String,
    pub modified_secs: u64,
    pub risk: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct TelemetryCredHandle {
    pub process: String,
    pub pid: String,
    pub filename: String,
    pub trusted: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct TelemetryIntegrity {
    pub persistence_count: usize,
    pub shell_rc_count: usize,
    pub cred_dir_count: usize,
    pub persistence_items: Vec<TelemetryMetaItem>,
    pub shell_rc_items: Vec<TelemetryMetaItem>,
    pub cred_items: Vec<TelemetryMetaItem>,
    pub open_cred_handles: Vec<TelemetryCredHandle>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HostTelemetrySnapshot {
    pub agent_id: String,
    pub hostname: String,
    pub os: String,
    pub arch: String,
    #[serde(default)]
    pub tags: Vec<String>,
    pub updated_at_ms: i64,
    pub interval_secs: u64,
    pub egress_port: u16,
    pub fanout_threshold: usize,
    pub firewall_enabled: Option<bool>,
    pub listeners: Vec<TelemetryListener>,
    pub outbound: Vec<TelemetryOutbound>,
    pub outbound_summary: Vec<TelemetryProcessFanout>,
    pub integrity: TelemetryIntegrity,
}

pub struct TelemetryInput<'a> {
    pub agent_id: &'a str,
    pub hostname: &'a str,
    pub tags: &'a [String],
    pub interval_secs: u64,
    pub policy: &'a WatchPolicy<'a>,
    pub firewall_enabled: Option<bool>,
    pub raw_listeners: &'a [(String, String, String, u16, bool)],
    pub listening_ports: &'a BTreeSet<u16>,
    pub sockets: &'a [ActiveSocket],
    pub persistence: &'a MetaSnapshot,
    pub shell_rcs: &'a MetaSnapshot,
    pub cred_dir: &'a MetaSnapshot,
    pub cred_handles: &'a [TelemetryCredHandle],
    pub listener_first_seen: &'a ListenerSeenMap,
    pub conn_first_seen: &'a ConnSeenMap,
}

fn is_sensitive_local_port(port: u16) -> Option<&'static str> {
    match port {
        11434 => Some("Ollama local LLM API"),
        6379 => Some("Redis port"),
        5432 => Some("PostgreSQL port"),
        3306 => Some("MySQL port"),
        27017 => Some("MongoDB port"),
        9200 => Some("Elasticsearch port"),
        2375 => Some("Unencrypted Docker API"),
        5900 => Some("VNC remote desktop"),
        _ => None,
    }
}

fn listener_risk_rank(risk: &str) -> u8 {
    match risk {
        "high" => 0,
        "medium" => 1,
        _ => 2,
    }
}

fn conn_risk_rank(risk: &str) -> u8 {
    match risk {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        _ => 3,
    }
}

/// Pure parser returning deduplicated `(process, pid, bind_addr, port, is_wildcard)` from `lsof -nP -iTCP -sTCP:LISTEN`.
pub fn parse_all_listeners(output: &str) -> Vec<(String, String, String, u16, bool)> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for line in output.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 9 {
            continue;
        }
        let proc_name = clean_proc_name(cols[0]);
        let pid = cols[1];
        let name_field = cols.iter().rev().nth(1).copied().unwrap_or_default();
        let Some((bind_ip, port)) = split_host_port(name_field) else {
            continue;
        };
        let is_wildcard = name_field.starts_with("*:")
            || name_field.starts_with("0.0.0.0:")
            || name_field.starts_with("[::]:")
            || bind_ip == "*"
            || bind_ip == "0.0.0.0"
            || bind_ip == "::";
        let norm_bind = if is_wildcard {
            "*".to_string()
        } else {
            bind_ip
        };
        let key = (proc_name.clone(), pid.to_string(), norm_bind.clone(), port);
        if seen.insert(key) {
            out.push((proc_name, pid.to_string(), norm_bind, port, is_wildcard));
        }
    }
    out
}

/// Pure parser returning deduplicated `(process, pid, bind_addr, port, is_wildcard)` from Linux `ss -tlnpH`.
pub fn parse_ss_all_listeners(output: &str) -> Vec<(String, String, String, u16, bool)> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for line in output.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let Some((ip, port)) = split_host_port(cols[3]) else {
            continue;
        };
        let is_wildcard = ip == "*" || ip == "0.0.0.0" || ip == "::" || ip == "[::]";
        let norm_bind = if is_wildcard { "*".to_string() } else { ip };
        let (proc_name, pid) = cols
            .get(5)
            .map(|f| parse_ss_process(f))
            .unwrap_or_else(|| ("unknown".to_string(), String::new()));
        let key = (proc_name.clone(), pid.clone(), norm_bind.clone(), port);
        if seen.insert(key) {
            out.push((proc_name, pid, norm_bind, port, is_wildcard));
        }
    }
    out
}

fn meta_snapshot_to_items(snap: &MetaSnapshot, category: &str) -> Vec<TelemetryMetaItem> {
    let mut items = Vec::with_capacity(snap.len());
    for (path, m) in snap {
        let name = Path::new(path)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| path.clone());
        let perm = m.mode & 0o777;
        let is_world_or_group_readable = (perm & 0o044) != 0;
        let risk = if category == "cred_dir"
            && (name.contains(".bak")
                || ((name.starts_with("id_") || name.contains("credentials"))
                    && !name.ends_with(".pub")
                    && is_world_or_group_readable))
        {
            "high"
        } else {
            "normal"
        };
        items.push(TelemetryMetaItem {
            name,
            path: path.clone(),
            category: category.to_string(),
            size: m.len,
            mode_octal: format!("{perm:04o}"),
            modified_secs: m.modified_secs,
            risk: risk.to_string(),
        });
    }
    items.sort_by(|a, b| {
        let ra = u8::from(a.risk != "high");
        let rb = u8::from(b.risk != "high");
        ra.cmp(&rb).then_with(|| a.name.cmp(&b.name))
    });
    items
}

/// Pure parser returning all open credential file handles (`trusted = true` for ssh/git/etc.).
pub fn parse_all_cred_handles(output: &str) -> Vec<TelemetryCredHandle> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for line in output.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 9 || cols[4] != "REG" {
            continue;
        }
        let process = cols[0];
        let pid = cols[1];
        let Some(full_path) = cols.last().copied() else {
            continue;
        };
        let filename = Path::new(full_path)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| full_path.to_string());
        let key = (process.to_string(), pid.to_string(), filename.clone());
        if seen.insert(key) {
            out.push(TelemetryCredHandle {
                process: process.to_string(),
                pid: pid.to_string(),
                filename,
                trusted: is_legit_cred_tool(process),
            });
        }
    }
    out
}

/// Pure builder producing a structured `HostTelemetrySnapshot` for Hub `/api/v1/host/telemetry`.
pub fn build_host_telemetry(input: &TelemetryInput<'_>) -> HostTelemetrySnapshot {
    let now_ms = chrono::Utc::now().timestamp_millis();
    let mut listeners: Vec<TelemetryListener> = input
        .raw_listeners
        .iter()
        .map(|(process, pid, bind_addr, port, is_wildcard)| {
            let protected = is_protected_port(*port, input.policy.protected_ports);
            let trusted = input
                .policy
                .allowlist
                .is_some_and(|al| al.is_listener_allowed(process, *port));
            let system_daemon = is_system_ephemeral_daemon(process);
            let (risk, note) = if protected {
                ("safe", "MateSec guarded")
            } else if trusted {
                ("safe", "Trusted baseline")
            } else if system_daemon {
                if *is_wildcard {
                    ("medium", "macOS system service")
                } else {
                    ("safe", "macOS system service")
                }
            } else if *is_wildcard {
                ("high", "Exposed to LAN/network")
            } else if let Some(label) = is_sensitive_local_port(*port) {
                ("high", label)
            } else {
                ("safe", "Loopback only")
            };
            let first_seen_ms = input
                .listener_first_seen
                .get(&(process.clone(), pid.clone(), *port))
                .copied()
                .unwrap_or(now_ms);
            TelemetryListener {
                process: process.clone(),
                pid: pid.clone(),
                bind_addr: bind_addr.clone(),
                port: *port,
                exposure: if *is_wildcard { "wildcard" } else { "loopback" }.to_string(),
                protected,
                system_daemon,
                risk: risk.to_string(),
                note: note.to_string(),
                first_seen_ms,
                observed_at_ms: now_ms,
            }
        })
        .collect();
    listeners.sort_by(|a, b| {
        listener_risk_rank(&a.risk)
            .cmp(&listener_risk_rank(&b.risk))
            .then_with(|| a.port.cmp(&b.port))
            .then_with(|| a.process.cmp(&b.process))
    });

    // Aggregate per-process outbound fan-out across non-loopback outbound sockets.
    type FanoutBucket = (BTreeSet<(String, u16)>, usize);
    let mut fanout_agg: BTreeMap<(String, String), FanoutBucket> = BTreeMap::new();
    for s in input.sockets {
        if is_loopback_ip(&s.remote_ip) || input.listening_ports.contains(&s.local_port) {
            continue;
        }
        let entry = fanout_agg
            .entry((s.process.clone(), s.pid.clone()))
            .or_insert_with(|| (BTreeSet::new(), 0));
        entry.0.insert((s.remote_ip.clone(), s.remote_port));
        if s.remote_port == 80 {
            entry.1 += 1;
        }
    }

    let mut outbound_summary: Vec<TelemetryProcessFanout> = fanout_agg
        .iter()
        .map(|((process, pid), (peers, cleartext_count))| {
            let is_browser = is_browser_proc(process);
            let is_script_agent = is_script_or_agent_proc(process);
            let trusted = input
                .policy
                .allowlist
                .is_some_and(|al| al.is_process_allowed(process));
            let exceeds_fanout = input.policy.fanout_threshold > 0
                && !is_browser
                && !trusted
                && peers.len() >= input.policy.fanout_threshold;
            let sample_ports: Vec<u16> = peers
                .iter()
                .map(|(_, p)| *p)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .take(6)
                .collect();
            TelemetryProcessFanout {
                process: process.clone(),
                pid: pid.clone(),
                peer_count: peers.len(),
                sample_ports,
                cleartext_count: *cleartext_count,
                is_browser,
                is_script_agent,
                exceeds_fanout,
            }
        })
        .collect();
    outbound_summary.sort_by(|a, b| {
        b.exceeds_fanout
            .cmp(&a.exceeds_fanout)
            .then_with(|| b.peer_count.cmp(&a.peer_count))
            .then_with(|| a.process.cmp(&b.process))
    });
    outbound_summary.truncate(30);

    let exceeds_set: HashSet<(String, String)> = outbound_summary
        .iter()
        .filter(|item| item.exceeds_fanout)
        .map(|item| (item.process.clone(), item.pid.clone()))
        .collect();

    let mut outbound = Vec::new();
    for s in input.sockets {
        let remote_loopback = is_loopback_ip(&s.remote_ip);
        let via_egress = s.remote_port == input.policy.egress_port
            || s.local_port == input.policy.egress_port
            || s.remote_port == 11435
            || s.local_port == 11435;
        if remote_loopback && !via_egress {
            continue;
        }
        let is_inbound = input.listening_ports.contains(&s.local_port);
        let direction = if is_inbound { "inbound" } else { "outbound" };

        let trusted_conn = input.policy.allowlist.is_some_and(|al| {
            if is_inbound {
                al.is_listener_allowed(&s.process, s.local_port)
            } else {
                al.is_process_allowed(&s.process)
            }
        });
        let (risk, risk_reason) = if via_egress {
            ("normal", "Routed via MateSec proxy".to_string())
        } else if trusted_conn {
            ("normal", "Trusted baseline".to_string())
        } else if !is_inbound && is_suspicious_c2_port(s.remote_port) {
            (
                "critical",
                format!("Suspicious C2/reverse-shell port {}", s.remote_port),
            )
        } else if !is_inbound && s.remote_ip == "169.254.169.254" {
            ("critical", "Cloud metadata SSRF target".to_string())
        } else if is_inbound
            && !is_protected_port(s.local_port, input.policy.protected_ports)
            && !is_system_ephemeral_daemon(&s.process)
        {
            (
                "high",
                format!("Direct inbound on unprotected port {}", s.local_port),
            )
        } else if !is_inbound && is_script_or_agent_proc(&s.process) && s.remote_port == 80 {
            (
                "high",
                format!("Cleartext HTTP :80 bypassing :{}", input.policy.egress_port),
            )
        } else if !is_inbound && is_script_or_agent_proc(&s.process) {
            (
                "medium",
                format!("Bypassing egress proxy :{}", input.policy.egress_port),
            )
        } else if !is_inbound && exceeds_set.contains(&(s.process.clone(), s.pid.clone())) {
            ("medium", "High outbound peer fan-out".to_string())
        } else {
            ("normal", "Normal".to_string())
        };

        let first_seen_ms = input
            .conn_first_seen
            .get(&(
                s.process.clone(),
                s.pid.clone(),
                s.local_port,
                s.remote_ip.clone(),
                s.remote_port,
            ))
            .copied()
            .unwrap_or(now_ms);
        outbound.push(TelemetryOutbound {
            direction: direction.to_string(),
            process: s.process.clone(),
            pid: s.pid.clone(),
            local_addr: s.local_ip.clone(),
            local_port: s.local_port,
            remote_ip: s.remote_ip.clone(),
            remote_port: s.remote_port,
            via_egress,
            risk: risk.to_string(),
            risk_reason,
            first_seen_ms,
            observed_at_ms: now_ms,
        });
    }
    outbound.sort_by(|a, b| {
        conn_risk_rank(&a.risk)
            .cmp(&conn_risk_rank(&b.risk))
            .then_with(|| a.process.cmp(&b.process))
            .then_with(|| a.remote_ip.cmp(&b.remote_ip))
    });
    outbound.truncate(200);

    let persistence_items = meta_snapshot_to_items(input.persistence, "persistence");
    let shell_rc_items = meta_snapshot_to_items(input.shell_rcs, "shell_rc");
    let cred_items = meta_snapshot_to_items(input.cred_dir, "cred_dir");

    HostTelemetrySnapshot {
        agent_id: input.agent_id.to_string(),
        hostname: input.hostname.to_string(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        tags: input.tags.to_vec(),
        updated_at_ms: chrono::Utc::now().timestamp_millis(),
        interval_secs: input.interval_secs,
        egress_port: input.policy.egress_port,
        fanout_threshold: input.policy.fanout_threshold,
        firewall_enabled: input.firewall_enabled,
        listeners,
        outbound,
        outbound_summary,
        integrity: TelemetryIntegrity {
            persistence_count: persistence_items.len(),
            shell_rc_count: shell_rc_items.len(),
            cred_dir_count: cred_items.len(),
            persistence_items,
            shell_rc_items,
            cred_items,
            open_cred_handles: input.cred_handles.to_vec(),
        },
    }
}

fn detect_firewall_enabled() -> Option<bool> {
    if cfg!(target_os = "macos") {
        if let Ok(out) = Command::new("/usr/libexec/ApplicationFirewall/socketfilterfw")
            .arg("--getglobalstate")
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
            if text.contains("enabled") {
                return Some(true);
            }
            if text.contains("disabled") {
                return Some(false);
            }
        }
    }
    None
}

fn capture_all_cred_handles(dirs: &[PathBuf]) -> Vec<TelemetryCredHandle> {
    let existing: Vec<&PathBuf> = dirs.iter().filter(|d| d.is_dir()).collect();
    if existing.is_empty() {
        return Vec::new();
    }
    let mut cmd = Command::new("lsof");
    cmd.args(["-nP"]);
    for d in existing {
        cmd.arg("+d").arg(d);
    }
    if let Ok(out) = cmd.output() {
        return parse_all_cred_handles(&String::from_utf8_lossy(&out.stdout));
    }
    Vec::new()
}

fn capture_raw_listeners() -> Vec<(String, String, String, u16, bool)> {
    if cfg!(target_os = "macos") {
        if let Ok(out) = Command::new("lsof")
            .args(["-nP", "-iTCP", "-sTCP:LISTEN"])
            .output()
        {
            return parse_all_listeners(&String::from_utf8_lossy(&out.stdout));
        }
    } else if cfg!(target_os = "linux") {
        if let Ok(out) = Command::new("ss").args(["-tlnpH"]).output() {
            return parse_ss_all_listeners(&String::from_utf8_lossy(&out.stdout));
        }
    }
    Vec::new()
}

fn attach_agent_headers(
    mut builder: hyper::http::request::Builder,
    auth: Option<&AgentAuth>,
) -> hyper::http::request::Builder {
    if let Some(a) = auth {
        if !a.agent_id.is_empty() && !a.agent_secret.is_empty() {
            builder = builder
                .header("X-MateSec-Agent-Id", a.agent_id.as_str())
                .header("X-MateSec-Agent-Key", a.agent_secret.as_str());
        }
    }
    builder
}

async fn hub_post_json(
    hub_url: &str,
    path: &str,
    body: String,
    auth: Option<&AgentAuth>,
) -> Option<String> {
    let base = hub_url.trim_end_matches('/');
    let url = format!("{base}{path}");
    let uri = url.parse::<Uri>().ok()?;
    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let req = attach_agent_headers(
        Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(CONTENT_TYPE, "application/json"),
        auth,
    )
    .body(Full::new(Bytes::from(body)))
    .ok()?;
    let resp = tokio::time::timeout(Duration::from_secs(4), client.request(req))
        .await
        .ok()?
        .ok()?;
    let bytes = resp.into_body().collect().await.ok()?.to_bytes();
    Some(String::from_utf8_lossy(&bytes).to_string())
}

async fn hub_get_json(
    hub_url: &str,
    path: &str,
    auth: Option<&AgentAuth>,
) -> Option<serde_json::Value> {
    let base = hub_url.trim_end_matches('/');
    let url = format!("{base}{path}");
    let uri = url.parse::<Uri>().ok()?;
    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let req = attach_agent_headers(Request::builder().method(Method::GET).uri(uri), auth)
        .body(Full::new(Bytes::new()))
        .ok()?;
    let resp = tokio::time::timeout(Duration::from_secs(4), client.request(req))
        .await
        .ok()?
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let bytes = resp.into_body().collect().await.ok()?.to_bytes();
    serde_json::from_slice(&bytes).ok()
}

async fn push_telemetry_to_hub(
    hub_url: &str,
    snapshot: &HostTelemetrySnapshot,
    auth: Option<&AgentAuth>,
) {
    let Ok(body) = serde_json::to_string(snapshot) else {
        return;
    };
    let _ = hub_post_json(hub_url, "/api/v1/host/telemetry", body, auth).await;
}

async fn fetch_host_allowlist(
    hub_url: &str,
    hostname: &str,
    auth: Option<&AgentAuth>,
) -> Option<HostAllowlist> {
    let val = hub_get_json(
        hub_url,
        &format!("/api/v1/host/allowlist?hostname={hostname}"),
        auth,
    )
    .await?;
    Some(HostAllowlist::from_entries_json(&val))
}

async fn poll_and_execute_host_commands(
    hub_url: &str,
    agent_id: &str,
    hostname: &str,
    auth: Option<&AgentAuth>,
    allowlist: &mut HostAllowlist,
    json: bool,
) {
    let Some(parsed) = hub_get_json(
        hub_url,
        &format!("/api/v1/control/commands?agent_id={agent_id}&plane=host"),
        auth,
    )
    .await
    else {
        return;
    };
    let Some(cmds) = parsed.get("commands").and_then(|v| v.as_array()) else {
        return;
    };
    for cmd in cmds {
        let kind = cmd.get("type").and_then(|v| v.as_str()).unwrap_or_default();
        let payload_str = cmd
            .get("payload_json")
            .and_then(|v| v.as_str())
            .unwrap_or("{}");
        let payload: serde_json::Value = serde_json::from_str(payload_str).unwrap_or_default();
        let action_id = payload
            .get("action_id")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();

        match kind {
            "COMMAND_TYPE_HOST_ALLOWLIST_SYNC" => {
                if let Some(next) = fetch_host_allowlist(hub_url, hostname, auth).await {
                    *allowlist = next;
                    if !json {
                        println!("[watch-host] Synced trusted host baseline allowlist from Hub.");
                    }
                }
            }
            "COMMAND_TYPE_HOST_AUDIT_PROBE" => {
                let report = collect_host_audit_report(true).await;
                let score = report.score;
                let count = report.findings.len();
                if let Ok(body) = serde_json::to_string(&report) {
                    let _ = hub_post_json(hub_url, "/api/v1/host/audit-result", body, auth).await;
                }
                if !action_id.is_empty() {
                    let res = serde_json::json!({
                        "action_id": action_id,
                        "ok": true,
                        "message": format!("score={score}/100 findings={count}"),
                    })
                    .to_string();
                    let _ = hub_post_json(hub_url, "/api/v1/host/action-result", res, auth).await;
                }
                if !json {
                    println!("[watch-host] Completed remote audit probe: score={score}/100 findings={count}");
                }
            }
            "COMMAND_TYPE_HOST_KILL_PID" => {
                let pid = payload.get("pid").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                let process = payload
                    .get("process")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default();
                let (ok, message) = match execute_host_kill(pid, process) {
                    Ok(msg) => (true, msg),
                    Err(err) => (false, err),
                };
                if !action_id.is_empty() {
                    let res = serde_json::json!({
                        "action_id": action_id,
                        "ok": ok,
                        "message": message,
                    })
                    .to_string();
                    let _ = hub_post_json(hub_url, "/api/v1/host/action-result", res, auth).await;
                }
                if !json {
                    println!("[watch-host] Remote kill action ({pid}/{process}): ok={ok} — {message}");
                }
            }
            _ => {}
        }
    }
}

fn capture_cred_openers(dirs: &[PathBuf]) -> Vec<BypassAlert> {
    let existing: Vec<&PathBuf> = dirs.iter().filter(|d| d.is_dir()).collect();
    if existing.is_empty() {
        return Vec::new();
    }
    let mut cmd = Command::new("lsof");
    cmd.args(["-nP"]);
    for d in existing {
        cmd.arg("+d").arg(d);
    }
    if let Ok(out) = cmd.output() {
        return parse_cred_openers(&String::from_utf8_lossy(&out.stdout));
    }
    Vec::new()
}

fn capture_established() -> Vec<ActiveSocket> {
    if cfg!(target_os = "macos") {
        if let Ok(out) = Command::new("lsof")
            .args(["-nP", "-iTCP", "-sTCP:ESTABLISHED"])
            .output()
        {
            return parse_established_sockets(&String::from_utf8_lossy(&out.stdout));
        }
    } else if cfg!(target_os = "linux") {
        if let Ok(out) = Command::new("ss")
            .args(["-tnpH", "state", "established"])
            .output()
        {
            return parse_ss_established_sockets(&String::from_utf8_lossy(&out.stdout));
        }
    }
    Vec::new()
}

fn alert_severity_id(sev: &str) -> i32 {
    match sev {
        "critical" => 5,
        "high" => 4,
        "medium" => 3,
        _ => 2,
    }
}

async fn push_alert_to_hub(
    hub_url: &str,
    agent_id: &str,
    ev: &OcsfSecurityEvent,
    auth: Option<&AgentAuth>,
) {
    let body = serde_json::json!({
        "agent_id": agent_id,
        "events": [ev],
    })
    .to_string();
    let _ = hub_post_json(hub_url, "/api/v1/events", body, auth).await;
}

fn default_watch_targets(
    watch_persistence: bool,
    extra_watch_dirs: &[PathBuf],
) -> (Vec<PathBuf>, Vec<PathBuf>, Vec<PathBuf>) {
    let mut persistence_dirs: Vec<PathBuf> = extra_watch_dirs.to_vec();
    let mut shell_rcs = Vec::new();
    let mut cred_dirs = Vec::new();

    if watch_persistence {
        if let Ok(home) = std::env::var("HOME") {
            let home_path = PathBuf::from(home);
            if cfg!(target_os = "macos") {
                persistence_dirs.push(home_path.join("Library/LaunchAgents"));
            } else if cfg!(target_os = "linux") {
                persistence_dirs.push(home_path.join(".config/systemd/user"));
            }
            for rc in [".zshrc", ".zprofile", ".bashrc", ".bash_profile"] {
                shell_rcs.push(home_path.join(rc));
            }
            for cd in [".ssh", ".aws", ".kube"] {
                cred_dirs.push(home_path.join(cd));
            }
        }
    }

    (persistence_dirs, shell_rcs, cred_dirs)
}

async fn emit_alert(
    alert: &BypassAlert,
    agent_id: &str,
    hostname: &str,
    store: &AuditStore,
    hub: Option<&str>,
    auth: Option<&AgentAuth>,
    json: bool,
) {
    let (mitre_tactic, mitre_technique) = mitre_for_kind(&alert.kind);
    let ev = OcsfSecurityEvent::new(
        agent_id.to_string(),
        format!("HostWatch: {}", alert.id),
        alert.summary.clone(),
        alert_severity_id(&alert.severity),
        alert.remote_ip.clone(),
        format!("{hostname}:{}", alert.local_port),
        format!(
            "pid-{}",
            if alert.pid.is_empty() {
                "0"
            } else {
                &alert.pid
            }
        ),
        alert.process.clone(),
        MateSecExtension {
            action: "warn".to_string(),
            engine_stage: "host_watch".to_string(),
            decision_latency_us: 0,
            matched_rules: vec![alert.id.clone()],
            matched_tags: vec![alert.kind.clone()],
            request_method: "WATCH".to_string(),
            request_path: format!(":{}", alert.local_port),
            mcp_method: String::new(),
            mcp_tool: String::new(),
            honey_loot_triggered: false,
            session_isolated: false,
            req_rate_rpm: 0,
            bundle_version: env!("CARGO_PKG_VERSION").to_string(),
            mitre_tactic: mitre_tactic.to_string(),
            mitre_technique: mitre_technique.to_string(),
            owasp_llm: String::new(),
        },
    );
    let _ = store.record_event(&ev);
    if let Some(hub_url) = hub {
        push_alert_to_hub(hub_url, agent_id, &ev, auth).await;
    }
    if json {
        println!("{}", serde_json::to_string(alert).unwrap_or_default());
    } else {
        println!(
            "[watch-host][{:<8}] {} | {}",
            alert.severity.to_ascii_uppercase(),
            alert.id,
            alert.summary
        );
    }
}

pub async fn run_watch_host(cfg: WatchHostConfig) -> Result<()> {
    run_watch_host_with_shutdown(cfg, async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await
}

pub async fn run_watch_host_with_shutdown<S>(cfg: WatchHostConfig, shutdown: S) -> Result<()>
where
    S: Future<Output = ()> + Send,
{
    let store = match cfg.db {
        Some(ref p) => AuditStore::open(p)?,
        None => {
            let layout = PathLayout::default_layout();
            let _ = layout.ensure_dirs();
            AuditStore::open(&layout.db_path()).or_else(|_| AuditStore::open_in_memory())?
        }
    };

    let hostname = std::env::var("HOSTNAME")
        .or_else(|_| {
            Command::new("hostname")
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        })
        .unwrap_or_else(|_| "local-host".to_string());

    let init_listeners = capture_raw_listeners();
    let mut baseline_wildcards = BTreeMap::new();
    for (proc_name, pid, _, port, is_wildcard) in &init_listeners {
        if *is_wildcard {
            baseline_wildcards
                .entry((proc_name.clone(), *port))
                .or_insert_with(|| pid.clone());
        }
    }
    let (persistence_dirs, shell_rcs, cred_dirs) =
        default_watch_targets(cfg.watch_persistence, &cfg.extra_watch_dirs);
    let mut persistence_baseline = snapshot_dirs_meta(&persistence_dirs);
    let mut shell_rc_baseline = snapshot_files_meta(&shell_rcs);
    let mut cred_dir_baseline = snapshot_dirs_meta(&cred_dirs);

    if !cfg.json {
        println!(
            "[watch-host] Started on {hostname} (interval={}s, baseline_wildcards={}, persistence_files={}, shell_rcs={}, cred_files={}, fanout_threshold={}, egress_port={})",
            cfg.interval_secs.max(1),
            baseline_wildcards.len(),
            persistence_baseline.len(),
            shell_rc_baseline.len(),
            cred_dir_baseline.len(),
            cfg.fanout_threshold,
            cfg.egress_port
        );
    }

    let agent_id = cfg
        .agent_id_override
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("watch-{hostname}"));
    let mut auth = cfg.pre_auth.clone();
    if auth.is_none() {
        if let Some(ref hub_url) = cfg.hub {
            let token = cfg
                .join_token
                .clone()
                .or_else(|| std::env::var("MATESEC_JOIN_TOKEN").ok())
                .unwrap_or_default();
            if let Ok(reg) = register_with_hub(
                hub_url,
                &agent_id,
                &hostname,
                env!("CARGO_PKG_VERSION"),
                "",
                &token,
                "active",
            )
            .await
            {
                if let Some(secret) = reg.get("agent_secret").and_then(|v| v.as_str()) {
                    if !secret.is_empty() {
                        auth = Some(AgentAuth {
                            agent_id: agent_id.clone(),
                            agent_secret: secret.to_string(),
                        });
                    }
                }
            }
        }
    }

    let mut allowlist = if let Some(ref hub_url) = cfg.hub {
        fetch_host_allowlist(hub_url, &hostname, auth.as_ref())
            .await
            .unwrap_or_default()
    } else {
        HostAllowlist::default()
    };
    let mut last_allowlist_sync = Instant::now();

    let mut cooldowns: HashMap<String, Instant> = HashMap::new();
    let mut active_stateful_keys: HashSet<String> = HashSet::new();
    let mut listener_first_seen: ListenerSeenMap = HashMap::new();
    let mut conn_first_seen: ConnSeenMap = HashMap::new();
    let mut cached_fw: Option<bool> = detect_firewall_enabled();
    let mut last_fw_check = Instant::now();
    let mut interval = tokio::time::interval(Duration::from_secs(cfg.interval_secs.max(1)));
    let mut fim_interval = tokio::time::interval(Duration::from_millis(250));
    fim_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                if !cfg.json {
                    println!("[watch-host] Stopping cleanly.");
                }
                break;
            }
            _ = fim_interval.tick() => {
                let mut fim_alerts = Vec::new();
                if !persistence_dirs.is_empty() {
                    let cur = snapshot_dirs_meta(&persistence_dirs);
                    let diff = diff_meta_snapshots("persistence", "critical", &persistence_baseline, &cur);
                    if !diff.is_empty() {
                        persistence_baseline = cur;
                        fim_alerts.extend(diff);
                    }
                }
                if !shell_rcs.is_empty() {
                    let cur = snapshot_files_meta(&shell_rcs);
                    let diff = diff_meta_snapshots("shell_rc", "high", &shell_rc_baseline, &cur);
                    if !diff.is_empty() {
                        shell_rc_baseline = cur;
                        fim_alerts.extend(diff);
                    }
                }
                if !cred_dirs.is_empty() {
                    let cur = snapshot_dirs_meta(&cred_dirs);
                    let diff = diff_meta_snapshots("cred_dir", "critical", &cred_dir_baseline, &cur);
                    if !diff.is_empty() {
                        cred_dir_baseline = cur;
                        fim_alerts.extend(diff);
                    }
                }
                for alert in fim_alerts {
                    emit_alert(
                        &alert,
                        &agent_id,
                        &hostname,
                        &store,
                        cfg.hub.as_deref(),
                        auth.as_ref(),
                        cfg.json,
                    )
                    .await;
                }
            }
            _ = interval.tick() => {
                if let Some(ref hub_url) = cfg.hub {
                    if last_allowlist_sync.elapsed() >= Duration::from_secs(15) {
                        if let Some(next) = fetch_host_allowlist(hub_url, &hostname, auth.as_ref()).await {
                            allowlist = next;
                        }
                        last_allowlist_sync = Instant::now();
                    }
                    poll_and_execute_host_commands(
                        hub_url,
                        &agent_id,
                        &hostname,
                        auth.as_ref(),
                        &mut allowlist,
                        cfg.json,
                    )
                    .await;
                }

                let policy = WatchPolicy {
                    egress_port: cfg.egress_port,
                    protected_ports: &cfg.protected_ports,
                    fanout_threshold: cfg.fanout_threshold,
                    allowlist: Some(&allowlist),
                };

                let raw_listeners = capture_raw_listeners();
                let mut current_wildcards: BTreeMap<(String, u16), String> = BTreeMap::new();
                let mut listening_ports: BTreeSet<u16> = BTreeSet::new();
                for (proc_name, pid, _, port, is_wildcard) in &raw_listeners {
                    listening_ports.insert(*port);
                    if *is_wildcard {
                        current_wildcards
                            .entry((proc_name.clone(), *port))
                            .or_insert_with(|| pid.clone());
                    }
                }
                let sockets = capture_established();
                let mut alerts = detect_bypass_alerts(
                    &baseline_wildcards,
                    &current_wildcards,
                    &listening_ports,
                    &sockets,
                    &policy,
                );

                // Metadata-only integrity checks run on the 250ms fast FIM tick above.
                let cred_handles = if !cred_dirs.is_empty() {
                    let handles = capture_all_cred_handles(&cred_dirs);
                    alerts.extend(capture_cred_openers(&cred_dirs));
                    handles
                } else {
                    Vec::new()
                };

                if let Some(ref hub_url) = cfg.hub {
                    let tick_ms = chrono::Utc::now().timestamp_millis();
                    let mut active_l_keys = HashSet::new();
                    for (proc_name, pid, _, port, _) in &raw_listeners {
                        let k = (proc_name.clone(), pid.clone(), *port);
                        listener_first_seen.entry(k.clone()).or_insert(tick_ms);
                        active_l_keys.insert(k);
                    }
                    listener_first_seen.retain(|k, _| active_l_keys.contains(k));

                    let mut active_c_keys = HashSet::new();
                    for s in &sockets {
                        let k = (
                            s.process.clone(),
                            s.pid.clone(),
                            s.local_port,
                            s.remote_ip.clone(),
                            s.remote_port,
                        );
                        conn_first_seen.entry(k.clone()).or_insert(tick_ms);
                        active_c_keys.insert(k);
                    }
                    conn_first_seen.retain(|k, _| active_c_keys.contains(k));

                    if last_fw_check.elapsed() >= Duration::from_secs(30) {
                        cached_fw = detect_firewall_enabled();
                        last_fw_check = Instant::now();
                    }
                    let snapshot = build_host_telemetry(&TelemetryInput {
                        agent_id: &agent_id,
                        hostname: &hostname,
                        tags: &cfg.tags,
                        interval_secs: cfg.interval_secs.max(1),
                        policy: &policy,
                        firewall_enabled: cached_fw,
                        raw_listeners: &raw_listeners,
                        listening_ports: &listening_ports,
                        sockets: &sockets,
                        persistence: &persistence_baseline,
                        shell_rcs: &shell_rc_baseline,
                        cred_dir: &cred_dir_baseline,
                        cred_handles: &cred_handles,
                        listener_first_seen: &listener_first_seen,
                        conn_first_seen: &conn_first_seen,
                    });
                    push_telemetry_to_hub(hub_url, &snapshot, auth.as_ref()).await;
                }

                let mut current_stateful_keys = HashSet::new();
                let now = Instant::now();
                for alert in alerts {
                    if is_stateful_alert_kind(&alert.kind) {
                        current_stateful_keys.insert(alert.dedup_key.clone());
                        if !active_stateful_keys.insert(alert.dedup_key.clone()) {
                            continue;
                        }
                    } else if matches!(alert.kind.as_str(), "persistence_change" | "shell_rc_change" | "cred_dir_change") {
                        // Baseline already advanced; always emit once.
                    } else if let Some(prev) = cooldowns.get(&alert.dedup_key) {
                        if now.duration_since(*prev) < Duration::from_secs(60) {
                            continue;
                        }
                        cooldowns.insert(alert.dedup_key.clone(), now);
                    } else {
                        cooldowns.insert(alert.dedup_key.clone(), now);
                    }

                    emit_alert(
                        &alert,
                        &agent_id,
                        &hostname,
                        &store,
                        cfg.hub.as_deref(),
                        auth.as_ref(),
                        cfg.json,
                    )
                    .await;
                }
                active_stateful_keys.retain(|k| current_stateful_keys.contains(k));

                if cfg.once {
                    break;
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_rapportd_ephemeral_and_detects_real_sidedoor_with_pid() {
        let listen_sample = "\
COMMAND   PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME
ControlCe 100 mate   9u   IPv4 0x1    0t0      TCP *:7000 (LISTEN)
rapportd  200 mate   13u  IPv4 0x2    0t0      TCP *:53664 (LISTEN)
python3   300 mate   14u  IPv4 0x3    0t0      TCP *:19876 (LISTEN)
";
        let mut base = BTreeMap::new();
        base.insert(("ControlCe".to_string(), 7000), "100".to_string());
        let (cur, listen_ports) = parse_listening_snapshot(listen_sample);
        assert_eq!(cur.get(&("python3".to_string(), 19876)).map(String::as_str), Some("300"));
        assert!(listen_ports.contains(&53664));

        let est_sample = "\
COMMAND   PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME
rapportd  200 mate   10u  IPv4 0x1    0t0      TCP 192.168.1.5:53664->192.168.1.88:55123 (ESTABLISHED)
taiyi-des 999 mate   10u  IPv4 0x2    0t0      TCP 192.168.1.5:27425->192.168.1.88:55123 (ESTABLISHED)
";
        let mut all_ports = listen_ports;
        all_ports.insert(27425);
        let sockets = parse_established_sockets(est_sample);
        let policy = WatchPolicy {
            egress_port: 18123,
            protected_ports: &[11435],
            fanout_threshold: 15,
            allowlist: None,
        };
        let alerts = detect_bypass_alerts(&base, &cur, &all_ports, &sockets, &policy);
        assert!(!alerts.iter().any(|a| a.id.contains("53664")));
        assert!(alerts
            .iter()
            .any(|a| a.id == "WATCH_NEW_SIDEDOOR_19876" && a.pid == "300" && a.severity == "high"));
        assert!(alerts
            .iter()
            .any(|a| a.id == "WATCH_INBOUND_BYPASS_27425" && a.severity == "high"));
    }

    #[test]
    fn detects_high_fanout_cleartext_and_suspicious_c2_port() {
        let mut sockets = Vec::new();
        for i in 1..=16 {
            sockets.push(ActiveSocket {
                process: "baidunetd".into(),
                pid: "3266".into(),
                local_ip: "198.18.0.1".into(),
                local_port: 50000 + i,
                remote_ip: format!("203.0.113.{i}"),
                remote_port: 18000,
            });
        }
        // Browser fan-out should be ignored.
        for i in 1..=20 {
            sockets.push(ActiveSocket {
                process: "Google".into(),
                pid: "22151".into(),
                local_ip: "198.18.0.1".into(),
                local_port: 51000 + i,
                remote_ip: format!("198.51.100.{i}"),
                remote_port: 443,
            });
        }
        sockets.push(ActiveSocket {
            process: "curl".into(),
            pid: "888".into(),
            local_ip: "192.168.1.5".into(),
            local_port: 55200,
            remote_ip: "169.254.169.254".into(),
            remote_port: 80,
        });
        sockets.push(ActiveSocket {
            process: "python3".into(),
            pid: "777".into(),
            local_ip: "192.168.1.5".into(),
            local_port: 55201,
            remote_ip: "93.184.216.34".into(),
            remote_port: 80,
        });
        sockets.push(ActiveSocket {
            process: "mystery".into(),
            pid: "666".into(),
            local_ip: "192.168.1.5".into(),
            local_port: 55202,
            remote_ip: "198.51.100.99".into(),
            remote_port: 4444,
        });

        let policy = WatchPolicy {
            egress_port: 18123,
            protected_ports: &[],
            fanout_threshold: 15,
            allowlist: None,
        };
        let alerts = detect_bypass_alerts(
            &BTreeMap::new(),
            &BTreeMap::new(),
            &BTreeSet::new(),
            &sockets,
            &policy,
        );
        assert!(alerts
            .iter()
            .any(|a| a.id == "WATCH_OUTBOUND_FANOUT_baidunetd" && a.severity == "medium"));
        assert!(!alerts.iter().any(|a| a.id == "WATCH_OUTBOUND_FANOUT_Google"));
        assert!(alerts
            .iter()
            .any(|a| a.id == "WATCH_OUTBOUND_METADATA_SSRF" && a.severity == "critical"));
        assert!(alerts
            .iter()
            .any(|a| a.id == "WATCH_CLEARTEXT_HTTP_python3" && a.severity == "high"));
        assert!(alerts
            .iter()
            .any(|a| a.id == "WATCH_SUSPICIOUS_PORT_4444" && a.severity == "critical"));
    }

    #[test]
    fn diffs_persistence_shell_rc_and_cred_metadata_without_reading_contents() {
        let mut base = BTreeMap::new();
        base.insert(
            "/Users/demo/Library/LaunchAgents/a.plist".into(),
            FileMeta {
                modified_secs: 100,
                len: 200,
                mode: 0o644,
            },
        );
        let mut cur = base.clone();
        cur.insert(
            "/Users/demo/Library/LaunchAgents/evil.plist".into(),
            FileMeta {
                modified_secs: 101,
                len: 300,
                mode: 0o644,
            },
        );
        let p_alerts = diff_meta_snapshots("persistence", "critical", &base, &cur);
        assert_eq!(p_alerts.len(), 1);
        assert_eq!(p_alerts[0].id, "WATCH_PERSISTENCE_CHANGED");
        assert_eq!(p_alerts[0].severity, "critical");

        let mut rc_base = BTreeMap::new();
        rc_base.insert(
            "/Users/demo/.zshrc".into(),
            FileMeta {
                modified_secs: 10,
                len: 50,
                mode: 0o644,
            },
        );
        let mut rc_cur = rc_base.clone();
        rc_cur.insert(
            "/Users/demo/.zshrc".into(),
            FileMeta {
                modified_secs: 20,
                len: 90,
                mode: 0o644,
            },
        );
        let rc_alerts = diff_meta_snapshots("shell_rc", "high", &rc_base, &rc_cur);
        assert_eq!(rc_alerts.len(), 1);
        assert_eq!(rc_alerts[0].id, "WATCH_SHELL_RC_MODIFIED");

        let mut cred_base = BTreeMap::new();
        cred_base.insert(
            "/Users/demo/.ssh/id_ed25519".into(),
            FileMeta {
                modified_secs: 10,
                len: 400,
                mode: 0o600,
            },
        );
        let cred_cur = BTreeMap::new(); // removed should not alert for cred_dir
        assert!(diff_meta_snapshots("cred_dir", "critical", &cred_base, &cred_cur).is_empty());
        let mut cred_added = cred_base.clone();
        cred_added.insert(
            "/Users/demo/.ssh/authorized_keys".into(),
            FileMeta {
                modified_secs: 50,
                len: 120,
                mode: 0o600,
            },
        );
        let c_alerts = diff_meta_snapshots("cred_dir", "critical", &cred_base, &cred_added);
        assert_eq!(c_alerts.len(), 1);
        assert_eq!(c_alerts[0].id, "WATCH_CRED_DIR_CHANGED");
    }

    #[test]
    fn detects_unexpected_cred_file_opener_and_ignores_ssh_agent() {
        let sample = "\
COMMAND   PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME
ssh-agent 101 mate   4r   REG  1,15   419      123  /Users/mate/.ssh/id_ed25519
python3   909 mate   5r   REG  1,15   419      123  /Users/mate/.ssh/id_ed25519
zsh       910 mate   cwd  DIR  1,15   480      100  /Users/mate/.ssh
";
        let alerts = parse_cred_openers(sample);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].id, "WATCH_CRED_FILE_OPENED");
        assert_eq!(alerts[0].process, "python3");
        assert_eq!(alerts[0].pid, "909");
        assert!(alerts[0].summary.contains("id_ed25519"));
    }

    #[test]
    fn parses_linux_ss_listening_and_established() {
        let listen_out = "\
LISTEN 0 128 0.0.0.0:19876 0.0.0.0:* users:((\"python3\",pid=4321,fd=3))
LISTEN 0 128 127.0.0.1:8080 0.0.0.0:* users:((\"app\",pid=1111,fd=4))
";
        let (wildcards, ports) = parse_ss_listening_snapshot(listen_out);
        assert_eq!(
            wildcards
                .get(&("python3".to_string(), 19876))
                .map(String::as_str),
            Some("4321")
        );
        assert!(ports.contains(&8080));
        assert!(ports.contains(&19876));

        let est_out = "\
ESTAB 0 0 10.0.0.2:44321 93.184.216.34:443 users:((\"curl\",pid=5555,fd=6))
";
        let sockets = parse_ss_established_sockets(est_out);
        assert_eq!(sockets.len(), 1);
        assert_eq!(sockets[0].process, "curl");
        assert_eq!(sockets[0].pid, "5555");
        assert_eq!(sockets[0].remote_ip, "93.184.216.34");
        assert_eq!(sockets[0].remote_port, 443);
    }

    #[test]
    fn builds_host_telemetry_with_ports_outbound_and_metadata() {
        let listen_out = "\
COMMAND   PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME
taiyi-des 21720 mate  15u  IPv4 0x1    0t0      TCP *:27425 (LISTEN)
ollama    23873 mate   4u  IPv4 0x2    0t0      TCP 127.0.0.1:11434 (LISTEN)
matesec-c 23131 mate  15u  IPv4 0x3    0t0      TCP 127.0.0.1:11435 (LISTEN)
rapportd  21656 mate  13u  IPv4 0x4    0t0      TCP *:49634 (LISTEN)
rapportd  21656 mate  14u  IPv6 0x5    0t0      TCP *:49634 (LISTEN)
";
        let raw_listeners = parse_all_listeners(listen_out);
        assert_eq!(raw_listeners.len(), 4); // IPv4/IPv6 duplicate *:49634 deduplicated

        let listening_ports: BTreeSet<u16> = raw_listeners.iter().map(|l| l.3).collect();
        let mut sockets = vec![
            ActiveSocket {
                process: "codex".into(),
                pid: "23812".into(),
                local_ip: "198.18.0.1".into(),
                local_port: 55001,
                remote_ip: "198.18.0.19".into(),
                remote_port: 443,
            },
            ActiveSocket {
                process: "curl".into(),
                pid: "900".into(),
                local_ip: "127.0.0.1".into(),
                local_port: 55002,
                remote_ip: "127.0.0.1".into(),
                remote_port: 18123,
            },
        ];
        for i in 1..=16 {
            sockets.push(ActiveSocket {
                process: "baidunetd".into(),
                pid: "3266".into(),
                local_ip: "198.18.0.1".into(),
                local_port: 56000 + i,
                remote_ip: format!("203.0.113.{i}"),
                remote_port: 18000,
            });
        }

        let mut persistence = BTreeMap::new();
        persistence.insert(
            "/Users/mate/Library/LaunchAgents/a.plist".into(),
            FileMeta {
                modified_secs: 100,
                len: 420,
                mode: 0o644,
            },
        );
        let mut cred_dir = BTreeMap::new();
        cred_dir.insert(
            "/Users/mate/.ssh/id_ed25519.bak-123".into(),
            FileMeta {
                modified_secs: 90,
                len: 419,
                mode: 0o644,
            },
        );
        let policy = WatchPolicy {
            egress_port: 18123,
            protected_ports: &[],
            fanout_threshold: 15,
            allowlist: None,
        };
        let snap = build_host_telemetry(&TelemetryInput {
            agent_id: "agent-test",
            hostname: "mbp-m3.local",
            tags: &[],
            interval_secs: 3,
            policy: &policy,
            firewall_enabled: Some(false),
            raw_listeners: &raw_listeners,
            listening_ports: &listening_ports,
            sockets: &sockets,
            persistence: &persistence,
            shell_rcs: &BTreeMap::new(),
            cred_dir: &cred_dir,
            cred_handles: &[],
            listener_first_seen: &HashMap::new(),
            conn_first_seen: &HashMap::new(),
        });
        assert_eq!(snap.firewall_enabled, Some(false));
        assert!(snap.listeners.iter().all(|l| l.first_seen_ms > 0 && l.observed_at_ms > 0));
        assert!(snap.outbound.iter().all(|o| o.first_seen_ms > 0 && o.observed_at_ms > 0));
        assert!(snap
            .listeners
            .iter()
            .any(|l| l.port == 27425 && l.risk == "high" && l.exposure == "wildcard"));
        assert!(snap
            .listeners
            .iter()
            .any(|l| l.port == 11434 && l.risk == "high" && l.note.contains("Ollama")));
        assert!(snap
            .listeners
            .iter()
            .any(|l| l.port == 11435 && l.protected && l.risk == "safe"));
        assert!(snap
            .outbound
            .iter()
            .any(|o| o.process == "curl" && o.via_egress && o.risk == "normal"));
        assert!(snap
            .outbound
            .iter()
            .any(|o| o.process == "codex" && !o.via_egress && o.risk == "medium"));
        assert!(snap
            .outbound_summary
            .iter()
            .any(|f| f.process == "baidunetd" && f.exceeds_fanout && f.peer_count == 16));
        assert_eq!(snap.integrity.persistence_count, 1);
        assert_eq!(snap.integrity.cred_items[0].risk, "high");
    }

    #[test]
    fn host_allowlist_suppresses_alerts_and_marks_safe() {
        let mut al = HostAllowlist::default();
        al.process_ports.insert(("wpsclouds".to_string(), 53664));
        al.processes.insert("baidunetd".to_string());

        let policy = WatchPolicy {
            egress_port: 18123,
            protected_ports: &[],
            fanout_threshold: 1,
            allowlist: Some(&al),
        };
        let mut cur = BTreeMap::new();
        cur.insert(("wpsclouds".to_string(), 53664), "58916".to_string());
        let sockets = vec![ActiveSocket {
            process: "baidunetd".into(),
            pid: "3266".into(),
            local_ip: "198.18.0.1".into(),
            local_port: 55000,
            remote_ip: "203.0.113.10".into(),
            remote_port: 18000,
        }];
        let alerts = detect_bypass_alerts(&BTreeMap::new(), &cur, &BTreeSet::new(), &sockets, &policy);
        assert!(alerts.is_empty());

        let raw = vec![("wpsclouds".into(), "58916".into(), "*".into(), 53664, true)];
        let snap = build_host_telemetry(&TelemetryInput {
            agent_id: "agent-test",
            hostname: "mbp-m3.local",
            tags: &[],
            interval_secs: 3,
            policy: &policy,
            firewall_enabled: Some(true),
            raw_listeners: &raw,
            listening_ports: &BTreeSet::new(),
            sockets: &sockets,
            persistence: &BTreeMap::new(),
            shell_rcs: &BTreeMap::new(),
            cred_dir: &BTreeMap::new(),
            cred_handles: &[],
            listener_first_seen: &HashMap::new(),
            conn_first_seen: &HashMap::new(),
        });
        assert_eq!(snap.listeners[0].risk, "safe");
        assert_eq!(snap.listeners[0].note, "Trusted baseline");
        assert_eq!(snap.outbound[0].risk, "normal");
        assert!(!snap.outbound_summary[0].exceeds_fanout);
    }

    #[test]
    fn execute_host_kill_refuses_pid_1_and_self_and_system_daemons() {
        assert!(execute_host_kill(1, "launchd").is_err());
        assert!(execute_host_kill(0, "kernel_task").is_err());
        assert!(execute_host_kill(std::process::id(), "matesec-cli").is_err());
        assert!(execute_host_kill(12345, "WindowServer").is_err());
        assert!(execute_host_kill(12345, "matesec-hub").is_err());
    }
}
