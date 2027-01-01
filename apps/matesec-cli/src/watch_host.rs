//! `matesec-cli watch-host` — real-time side-door listener, outbound anomaly,
//! persistence/credential metadata integrity, and bypass connection watchdog.
//!
//! Runs completely unprivileged (zero `sudo`, zero kernel extensions) and strictly
//! inspects metadata only (NEVER opens or reads contents of user credentials,
//! shell RC files, or LaunchAgent plists).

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
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, UNIX_EPOCH};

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
    pub once: bool,
    pub json: bool,
}

#[derive(Debug, Clone)]
pub struct WatchPolicy<'a> {
    pub egress_port: u16,
    pub protected_ports: &'a [u16],
    pub fanout_threshold: usize,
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

/// Pure parser for macOS `lsof -nP -iTCP -sTCP:ESTABLISHED`.
pub fn parse_established_sockets(output: &str) -> Vec<ActiveSocket> {
    let mut out = Vec::new();
    for line in output.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 9 {
            continue;
        }
        let process = cols[0].to_string();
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

    // 1. Newly opened wildcard side-door listeners (ignoring protected ports & ephemeral OS daemons).
    for ((proc_name, port), pid) in current_wildcards {
        if baseline_wildcards.contains_key(&(proc_name.clone(), *port)) {
            continue;
        }
        if is_protected_port(*port, policy.protected_ports) || is_system_ephemeral_daemon(proc_name)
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
        if is_script_or_agent_proc(&s.process) && s.remote_port != policy.egress_port {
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
            if is_browser_proc(&proc_name) || peers.len() < policy.fanout_threshold {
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

fn capture_listeners() -> (BTreeMap<(String, u16), String>, BTreeSet<u16>) {
    if cfg!(target_os = "macos") {
        if let Ok(out) = Command::new("lsof")
            .args(["-nP", "-iTCP", "-sTCP:LISTEN"])
            .output()
        {
            return parse_listening_snapshot(&String::from_utf8_lossy(&out.stdout));
        }
    } else if cfg!(target_os = "linux") {
        if let Ok(out) = Command::new("ss").args(["-tlnpH"]).output() {
            return parse_ss_listening_snapshot(&String::from_utf8_lossy(&out.stdout));
        }
    }
    (BTreeMap::new(), BTreeSet::new())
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

async fn push_alert_to_hub(hub_url: &str, hostname: &str, ev: &OcsfSecurityEvent) {
    let base = hub_url.trim_end_matches('/');
    let url = format!("{base}/api/v1/events");
    let Ok(uri) = url.parse::<Uri>() else { return };
    let body = serde_json::json!({
        "agent_id": format!("watch-{hostname}"),
        "events": [ev],
    })
    .to_string();
    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    if let Ok(req) = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body)))
    {
        if let Ok(Ok(resp)) = tokio::time::timeout(Duration::from_secs(3), client.request(req)).await
        {
            let _ = resp.into_body().collect().await;
        }
    }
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
    hostname: &str,
    store: &AuditStore,
    hub: Option<&str>,
    json: bool,
) {
    let (mitre_tactic, mitre_technique) = mitre_for_kind(&alert.kind);
    let ev = OcsfSecurityEvent::new(
        format!("watch-{hostname}"),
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
        push_alert_to_hub(hub_url, hostname, &ev).await;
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

    let (baseline_wildcards, _) = capture_listeners();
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

    let policy = WatchPolicy {
        egress_port: cfg.egress_port,
        protected_ports: &cfg.protected_ports,
        fanout_threshold: cfg.fanout_threshold,
    };

    let mut cooldowns: HashMap<String, Instant> = HashMap::new();
    let mut active_stateful_keys: HashSet<String> = HashSet::new();
    let mut interval = tokio::time::interval(Duration::from_secs(cfg.interval_secs.max(1)));

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                if !cfg.json {
                    println!("[watch-host] Stopping cleanly.");
                }
                break;
            }
            _ = interval.tick() => {
                let (current_wildcards, listening_ports) = capture_listeners();
                let sockets = capture_established();
                let mut alerts = detect_bypass_alerts(
                    &baseline_wildcards,
                    &current_wildcards,
                    &listening_ports,
                    &sockets,
                    &policy,
                );

                // Metadata-only integrity checks (advance baselines after alerting so each change fires once).
                if !persistence_dirs.is_empty() {
                    let cur = snapshot_dirs_meta(&persistence_dirs);
                    let diff = diff_meta_snapshots("persistence", "critical", &persistence_baseline, &cur);
                    if !diff.is_empty() {
                        persistence_baseline = cur;
                        alerts.extend(diff);
                    }
                }
                if !shell_rcs.is_empty() {
                    let cur = snapshot_files_meta(&shell_rcs);
                    let diff = diff_meta_snapshots("shell_rc", "high", &shell_rc_baseline, &cur);
                    if !diff.is_empty() {
                        shell_rc_baseline = cur;
                        alerts.extend(diff);
                    }
                }
                if !cred_dirs.is_empty() {
                    let cur = snapshot_dirs_meta(&cred_dirs);
                    let diff = diff_meta_snapshots("cred_dir", "critical", &cred_dir_baseline, &cur);
                    if !diff.is_empty() {
                        cred_dir_baseline = cur;
                        alerts.extend(diff);
                    }
                    alerts.extend(capture_cred_openers(&cred_dirs));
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

                    emit_alert(&alert, &hostname, &store, cfg.hub.as_deref(), cfg.json).await;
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
}
