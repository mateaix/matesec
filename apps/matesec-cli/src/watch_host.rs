//! `matesec-cli watch-host` — real-time side-door listener & bypass connection watchdog.
//!
//! Runs completely unprivileged (zero `sudo`, zero kernel extensions) to detect traffic
//! that bypasses MateSec proxies:
//! 1. Newly opened wildcard listeners (`*:` / `0.0.0.0` / `[::]`) after baseline boot.
//! 2. Established inbound connections hitting unprotected local listening ports.
//! 3. Established outbound connections from scripting/Agent processes (`curl`, `python3`,
//!    `node`, `ollama`, etc.) going directly to external IPs or cloud metadata (`169.254.169.254`)
//!    instead of routing through the local egress proxy.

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
use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct WatchHostConfig {
    pub interval_secs: u64,
    pub hub: Option<String>,
    pub db: Option<PathBuf>,
    pub egress_port: u16,
    pub protected_ports: Vec<u16>,
    pub once: bool,
    pub json: bool,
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

#[derive(Debug, Clone, Serialize)]
pub struct BypassAlert {
    pub id: String,
    pub dedup_key: String,
    pub severity: String, // "critical" | "high" | "medium"
    pub kind: String,     // "new_sidedoor" | "inbound_bypass" | "outbound_bypass"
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

fn is_script_or_agent_proc(proc_name: &str) -> bool {
    let p = proc_name.to_ascii_lowercase();
    matches!(
        p.as_str(),
        "curl" | "wget" | "python" | "python3" | "node" | "ruby" | "bash" | "zsh" | "nc" | "ncat" | "ollama"
    )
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

/// Pure parser returning `(wildcard_listeners, all_listening_ports)` from `lsof -nP -iTCP -sTCP:LISTEN`.
pub fn parse_listening_snapshot(output: &str) -> (BTreeSet<(String, u16)>, BTreeSet<u16>) {
    let mut wildcards = BTreeSet::new();
    let mut all_ports = BTreeSet::new();
    for line in output.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 9 {
            continue;
        }
        let proc_name = cols[0];
        let name_field = cols.iter().rev().nth(1).copied().unwrap_or_default();
        let Some((_, port)) = split_host_port(name_field) else {
            continue;
        };
        all_ports.insert(port);
        if name_field.starts_with("*:")
            || name_field.starts_with("0.0.0.0:")
            || name_field.starts_with("[::]:")
        {
            wildcards.insert((proc_name.to_string(), port));
        }
    }
    (wildcards, all_ports)
}

/// Pure bypass detection logic comparing current listeners & active sockets against policy.
pub fn detect_bypass_alerts(
    baseline_wildcards: &BTreeSet<(String, u16)>,
    current_wildcards: &BTreeSet<(String, u16)>,
    listening_ports: &BTreeSet<u16>,
    sockets: &[ActiveSocket],
    egress_port: u16,
    protected_ports: &[u16],
) -> Vec<BypassAlert> {
    let now = chrono::Utc::now().to_rfc3339();
    let mut alerts = Vec::new();

    // 1. Newly opened wildcard side-door listeners.
    for (proc_name, port) in current_wildcards.difference(baseline_wildcards) {
        if protected_ports.contains(port) || matches!(*port, 9443 | 9090 | 11435 | 18123) {
            continue;
        }
        alerts.push(BypassAlert {
            id: format!("WATCH_NEW_SIDEDOOR_{port}"),
            dedup_key: format!("sidedoor:{proc_name}:{port}"),
            severity: "high".into(),
            kind: "new_sidedoor".into(),
            process: proc_name.clone(),
            pid: String::new(),
            local_port: *port,
            remote_ip: "*".into(),
            summary: format!("New wildcard side-door listener opened: {proc_name} on *:{port}"),
            detected_at: now.clone(),
        });
    }

    // 2. Active connections bypassing MateSec proxies.
    for s in sockets {
        if is_loopback_ip(&s.remote_ip) {
            continue;
        }
        // Inbound bypass: remote peer connected straight to an unprotected listening port.
        if listening_ports.contains(&s.local_port)
            && !protected_ports.contains(&s.local_port)
            && !matches!(s.local_port, 9443 | 9090 | 11435 | 18123)
            && !matches!(s.process.as_str(), "rapportd" | "ControlCe" | "mDNSRespo")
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

        // Outbound bypass: scripting/Agent binary talking straight to external IP instead of egress proxy.
        if is_script_or_agent_proc(&s.process) && s.remote_port != egress_port {
            let is_meta = s.remote_ip == "169.254.169.254";
            alerts.push(BypassAlert {
                id: if is_meta {
                    "WATCH_OUTBOUND_METADATA_SSRF".into()
                } else {
                    format!("WATCH_OUTBOUND_BYPASS_{}_{}", s.process, s.remote_port)
                },
                dedup_key: format!("outbound:{}:{}", s.process, s.remote_ip),
                severity: if is_meta { "critical" } else { "medium" }.into(),
                kind: "outbound_bypass".into(),
                process: s.process.clone(),
                pid: s.pid.clone(),
                local_port: s.local_port,
                remote_ip: s.remote_ip.clone(),
                summary: format!(
                    "Outbound bypass: {} (pid={}) connected directly to {}:{} (bypassing egress :{egress_port})",
                    s.process, s.pid, s.remote_ip, s.remote_port
                ),
                detected_at: now.clone(),
            });
        }
    }

    alerts
}

fn capture_listeners() -> (BTreeSet<(String, u16)>, BTreeSet<u16>) {
    if cfg!(target_os = "macos") {
        if let Ok(out) = Command::new("lsof")
            .args(["-nP", "-iTCP", "-sTCP:LISTEN"])
            .output()
        {
            return parse_listening_snapshot(&String::from_utf8_lossy(&out.stdout));
        }
    }
    (BTreeSet::new(), BTreeSet::new())
}

fn capture_established() -> Vec<ActiveSocket> {
    if cfg!(target_os = "macos") {
        if let Ok(out) = Command::new("lsof")
            .args(["-nP", "-iTCP", "-sTCP:ESTABLISHED"])
            .output()
        {
            return parse_established_sockets(&String::from_utf8_lossy(&out.stdout));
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
    if !cfg.json {
        println!(
            "[watch-host] Started on {hostname} (interval={}s, baseline_wildcards={}, egress_port={})",
            cfg.interval_secs.max(1),
            baseline_wildcards.len(),
            cfg.egress_port
        );
    }

    let mut cooldowns: HashMap<String, Instant> = HashMap::new();
    let mut interval = tokio::time::interval(Duration::from_secs(cfg.interval_secs.max(1)));
    let mut first = true;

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
                let alerts = detect_bypass_alerts(
                    &baseline_wildcards,
                    &current_wildcards,
                    &listening_ports,
                    &sockets,
                    cfg.egress_port,
                    &cfg.protected_ports,
                );
                let now = Instant::now();
                for alert in alerts {
                    if let Some(prev) = cooldowns.get(&alert.dedup_key) {
                        if now.duration_since(*prev) < Duration::from_secs(60) {
                            continue;
                        }
                    }
                    cooldowns.insert(alert.dedup_key.clone(), now);

                    let ev = OcsfSecurityEvent::new(
                        format!("watch-{hostname}"),
                        format!("HostWatch: {}", alert.id),
                        alert.summary.clone(),
                        alert_severity_id(&alert.severity),
                        alert.remote_ip.clone(),
                        format!("{hostname}:{}", alert.local_port),
                        format!("pid-{}", if alert.pid.is_empty() { "0" } else { &alert.pid }),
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
                            mitre_tactic: "Command and Control".to_string(),
                            mitre_technique: "T1071".to_string(),
                            owasp_llm: String::new(),
                        },
                    );
                    let _ = store.record_event(&ev);
                    if let Some(ref hub_url) = cfg.hub {
                        push_alert_to_hub(hub_url, &hostname, &ev).await;
                    }
                    if cfg.json {
                        println!("{}", serde_json::to_string(&alert).unwrap_or_default());
                    } else {
                        println!(
                            "[watch-host][{:<8}] {} | {}",
                            alert.severity.to_ascii_uppercase(),
                            alert.id,
                            alert.summary
                        );
                    }
                }
                if cfg.once && !first {
                    break;
                }
                if cfg.once {
                    first = false;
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
    fn detects_new_sidedoor_inbound_and_outbound_bypass() {
        let mut base = BTreeSet::new();
        base.insert(("ControlCe".to_string(), 7000));
        let mut cur = base.clone();
        cur.insert(("python3".to_string(), 19876));

        let mut listen_ports = BTreeSet::new();
        listen_ports.insert(27425);
        listen_ports.insert(19876);

        let est_sample = "\
COMMAND   PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME
taiyi-des 999 mate   10u  IPv4 0x1    0t0      TCP 192.168.1.5:27425->192.168.1.88:55123 (ESTABLISHED)
curl      888 mate   11u  IPv4 0x2    0t0      TCP 192.168.1.5:55200->169.254.169.254:80 (ESTABLISHED)
python3   777 mate   12u  IPv4 0x3    0t0      TCP 192.168.1.5:55201->93.184.216.34:443 (ESTABLISHED)
";
        let sockets = parse_established_sockets(est_sample);
        assert_eq!(sockets.len(), 3);

        let alerts = detect_bypass_alerts(&base, &cur, &listen_ports, &sockets, 18123, &[11435]);
        assert!(alerts.iter().any(|a| a.id == "WATCH_NEW_SIDEDOOR_19876" && a.severity == "high"));
        assert!(alerts.iter().any(|a| a.id == "WATCH_INBOUND_BYPASS_27425" && a.severity == "high"));
        assert!(alerts.iter().any(|a| a.id == "WATCH_OUTBOUND_METADATA_SSRF" && a.severity == "critical"));
        assert!(alerts.iter().any(|a| a.kind == "outbound_bypass" && a.process == "python3"));
    }
}
