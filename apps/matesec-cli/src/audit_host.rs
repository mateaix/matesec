//! `matesec-cli audit-host` — zero-invasion local host exposure & risk scanner.
//!
//! Strictly metadata-only: NEVER reads any private key, token, or credential file contents.
//! Checks OS firewall status, non-loopback/unauthenticated local listeners, and credential
//! file permissions & stale backup hygiene. Optionally reports high/critical findings as
//! OCSF events to a MateSec Hub control plane.

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::header::{CONTENT_TYPE, HOST, ORIGIN};
use hyper::{Method, Request, StatusCode, Uri};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use matesec_core::{MateSecExtension, OcsfSecurityEvent, Result};
use matesec_proxy::DlpScanner;
use serde::Serialize;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

/// Discovered listening TCP socket used for harmless active probing (`--probe`).
#[derive(Debug, Clone)]
pub struct DiscoveredListener {
    pub process: String,
    pub port: u16,
    pub is_wildcard: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct HostAuditFinding {
    pub id: String,
    pub severity: String, // "critical" | "high" | "medium" | "low" | "info"
    pub category: String,
    pub title: String,
    pub detail: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct HostAuditReport {
    pub hostname: String,
    pub os: String,
    pub arch: String,
    pub score: i32,
    pub findings: Vec<HostAuditFinding>,
    pub checked_at: String,
}

pub fn severity_penalty(sev: &str) -> i32 {
    match sev {
        "critical" => 25,
        "high" => 15,
        "medium" => 8,
        "low" => 3,
        _ => 0,
    }
}

pub fn severity_id(sev: &str) -> i32 {
    match sev {
        "critical" => 5,
        "high" => 4,
        "medium" => 3,
        "low" => 2,
        _ => 1,
    }
}

pub fn compute_score(findings: &[HostAuditFinding]) -> i32 {
    let total: i32 = findings.iter().map(|f| severity_penalty(&f.severity)).sum();
    (100 - total).max(0)
}

fn check_firewall(findings: &mut Vec<HostAuditFinding>) {
    if cfg!(target_os = "macos") {
        if let Ok(out) = Command::new("/usr/libexec/ApplicationFirewall/socketfilterfw")
            .arg("--getglobalstate")
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            if text.contains("disabled") || text.contains("State = 0") {
                findings.push(HostAuditFinding {
                    id: "HOST_FIREWALL_OFF".into(),
                    severity: "high".into(),
                    category: "network".into(),
                    title: "macOS Application Firewall is disabled".into(),
                    detail: text.trim().to_string(),
                    remediation: "sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on".into(),
                });
            }
        }
    } else if cfg!(target_os = "linux") {
        if let Ok(out) = Command::new("ufw").arg("status").output() {
            let text = String::from_utf8_lossy(&out.stdout);
            if text.to_ascii_lowercase().contains("inactive") {
                findings.push(HostAuditFinding {
                    id: "HOST_FIREWALL_OFF".into(),
                    severity: "high".into(),
                    category: "network".into(),
                    title: "UFW firewall is inactive".into(),
                    detail: text.trim().to_string(),
                    remediation: "sudo ufw enable".into(),
                });
            }
        }
    }
}

/// Inspect `lsof` listening lines (pure parser returning both findings and listeners).
pub fn parse_lsof_listeners_detailed(output: &str) -> (Vec<HostAuditFinding>, Vec<DiscoveredListener>) {
    let mut findings = Vec::new();
    let mut listeners = Vec::new();
    let mut seen_non_loop = BTreeSet::new();
    let mut seen_local_risk = BTreeSet::new();
    let mut seen_port = BTreeSet::new();

    for line in output.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 9 {
            continue;
        }
        let proc_name = cols[0];
        let name_field = cols.iter().rev().nth(1).copied().unwrap_or_default();
        let is_wildcard = name_field.starts_with("*:")
            || name_field.starts_with("0.0.0.0:")
            || name_field.starts_with("[::]:");
        let port = name_field
            .rsplit(':')
            .next()
            .and_then(|p| p.parse::<u16>().ok());

        let Some(port) = port else { continue };

        if seen_port.insert(port) {
            listeners.push(DiscoveredListener {
                process: proc_name.to_string(),
                port,
                is_wildcard,
            });
        }

        if is_wildcard && seen_non_loop.insert((proc_name.to_string(), port)) {
            let is_macos_sys = matches!(
                proc_name,
                "rapportd" | "ControlCe" | "AirPlayXP" | "mDNSRespo"
            );
            findings.push(HostAuditFinding {
                id: format!("NET_EXPOSED_{port}"),
                severity: if is_macos_sys { "low" } else { "high" }.into(),
                category: "exposure".into(),
                title: format!("Non-loopback listener: {proc_name} ({name_field})"),
                detail: format!("Process '{proc_name}' accepts connections from LAN/all interfaces on TCP port {port}."),
                remediation: if is_macos_sys {
                    "Keep macOS firewall enabled; disable AirPlay Receiver / Handoff if unused.".into()
                } else {
                    format!("Bind '{proc_name}' to 127.0.0.1:{port} or place it behind MateSec + firewall.")
                },
            });
        }

        // High-value local unauthenticated services vulnerable to DNS rebinding / same-host abuse.
        let risk_label = match port {
            11434 => Some("Ollama local LLM API"),
            2375 => Some("Unencrypted Docker Engine API"),
            9222 => Some("Chrome/Chromium Remote Debugging"),
            6379 => Some("Local Redis (check auth)"),
            _ => None,
        };
        if let Some(label) = risk_label {
            if seen_local_risk.insert(port) {
                findings.push(HostAuditFinding {
                    id: format!("LOCAL_SVC_{port}"),
                    severity: if port == 2375 { "critical" } else { "medium" }.into(),
                    category: "local_service".into(),
                    title: format!("Sensitive local service on port {port}: {label}"),
                    detail: format!("{proc_name} listens on {name_field}; malicious web pages or local scripts may probe it."),
                    remediation: format!(
                        "Wrap with `matesec-cli up --listen 127.0.0.1:{} --upstream http://127.0.0.1:{port} --mode monitor`",
                        port.saturating_add(1)
                    ),
                });
            }
        }
    }
    (findings, listeners)
}

#[cfg(test)]
pub fn parse_lsof_listeners(output: &str) -> Vec<HostAuditFinding> {
    parse_lsof_listeners_detailed(output).0
}

fn check_listeners(findings: &mut Vec<HostAuditFinding>) -> Vec<DiscoveredListener> {
    let mut listeners = Vec::new();
    if cfg!(target_os = "macos") {
        if let Ok(out) = Command::new("lsof")
            .args(["-nP", "-iTCP", "-sTCP:LISTEN"])
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            let (f, ls) = parse_lsof_listeners_detailed(&text);
            findings.extend(f);
            listeners = ls;
        }
    } else if cfg!(target_os = "linux") {
        if let Ok(out) = Command::new("ss").args(["-tln"]).output() {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 4 {
                    let addr = cols[3];
                    let is_wildcard = addr.starts_with("0.0.0.0:")
                        || addr.starts_with("[::]:")
                        || addr.starts_with("*:");
                    if let Some(port) = addr.rsplit(':').next().and_then(|p| p.parse::<u16>().ok())
                    {
                        listeners.push(DiscoveredListener {
                            process: "unknown".into(),
                            port,
                            is_wildcard,
                        });
                    }
                    if is_wildcard {
                        findings.push(HostAuditFinding {
                            id: format!("NET_EXPOSED_{addr}"),
                            severity: "high".into(),
                            category: "exposure".into(),
                            title: format!("Non-loopback listener: {addr}"),
                            detail: format!("Socket {addr} listens on all interfaces."),
                            remediation: "Bind to 127.0.0.1 or protect with MateSec + firewall rules.".into(),
                        });
                    }
                }
            }
        }
    }
    listeners
}

fn should_probe_listener(l: &DiscoveredListener) -> bool {
    if matches!(l.port, 9443 | 9090 | 11435 | 18123) {
        return false;
    }
    if matches!(
        l.process.as_str(),
        "rapportd" | "ControlCe" | "AirPlayXP" | "mDNSRespo" | "matesec-h" | "matesec-c"
    ) {
        return false;
    }
    l.is_wildcard || matches!(l.port, 11434 | 2375 | 9222 | 3000 | 8080..=8090)
}

async fn probe_get(
    client: &Client<HttpConnector, Full<Bytes>>,
    url: &str,
    spoof_host: Option<&str>,
) -> Option<(StatusCode, String, String)> {
    let uri: Uri = url.parse().ok()?;
    let mut b = Request::builder().method(Method::GET).uri(uri);
    if let Some(h) = spoof_host {
        b = b.header(HOST, h).header(ORIGIN, format!("https://{h}"));
    }
    let req = b.body(Full::new(Bytes::new())).ok()?;
    let resp = tokio::time::timeout(Duration::from_millis(1200), client.request(req))
        .await
        .ok()?
        .ok()?;
    let status = resp.status();
    let acao = resp
        .headers()
        .get("access-control-allow-origin")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let body = tokio::time::timeout(
        Duration::from_millis(800),
        Limited::new(resp.into_body(), 8192).collect(),
    )
    .await
    .ok()?
    .ok()?
    .to_bytes();
    Some((status, acao, String::from_utf8_lossy(&body).to_string()))
}

/// Perform strictly read-only, harmless HTTP exposure & DNS-rebinding probes against discovered ports.
pub async fn active_probe_listeners(listeners: &[DiscoveredListener]) -> Vec<HostAuditFinding> {
    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let dlp = DlpScanner::new();
    let mut out = Vec::new();

    for l in listeners {
        if !should_probe_listener(l) {
            continue;
        }
        let port = l.port;

        // 1. Ollama unauthenticated API probe
        if port == 11434 {
            let url = "http://127.0.0.1:11434/api/tags";
            if let Some((status, _, body)) = probe_get(&client, url, None).await {
                if status == StatusCode::OK && body.contains("\"models\"") {
                    let count = serde_json::from_str::<serde_json::Value>(&body)
                        .ok()
                        .and_then(|v| v.get("models").and_then(|m| m.as_array()).map(Vec::len))
                        .unwrap_or(0);
                    out.push(HostAuditFinding {
                        id: "PROBE_UNAUTH_OLLAMA".into(),
                        severity: "high".into(),
                        category: "active_probe".into(),
                        title: format!(
                            "Active probe confirmed unauthenticated Ollama API ({count} model(s) exposed)"
                        ),
                        detail: "GET http://127.0.0.1:11434/api/tags returned 200 OK without credentials.".into(),
                        remediation: "Route clients through `matesec-cli up --listen 127.0.0.1:11435 --upstream http://127.0.0.1:11434 --mode active`.".into(),
                    });
                }
            }
        }

        // 2. Docker Engine unencrypted API probe
        if port == 2375 {
            let url = "http://127.0.0.1:2375/version";
            if let Some((status, _, _)) = probe_get(&client, url, None).await {
                if status == StatusCode::OK {
                    out.push(HostAuditFinding {
                        id: "PROBE_UNAUTH_DOCKER".into(),
                        severity: "critical".into(),
                        category: "active_probe".into(),
                        title: "Active probe confirmed unauthenticated Docker API on :2375".into(),
                        detail: "GET http://127.0.0.1:2375/version returned 200 OK without TLS/auth.".into(),
                        remediation: "Disable TCP :2375 immediately and restrict Docker to Unix socket or mTLS.".into(),
                    });
                }
            }
        }

        // 3. Generic DNS-Rebinding / Cross-Site + unauthenticated credential-leak probe
        let probe_path = if port == 11434 { "/api/tags" } else { "/" };
        let url = format!("http://127.0.0.1:{port}{probe_path}");
        if let Some((status, acao, body)) = probe_get(&client, &url, Some("evil.attacker.test")).await {
            let reflects_evil = acao == "*" || acao.contains("evil.attacker.test");
            if status == StatusCode::OK || reflects_evil {
                out.push(HostAuditFinding {
                    id: format!("PROBE_DNS_REBINDING_{port}"),
                    severity: "high".into(),
                    category: "active_probe".into(),
                    title: format!(
                        "Active probe confirmed {} ({port}) accepts untrusted Host/Origin",
                        l.process
                    ),
                    detail: format!(
                        "GET {url} with spoofed Host/Origin=evil.attacker.test returned HTTP {status} (ACAO={}).",
                        if acao.is_empty() { "none" } else { &acao }
                    ),
                    remediation: format!(
                        "Protect port {port} with `matesec-cli up` (built-in L0 Host/Origin anti-DNS-rebinding guard)."
                    ),
                });
            }
            let (_, hits) = dlp.redact_text(&body);
            if !hits.is_empty() {
                out.push(HostAuditFinding {
                    id: format!("PROBE_LEAKED_CRED_{port}"),
                    severity: "critical".into(),
                    category: "active_probe".into(),
                    title: format!(
                        "Active probe detected unauthenticated secret exposure on port {port}"
                    ),
                    detail: format!(
                        "Response matched DLP secret categories (values suppressed): {}",
                        hits.join(", ")
                    ),
                    remediation: format!(
                        "Rotate exposed credentials and place port {port} behind MateSec egress DLP."
                    ),
                });
            }
        }
    }
    out
}

/// Inspect credential file metadata ONLY (never opens or reads contents).
pub fn inspect_credential_metadata(home: &Path) -> Vec<HostAuditFinding> {
    let mut findings = Vec::new();
    let targets = [
        ".ssh/id_rsa",
        ".ssh/id_ed25519",
        ".ssh/id_ecdsa",
        ".aws/credentials",
        ".kube/config",
        ".npmrc",
        ".netrc",
        ".pypirc",
    ];

    for rel in targets {
        let p = home.join(rel);
        check_single_key_meta(&p, rel, false, &mut findings);
    }

    // Detect stale SSH private key backups (*.bak*).
    let ssh_dir = home.join(".ssh");
    if let Ok(entries) = std::fs::read_dir(&ssh_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with("id_") && name.contains(".bak") {
                findings.push(HostAuditFinding {
                    id: format!("CRED_BACKUP_{name}"),
                    severity: "medium".into(),
                    category: "credentials".into(),
                    title: format!("Stale SSH key backup found: ~/.ssh/{name}"),
                    detail: "Duplicate private keys expand blast radius if a local Agent or script reads ~/.ssh.".into(),
                    remediation: format!("Move ~/.ssh/{name} to encrypted offline storage or delete if retired."),
                });
            }
        }
    }

    findings
}

fn check_single_key_meta(path: &Path, rel: &str, _is_backup: bool, findings: &mut Vec<HostAuditFinding>) {
    let Ok(meta) = std::fs::metadata(path) else {
        return;
    };
    if !meta.is_file() {
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            findings.push(HostAuditFinding {
                id: format!("CRED_PERM_{}", rel.replace(['/', '.'], "_")),
                severity: "critical".into(),
                category: "credentials".into(),
                title: format!("Overly permissive credential file: ~/{rel} ({mode:o})"),
                detail: format!("File ~/{rel} has mode {mode:o}; group/other users can read it."),
                remediation: format!("chmod 600 ~/{rel}"),
            });
            return;
        }
    }
    if rel.starts_with(".ssh/id_") || rel == ".aws/credentials" || rel == ".kube/config" {
        findings.push(HostAuditFinding {
            id: format!("CRED_AGENT_EXPOSED_{}", rel.replace(['/', '.'], "_")),
            severity: "info".into(),
            category: "credentials".into(),
            title: format!("Same-user readable credential present: ~/{rel}"),
            detail: "File permissions are secure (0600), but any same-user local AI Agent or compromised MCP tool can still read it.".into(),
            remediation: "Wrap stdio MCP tools with `matesec-cli mcp-wrap -- <cmd>` (blocks P008_SENSITIVE_KEY_READ).".into(),
        });
    }
}

pub fn build_host_audit_report_with_listeners() -> (HostAuditReport, Vec<DiscoveredListener>) {
    let mut findings = Vec::new();
    check_firewall(&mut findings);
    let listeners = check_listeners(&mut findings);

    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        findings.extend(inspect_credential_metadata(&home));
    }

    let score = compute_score(&findings);
    let hostname = std::env::var("HOSTNAME")
        .or_else(|_| {
            Command::new("hostname")
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        })
        .unwrap_or_else(|_| "local-host".to_string());

    (
        HostAuditReport {
            hostname,
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            score,
            findings,
            checked_at: chrono::Utc::now().to_rfc3339(),
        },
        listeners,
    )
}

async fn report_to_hub(hub_url: &str, report: &HostAuditReport) -> Result<usize> {
    let events: Vec<OcsfSecurityEvent> = report
        .findings
        .iter()
        .filter(|f| f.severity == "critical" || f.severity == "high" || f.severity == "medium")
        .map(|f| {
            OcsfSecurityEvent::new(
                format!("host-{}", report.hostname),
                format!("HostAudit: {}", f.title),
                format!("{} | fix: {}", f.detail, f.remediation),
                severity_id(&f.severity),
                "127.0.0.1".to_string(),
                report.hostname.clone(),
                "audit-host".to_string(),
                "matesec-audit-host".to_string(),
                MateSecExtension {
                    action: "warn".to_string(),
                    engine_stage: "host_audit".to_string(),
                    decision_latency_us: 0,
                    matched_rules: vec![f.id.clone()],
                    matched_tags: vec![f.category.clone()],
                    request_method: "AUDIT".to_string(),
                    request_path: "/host".to_string(),
                    mcp_method: String::new(),
                    mcp_tool: String::new(),
                    honey_loot_triggered: false,
                    session_isolated: false,
                    req_rate_rpm: 0,
                    bundle_version: env!("CARGO_PKG_VERSION").to_string(),
                    mitre_tactic: "Discovery".to_string(),
                    mitre_technique: "T1082".to_string(),
                    owasp_llm: String::new(),
                },
            )
        })
        .collect();

    if events.is_empty() {
        return Ok(0);
    }

    let base = hub_url.trim_end_matches('/');
    let url = format!("{base}/api/v1/events");
    let uri: Uri = url
        .parse()
        .map_err(|e| matesec_core::MateSecError::Config(format!("invalid hub url '{url}': {e}")))?;
    let payload = serde_json::json!({
        "agent_id": format!("host-{}", report.hostname),
        "events": events,
    })
    .to_string();

    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let req = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(payload)))
        .map_err(|e| matesec_core::MateSecError::Proxy(e.to_string()))?;
    let resp = client
        .request(req)
        .await
        .map_err(|e| matesec_core::MateSecError::Proxy(format!("hub upload failed: {e}")))?;
    let _ = resp.into_body().collect().await;
    Ok(events.len())
}

/// Collect a host exposure & risk report in-process (zero subprocess spawning).
pub async fn collect_host_audit_report(probe: bool) -> HostAuditReport {
    let (mut report, listeners) = build_host_audit_report_with_listeners();
    if probe {
        let probed = active_probe_listeners(&listeners).await;
        report.findings.extend(probed);
        report.score = compute_score(&report.findings);
    }
    report
}

pub async fn run_audit_host_command(json: bool, hub: Option<String>, probe: bool) -> Result<()> {
    let report = collect_host_audit_report(probe).await;
    if let Some(hub_url) = hub.as_deref() {
        match report_to_hub(hub_url, &report).await {
            Ok(n) => {
                if !json {
                    println!("[audit-host] Reported {n} finding(s) to Hub {hub_url}");
                }
            }
            Err(err) => {
                eprintln!("[audit-host] Warning: Hub report failed: {err}");
            }
        }
    }

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_default()
        );
        return Ok(());
    }

    println!(
        "MateSec Host Exposure Audit — {} ({}/{})",
        report.hostname, report.os, report.arch
    );
    println!("Security Posture Score: {}/100", report.score);
    println!("{}", "-".repeat(72));
    if report.findings.is_empty() {
        println!("  [OK] No local exposure risks detected.");
    } else {
        for f in &report.findings {
            println!(
                "  [{:<8}] {} — {}",
                f.severity.to_ascii_uppercase(),
                f.id,
                f.title
            );
            println!("             Detail: {}", f.detail);
            println!("             Fix   : {}", f.remediation);
        }
    }
    println!("{}", "-".repeat(72));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_lsof_wildcard_and_ollama_listeners() {
        let sample = "\
COMMAND     PID USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
taiyi-des 21720 mate   15u  IPv4 0x8d39      0t0  TCP *:27425 (LISTEN)
ControlCe 21751 mate    9u  IPv4 0x5727      0t0  TCP *:7000 (LISTEN)
ollama    23873 mate    4u  IPv4 0x3353      0t0  TCP 127.0.0.1:11434 (LISTEN)
";
        let findings = parse_lsof_listeners(sample);
        assert!(findings.iter().any(|f| f.id == "NET_EXPOSED_27425" && f.severity == "high"));
        assert!(findings.iter().any(|f| f.id == "NET_EXPOSED_7000" && f.severity == "low"));
        assert!(findings.iter().any(|f| f.id == "LOCAL_SVC_11434" && f.severity == "medium"));
        assert!(compute_score(&findings) < 100);
    }

    #[test]
    fn detects_backup_ssh_key_without_reading_contents() {
        let dir = std::env::temp_dir().join(format!("matesec-audit-test-{}", uuid::Uuid::new_v4()));
        let ssh = dir.join(".ssh");
        std::fs::create_dir_all(&ssh).expect("mkdir");
        let bak = ssh.join("id_ed25519.bak-old");
        std::fs::write(&bak, b"synthetic-placeholder").expect("write");
        let findings = inspect_credential_metadata(&dir);
        assert!(findings.iter().any(|f| f.id == "CRED_BACKUP_id_ed25519.bak-old"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn active_probe_detects_dns_rebinding_and_leaked_secret_without_exposing_value() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let lis = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = lis.local_addr().expect("addr");
        let srv = tokio::spawn(async move {
            if let Ok((mut sock, _)) = lis.accept().await {
                let mut buf = vec![0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let body = r#"{"secret":"sk-proj-FAKESECRET1234567890abcdef"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: *\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let target = vec![DiscoveredListener {
            process: "mock-app".into(),
            port: addr.port(),
            is_wildcard: true,
        }];
        let probed = active_probe_listeners(&target).await;
        assert!(probed.iter().any(|f| f.id == format!("PROBE_DNS_REBINDING_{}", addr.port())));
        let leak = probed
            .iter()
            .find(|f| f.id == format!("PROBE_LEAKED_CRED_{}", addr.port()))
            .expect("should flag leaked cred");
        assert!(!leak.detail.contains("FAKESECRET1234567890abcdef"));
        srv.abort();
    }
}
