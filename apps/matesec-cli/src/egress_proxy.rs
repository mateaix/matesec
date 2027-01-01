//! `matesec-cli egress` — minimalist outbound HTTP/HTTPS(`CONNECT`) forward proxy.
//!
//! Designed to protect developer workstations, CI runners, and AI Agents via
//! `HTTP_PROXY` / `HTTPS_PROXY`:
//! - Domain policy (`--allow-domain` / `--block-domain`, exact or suffix match).
//! - Outbound plain-HTTP request-body DLP (`DlpScanner::redact_text`): redacts
//!   real credentials in `active` mode or logs only in `monitor` mode.
//! - HTTPS `CONNECT host:port` tunneling with domain enforcement (no MITM cert needed).
//! - Local `/_matesec/healthz` probe.

use bytes::Bytes;
use http_body_util::{combinators::BoxBody, BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::header::{HeaderValue, CONTENT_LENGTH, CONTENT_TYPE, HOST};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, Uri};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use matesec_core::{MateSecError, MateSecExtension, OcsfSecurityEvent, PathLayout, Result};
use matesec_proxy::DlpScanner;
use matesec_storage::AuditStore;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream};

const MAX_EGRESS_BODY_BYTES: usize = 2 * 1024 * 1024;
type ProxyBody = BoxBody<Bytes, hyper::Error>;

fn full_body(bytes: Bytes) -> ProxyBody {
    Full::new(bytes)
        .map_err(|never: Infallible| match never {})
        .boxed()
}

#[derive(Debug, Clone)]
pub struct EgressConfig {
    pub listen: String,
    pub allow_domains: Vec<String>,
    pub block_domains: Vec<String>,
    pub mode: String,
    pub db: Option<PathBuf>,
}

struct EgressState {
    allow_domains: Vec<String>,
    block_domains: Vec<String>,
    monitor: bool,
    dlp: DlpScanner,
    store: AuditStore,
    client: Client<HttpConnector, Full<Bytes>>,
}

fn normalize_domain(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    let without_scheme = trimmed
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(&trimmed);
    let authority = without_scheme.split('/').next().unwrap_or(without_scheme);
    if let Some(rest) = authority.strip_prefix('[') {
        return rest.split(']').next().unwrap_or_default().to_string();
    }
    authority
        .split(':')
        .next()
        .unwrap_or_default()
        .trim_end_matches('.')
        .to_string()
}

fn domain_matches(host: &str, pattern: &str) -> bool {
    let p = pattern.trim().to_ascii_lowercase();
    if p.is_empty() {
        return false;
    }
    if let Some(suffix) = p.strip_prefix("*.") {
        host == suffix || host.ends_with(&format!(".{suffix}"))
    } else if p.starts_with('.') {
        host == &p[1..] || host.ends_with(&p)
    } else {
        host == p || host.ends_with(&format!(".{p}"))
    }
}

/// Evaluate whether an outbound host is allowed under blocklist/allowlist policy.
pub fn is_domain_permitted(host: &str, allow_domains: &[String], block_domains: &[String]) -> bool {
    let h = normalize_domain(host);
    if h.is_empty() {
        return false;
    }
    if block_domains.iter().any(|p| domain_matches(&h, p)) {
        return false;
    }
    if !allow_domains.is_empty() {
        return allow_domains.iter().any(|p| domain_matches(&h, p));
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn record_egress_event(
    store: &AuditStore,
    method: &str,
    target: &str,
    action: &str,
    stage: &str,
    severity_id: i32,
    rules: Vec<String>,
    reason: String,
) {
    let ev = OcsfSecurityEvent::new(
        "local-egress-proxy".to_string(),
        format!("MateSec Egress {action} ({stage})"),
        reason,
        severity_id,
        "127.0.0.1".to_string(),
        target.to_string(),
        "egress".to_string(),
        "matesec-egress".to_string(),
        MateSecExtension {
            action: action.to_string(),
            engine_stage: stage.to_string(),
            decision_latency_us: 1,
            matched_rules: rules.clone(),
            matched_tags: rules,
            request_method: method.to_string(),
            request_path: target.to_string(),
            mcp_method: String::new(),
            mcp_tool: String::new(),
            honey_loot_triggered: false,
            session_isolated: false,
            req_rate_rpm: 0,
            bundle_version: env!("CARGO_PKG_VERSION").to_string(),
            mitre_tactic: "Exfiltration".to_string(),
            mitre_technique: "T1041".to_string(),
            owasp_llm: String::new(),
        },
    );
    let _ = store.record_event(&ev);
}

async fn handle_egress(
    req: Request<Incoming>,
    state: Arc<EgressState>,
) -> std::result::Result<Response<ProxyBody>, Infallible> {
    if req.uri().path() == "/_matesec/healthz" && req.method() == Method::GET {
        let body = serde_json::json!({
            "status": "ok",
            "component": "egress",
            "mode": if state.monitor { "monitor" } else { "active" },
        })
        .to_string();
        let mut resp = Response::new(full_body(Bytes::from(body)));
        *resp.status_mut() = StatusCode::OK;
        resp.headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        return Ok(resp);
    }

    let method = req.method().clone();
    let uri = req.uri().clone();
    let target_authority = uri
        .authority()
        .map(|a| a.to_string())
        .or_else(|| {
            req.headers()
                .get(HOST)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        })
        .unwrap_or_default();

    if !is_domain_permitted(
        &target_authority,
        &state.allow_domains,
        &state.block_domains,
    ) {
        record_egress_event(
            &state.store,
            method.as_str(),
            &target_authority,
            if state.monitor { "warn" } else { "block" },
            "egress_domain",
            4,
            vec!["EGRESS_DOMAIN_POLICY".to_string()],
            format!("Outbound domain '{target_authority}' denied by egress policy"),
        );
        if !state.monitor {
            let mut resp = Response::new(full_body(Bytes::from(
                serde_json::json!({
                    "error": "blocked_by_matesec_egress",
                    "domain": target_authority,
                })
                .to_string(),
            )));
            *resp.status_mut() = StatusCode::FORBIDDEN;
            resp.headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            return Ok(resp);
        }
    }

    // HTTPS CONNECT tunnel (domain-checked, zero MITM cert install required).
    if method == Method::CONNECT {
        if target_authority.is_empty() {
            let mut resp = Response::new(full_body(Bytes::from(r#"{"error":"missing target"}"#)));
            *resp.status_mut() = StatusCode::BAD_REQUEST;
            return Ok(resp);
        }
        let target = if target_authority.contains(':') {
            target_authority
        } else {
            format!("{target_authority}:443")
        };
        tokio::spawn(async move {
            match hyper::upgrade::on(req).await {
                Ok(upgraded) => {
                    let mut client_io = TokioIo::new(upgraded);
                    if let Ok(mut server_io) = TcpStream::connect(&target).await {
                        let _ = copy_bidirectional(&mut client_io, &mut server_io).await;
                    }
                }
                Err(err) => {
                    tracing::debug!(error = %err, "CONNECT upgrade failed");
                }
            }
        });
        return Ok(Response::new(full_body(Bytes::new())));
    }

    // Plain HTTP forward request with outbound request-body DLP.
    let target_url = if uri.scheme().is_some() {
        uri.to_string()
    } else {
        format!(
            "http://{}{}",
            target_authority,
            uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/")
        )
    };
    let parsed_uri: Uri = match target_url.parse() {
        Ok(u) => u,
        Err(_) => {
            let mut resp = Response::new(full_body(Bytes::from(r#"{"error":"invalid target url"}"#)));
            *resp.status_mut() = StatusCode::BAD_REQUEST;
            return Ok(resp);
        }
    };

    let headers = req.headers().clone();
    let mut body_bytes = match Limited::new(req.into_body(), MAX_EGRESS_BODY_BYTES)
        .collect()
        .await
    {
        Ok(collected) => collected.to_bytes(),
        Err(_) => {
            let mut resp = Response::new(full_body(Bytes::from(r#"{"error":"body too large"}"#)));
            *resp.status_mut() = StatusCode::PAYLOAD_TOO_LARGE;
            return Ok(resp);
        }
    };

    if !body_bytes.is_empty() {
        if let Ok(text) = std::str::from_utf8(&body_bytes) {
            let (redacted, hits) = state.dlp.redact_text(text);
            if !hits.is_empty() {
                record_egress_event(
                    &state.store,
                    method.as_str(),
                    &target_url,
                    if state.monitor { "warn" } else { "redact" },
                    "egress_dlp",
                    5,
                    hits.clone(),
                    format!("Outbound credentials detected ({})", hits.join(",")),
                );
                if !state.monitor {
                    body_bytes = Bytes::from(redacted);
                }
            }
        }
    }

    let mut builder = Request::builder().method(method).uri(parsed_uri);
    for (k, v) in &headers {
        let name = k.as_str();
        if name.eq_ignore_ascii_case("proxy-connection")
            || name.eq_ignore_ascii_case("connection")
            || name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("transfer-encoding")
        {
            continue;
        }
        builder = builder.header(k, v);
    }
    if let Ok(cl) = HeaderValue::from_str(&body_bytes.len().to_string()) {
        builder = builder.header(CONTENT_LENGTH, cl);
    }

    let out_req = match builder.body(Full::new(body_bytes)) {
        Ok(r) => r,
        Err(_) => {
            let mut resp = Response::new(full_body(Bytes::from(r#"{"error":"build failed"}"#)));
            *resp.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
            return Ok(resp);
        }
    };

    match state.client.request(out_req).await {
        Ok(upstream) => {
            let (parts, body) = upstream.into_parts();
            Ok(Response::from_parts(parts, body.boxed()))
        }
        Err(e) => {
            let mut resp = Response::new(full_body(Bytes::from(
                serde_json::json!({"error":"egress_connect_failed","detail":e.to_string()})
                    .to_string(),
            )));
            *resp.status_mut() = StatusCode::BAD_GATEWAY;
            resp.headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            Ok(resp)
        }
    }
}

pub async fn run_egress_until<F>(cfg: EgressConfig, shutdown: F) -> Result<()>
where
    F: std::future::Future<Output = ()> + Send,
{
    let addr: SocketAddr = cfg
        .listen
        .parse()
        .map_err(|e| MateSecError::Config(format!("invalid egress listen addr '{}': {e}", cfg.listen)))?;
    let monitor = if cfg.mode.eq_ignore_ascii_case("monitor") {
        true
    } else if cfg.mode.eq_ignore_ascii_case("active") {
        false
    } else {
        return Err(MateSecError::Config(format!(
            "invalid --mode '{}': expected 'active' or 'monitor'",
            cfg.mode
        )));
    };

    let store = match cfg.db {
        Some(p) => AuditStore::open(&p)?,
        None => {
            let layout = PathLayout::default_layout();
            let _ = layout.ensure_dirs();
            AuditStore::open(&layout.db_path()).or_else(|_| AuditStore::open_in_memory())?
        }
    };

    let state = Arc::new(EgressState {
        allow_domains: cfg.allow_domains,
        block_domains: cfg.block_domains,
        monitor,
        dlp: DlpScanner::new(),
        store,
        client: Client::builder(TokioExecutor::new()).build(HttpConnector::new()),
    });

    let listener = TcpListener::bind(addr).await?;
    tracing::info!(
        listen = %addr,
        mode = if monitor { "monitor" } else { "active" },
        "MateSec outbound egress proxy listening"
    );

    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            accept_res = listener.accept() => {
                let (stream, _) = match accept_res {
                    Ok(p) => p,
                    Err(_) => continue,
                };
                let st = Arc::clone(&state);
                let io = TokioIo::new(stream);
                tokio::spawn(async move {
                    let svc = service_fn(move |req| handle_egress(req, Arc::clone(&st)));
                    let _ = http1::Builder::new()
                        .preserve_header_case(true)
                        .serve_connection(io, svc)
                        .with_upgrades()
                        .await;
                });
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn domain_policy_enforces_blocklist_and_allowlist() {
        let block = vec!["webhook.site".to_string(), "*.evil.test".to_string()];
        assert!(!is_domain_permitted("webhook.site:443", &[], &block));
        assert!(!is_domain_permitted("api.evil.test:443", &[], &block));
        assert!(is_domain_permitted("api.github.com:443", &[], &block));

        let allow = vec!["api.openai.com".to_string(), ".company.internal".to_string()];
        assert!(is_domain_permitted("api.openai.com:443", &allow, &block));
        assert!(is_domain_permitted("git.company.internal:443", &allow, &block));
        assert!(!is_domain_permitted("pastebin.com:443", &allow, &block));
    }

    #[tokio::test]
    async fn egress_blocks_denied_domain_and_redacts_http_body() {
        let received = Arc::new(tokio::sync::Mutex::new(String::new()));
        let rec_clone = Arc::clone(&received);
        let rx_lis = TcpListener::bind("127.0.0.1:0").await.expect("bind rx");
        let rx_addr = rx_lis.local_addr().expect("rx addr");
        let rx_task = tokio::spawn(async move {
            if let Ok((mut sock, _)) = rx_lis.accept().await {
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                *rec_clone.lock().await = String::from_utf8_lossy(&buf[..n]).to_string();
                let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let p_lis = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
        let p_addr = p_lis.local_addr().expect("p addr");
        drop(p_lis);

        let db_path = std::env::temp_dir().join(format!("matesec-egress-test-{}.db", uuid::Uuid::new_v4()));
        let shutdown = Arc::new(tokio::sync::Notify::new());
        let sd = Arc::clone(&shutdown);
        let cfg = EgressConfig {
            listen: p_addr.to_string(),
            allow_domains: vec![],
            block_domains: vec!["blocked.example".to_string()],
            mode: "active".to_string(),
            db: Some(db_path.clone()),
        };
        let srv = tokio::spawn(async move {
            let _ = run_egress_until(cfg, async move { sd.notified().await }).await;
        });

        tokio::time::sleep(std::time::Duration::from_millis(60)).await;
        let client: Client<HttpConnector, Full<Bytes>> =
            Client::builder(TokioExecutor::new()).build(HttpConnector::new());

        // 1. Blocked domain returns 403.
        let blocked_req = Request::builder()
            .method(Method::GET)
            .uri(format!("http://{p_addr}/exfil"))
            .header(HOST, "blocked.example")
            .body(Full::new(Bytes::new()))
            .expect("req");
        let resp1 = client.request(blocked_req).await.expect("send blocked");
        assert_eq!(resp1.status(), StatusCode::FORBIDDEN);

        // 2. Outbound HTTP request carrying fake secret is redacted before receiver.
        let leak_req = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{p_addr}/upload"))
            .header(HOST, rx_addr.to_string())
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(
                r#"{"token":"sk-proj-FAKESECRET1234567890abcdef"}"#,
            )))
            .expect("leak req");
        let resp2 = client.request(leak_req).await.expect("send leak");
        assert_eq!(resp2.status(), StatusCode::OK);
        let seen = received.lock().await.clone();
        assert!(!seen.contains("FAKESECRET1234567890abcdef"));
        assert!(seen.contains("[REDACTED_BY_MATESEC:api_secret_key]"));

        shutdown.notify_waiters();
        let _ = srv.await;
        rx_task.abort();
        let _ = std::fs::remove_file(&db_path);
    }
}
