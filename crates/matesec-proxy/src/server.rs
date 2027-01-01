//! `tokio` + `hyper` transparent reverse proxy with streaming SSE support,
//! MCP JSON-RPC inspection, zero-panic error handling, and OCSF auditing.

use crate::dlp::DlpScanner;
use crate::mcp::McpInspection;
use crate::mcp_guard::McpResponseGuard;
use crate::tarpit::{attach_demo_headers, TarpitResponder};
use bytes::Bytes;
use http_body_util::{combinators::BoxBody, BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::header::{HeaderValue, CONTENT_LENGTH, CONTENT_TYPE, HOST};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode, Uri};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use matesec_core::{DefenseMode, MateSecError, MateSecExtension, OcsfSecurityEvent, Result};
use matesec_engine::{Action, Decision, HotReloadEngine, RequestContext};
use matesec_storage::AuditStore;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;

/// Maximum buffered request body size inspected in memory (2 MiB default).
const MAX_INSPECT_BODY_BYTES: usize = 2 * 1024 * 1024;
/// Default upstream request timeout in seconds.
const DEFAULT_UPSTREAM_TIMEOUT_SECS: u64 = 30;
/// Maximum buffered upstream response body inspected for DLP redaction (1 MiB).
const MAX_DLP_BODY_BYTES: usize = 1024 * 1024;

/// Runtime options controlling proxy security and resilience defaults.
#[derive(Debug, Clone)]
pub struct ProxyOptions {
    /// Exact IPv4/IPv6 addresses or CIDR blocks allowed to supply `X-Forwarded-For`.
    pub trusted_proxies: Vec<String>,
    /// Upstream HTTP request timeout in seconds.
    pub upstream_timeout_secs: u64,
    /// Maximum buffered request body bytes for L0–L3 inspection.
    pub max_body_bytes: usize,
    /// Optional explicit hostnames permitted in `Host` / `Origin` headers.
    pub allowed_hosts: Vec<String>,
    /// Enforce loopback `Host` / `Origin` anti-DNS-rebinding checks when bound locally.
    pub protect_local_binding: bool,
}

impl Default for ProxyOptions {
    fn default() -> Self {
        Self {
            trusted_proxies: Vec::new(),
            upstream_timeout_secs: DEFAULT_UPSTREAM_TIMEOUT_SECS,
            max_body_bytes: MAX_INSPECT_BODY_BYTES,
            allowed_hosts: Vec::new(),
            protect_local_binding: true,
        }
    }
}

fn extract_hostname(raw: &str) -> String {
    let trimmed = raw.trim();
    let without_scheme = trimmed
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(trimmed);
    let authority = without_scheme
        .split('/')
        .next()
        .unwrap_or(without_scheme)
        .trim();
    if let Some(rest) = authority.strip_prefix('[') {
        return rest
            .split(']')
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
    }
    authority
        .split(':')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase()
}

fn is_loopback_host(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "::1")
}

/// Detect DNS rebinding (`Host`) or cross-site local port hijack (`Origin`) against loopback listeners.
pub(crate) fn check_dns_rebinding(
    listen_is_loopback: bool,
    host: Option<&str>,
    origin: Option<&str>,
    allowed_hosts: &[String],
    protect_local_binding: bool,
) -> Option<(&'static str, String)> {
    if !((listen_is_loopback && protect_local_binding) || !allowed_hosts.is_empty()) {
        return None;
    }
    let host_allowed = |h: &str| {
        (listen_is_loopback && is_loopback_host(h))
            || allowed_hosts
                .iter()
                .any(|a| a.trim().eq_ignore_ascii_case(h))
    };

    if let Some(raw_host) = host {
        let h = extract_hostname(raw_host);
        if !h.is_empty() && !host_allowed(&h) {
            return Some((
                "L0_DNS_REBINDING_HOST",
                format!("Rejected untrusted Host header '{h}' (DNS rebinding guard)"),
            ));
        }
    }
    if let Some(raw_origin) = origin {
        let o = extract_hostname(raw_origin);
        if !o.is_empty() && !host_allowed(&o) {
            return Some((
                "L0_CROSS_SITE_ORIGIN",
                format!("Rejected cross-site Origin '{o}' targeting local listener"),
            ));
        }
    }
    None
}

#[derive(Debug, Clone)]
enum TrustedCidr {
    Exact(IpAddr),
    V4 { net: u32, mask: u32 },
    V6 { net: u128, mask: u128 },
}

impl TrustedCidr {
    fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim();
        if s.is_empty() {
            return None;
        }
        if let Some((ip_part, bits_part)) = s.split_once('/') {
            let ip: IpAddr = ip_part.trim().parse().ok()?;
            let bits: u32 = bits_part.trim().parse().ok()?;
            match ip {
                IpAddr::V4(v4) if bits <= 32 => {
                    let mask = if bits == 0 {
                        0
                    } else {
                        u32::MAX << (32 - bits)
                    };
                    Some(Self::V4 {
                        net: u32::from(v4) & mask,
                        mask,
                    })
                }
                IpAddr::V6(v6) if bits <= 128 => {
                    let mask = if bits == 0 {
                        0
                    } else {
                        u128::MAX << (128 - bits)
                    };
                    Some(Self::V6 {
                        net: u128::from(v6) & mask,
                        mask,
                    })
                }
                _ => None,
            }
        } else {
            Some(Self::Exact(s.parse().ok()?))
        }
    }

    fn matches(&self, addr: IpAddr) -> bool {
        match (self, addr) {
            (Self::Exact(expected), actual) => *expected == actual,
            (Self::V4 { net, mask }, IpAddr::V4(v4)) => (u32::from(v4) & *mask) == *net,
            (Self::V6 { net, mask }, IpAddr::V6(v6)) => (u128::from(v6) & *mask) == *net,
            _ => false,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct TrustedProxyMatcher {
    entries: Vec<TrustedCidr>,
}

impl TrustedProxyMatcher {
    pub(crate) fn from_list(raw: &[String]) -> Self {
        let entries = raw.iter().filter_map(|s| TrustedCidr::parse(s)).collect();
        Self { entries }
    }

    pub(crate) fn is_trusted(&self, ip: IpAddr) -> bool {
        self.entries.iter().any(|rule| rule.matches(ip))
    }
}

/// Resolve client IP safely: ignore `X-Forwarded-For` unless `peer_ip` matches
/// `--trusted-proxy`, and walk right-to-left skipping trusted hops.
pub(crate) fn resolve_client_ip(
    peer_ip: IpAddr,
    xff: Option<&str>,
    trusted: &TrustedProxyMatcher,
) -> String {
    if !trusted.is_trusted(peer_ip) {
        return peer_ip.to_string();
    }
    let Some(header_val) = xff else {
        return peer_ip.to_string();
    };
    let parsed: Vec<IpAddr> = header_val
        .split(',')
        .filter_map(|part| part.trim().parse::<IpAddr>().ok())
        .collect();
    if parsed.is_empty() {
        return peer_ip.to_string();
    }
    for ip in parsed.iter().rev() {
        if !trusted.is_trusted(*ip) {
            return ip.to_string();
        }
    }
    parsed
        .first()
        .map(ToString::to_string)
        .unwrap_or_else(|| peer_ip.to_string())
}

type ProxyBody = BoxBody<Bytes, hyper::Error>;

fn full_body(bytes: Bytes) -> ProxyBody {
    Full::new(bytes)
        .map_err(|never: Infallible| match never {})
        .boxed()
}

struct ProxyState {
    engine: Arc<HotReloadEngine>,
    store: AuditStore,
    tarpit: TarpitResponder,
    dlp: DlpScanner,
    mcp_guard: McpResponseGuard,
    client: Client<HttpConnector, ProxyBody>,
    upstream_base: String,
    upstream_host: String,
    agent_id: String,
    demo_headers: bool,
    trusted_proxies: TrustedProxyMatcher,
    upstream_timeout_secs: u64,
    max_body_bytes: usize,
    allowed_hosts: Vec<String>,
    protect_local_binding: bool,
    listen_is_loopback: std::sync::atomic::AtomicBool,
}

/// Transparent HTTP/SSE/MCP active-defense reverse proxy server.
pub struct ProxyServer {
    state: Arc<ProxyState>,
}

impl ProxyServer {
    pub fn new(
        engine: Arc<HotReloadEngine>,
        store: AuditStore,
        upstream_url: String,
        agent_id: String,
        demo_headers: bool,
    ) -> Self {
        Self::new_with_options(
            engine,
            store,
            upstream_url,
            agent_id,
            demo_headers,
            ProxyOptions::default(),
        )
    }

    pub fn new_with_options(
        engine: Arc<HotReloadEngine>,
        store: AuditStore,
        upstream_url: String,
        agent_id: String,
        demo_headers: bool,
        options: ProxyOptions,
    ) -> Self {
        let initial_loot = engine.current_state().honey_loot.clone();
        let trimmed = upstream_url.trim_end_matches('/').to_string();
        let upstream_host = trimmed
            .parse::<Uri>()
            .ok()
            .and_then(|u| u.authority().map(|a| a.to_string()))
            .unwrap_or_else(|| "127.0.0.1".to_string());

        let connector = HttpConnector::new();
        let client = Client::builder(TokioExecutor::new()).build(connector);
        let trusted_proxies = TrustedProxyMatcher::from_list(&options.trusted_proxies);

        Self {
            state: Arc::new(ProxyState {
                engine,
                store,
                tarpit: TarpitResponder::new(initial_loot, demo_headers),
                dlp: DlpScanner::new(),
                mcp_guard: McpResponseGuard::new(),
                client,
                upstream_base: trimmed,
                upstream_host,
                agent_id,
                demo_headers,
                trusted_proxies,
                upstream_timeout_secs: options.upstream_timeout_secs.max(1),
                max_body_bytes: options.max_body_bytes.max(1024),
                allowed_hosts: options.allowed_hosts,
                protect_local_binding: options.protect_local_binding,
                listen_is_loopback: std::sync::atomic::AtomicBool::new(false),
            }),
        }
    }

    /// Bind `listen_addr` and serve connections until the shutdown future resolves.
    pub async fn run_until<F>(self, listen_addr: &str, shutdown: F) -> Result<()>
    where
        F: std::future::Future<Output = ()> + Send,
    {
        let addr: SocketAddr = listen_addr
            .parse()
            .map_err(|e| MateSecError::Config(format!("invalid listen addr '{listen_addr}': {e}")))?;
        self.state
            .listen_is_loopback
            .store(addr.ip().is_loopback(), Ordering::Relaxed);
        let listener = TcpListener::bind(addr).await?;
        tracing::info!(
            listen = %listen_addr,
            upstream = %self.state.upstream_base,
            bundle = %self.state.engine.current_state().bundle_version,
            "MateSec proxy listening"
        );

        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                _ = &mut shutdown => {
                    tracing::info!("MateSec proxy shutting down gracefully");
                    break;
                }
                accept_res = listener.accept() => {
                    let (stream, peer_addr) = match accept_res {
                        Ok(pair) => pair,
                        Err(e) => {
                            tracing::warn!(error = %e, "TCP accept error; continuing");
                            continue;
                        }
                    };
                    let state = Arc::clone(&self.state);
                    let io = TokioIo::new(stream);
                    tokio::spawn(async move {
                        let service = service_fn(move |req: Request<Incoming>| {
                            handle_request(req, peer_addr, Arc::clone(&state))
                        });
                        if let Err(err) = http1::Builder::new().serve_connection(io, service).await {
                            tracing::debug!(peer = %peer_addr, error = %err, "connection closed");
                        }
                    });
                }
            }
        }
        Ok(())
    }
}

async fn handle_request(
    req: Request<Incoming>,
    peer_addr: SocketAddr,
    state: Arc<ProxyState>,
) -> std::result::Result<Response<ProxyBody>, Infallible> {
    let method = req.method().as_str().to_string();
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let path = req.uri().path().to_string();
    let headers = req.headers().clone();

    // Local proxy health & readiness probes (never hit upstream).
    if path == "/_matesec/healthz" || path == "/_matesec/readyz" {
        let snap = state.engine.current_state();
        let body = serde_json::json!({
            "status": "ok",
            "agent_id": state.agent_id,
            "mode": state.engine.defense_mode().as_str(),
            "bundle_version": snap.bundle_version,
            "bundle_etag": snap.bundle_etag,
        })
        .to_string();
        let mut resp = Response::new(full_body(Bytes::from(body)));
        *resp.status_mut() = StatusCode::OK;
        resp.headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        return Ok(resp);
    }

    // L0 Host / Origin anti-DNS-rebinding & cross-site local port hijack guard.
    if let Some((rule_id, reason)) = check_dns_rebinding(
        state.listen_is_loopback.load(Ordering::Relaxed),
        headers.get("host").and_then(|v| v.to_str().ok()),
        headers.get("origin").and_then(|v| v.to_str().ok()),
        &state.allowed_hosts,
        state.protect_local_binding,
    ) {
        let is_monitor = state.engine.defense_mode() == DefenseMode::Monitor;
        let ev = OcsfSecurityEvent::new(
            state.agent_id.clone(),
            format!("MateSec DNS-Rebinding Guard ({rule_id})"),
            reason.clone(),
            4,
            peer_addr.ip().to_string(),
            state.upstream_host.clone(),
            format!("ip-{}", peer_addr.ip()),
            headers
                .get("user-agent")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_string(),
            MateSecExtension {
                action: if is_monitor { "warn" } else { "block" }.to_string(),
                engine_stage: "l0_dns_rebinding".to_string(),
                decision_latency_us: 1,
                matched_rules: vec![rule_id.to_string()],
                matched_tags: vec!["dns_rebinding".to_string()],
                request_method: method.clone(),
                request_path: path.clone(),
                mcp_method: String::new(),
                mcp_tool: String::new(),
                honey_loot_triggered: false,
                session_isolated: !is_monitor,
                req_rate_rpm: 0,
                bundle_version: state.engine.current_state().bundle_version.clone(),
                mitre_tactic: "Initial Access".to_string(),
                mitre_technique: "T1189".to_string(),
                owasp_llm: String::new(),
            },
        );
        let _ = state.store.record_event(&ev);
        if !is_monitor {
            state.engine.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
            state.engine.metrics.blocked_total.fetch_add(1, Ordering::Relaxed);
            let mut resp = Response::new(full_body(Bytes::from(
                serde_json::json!({
                    "error": "blocked_by_matesec",
                    "rule": rule_id,
                    "reason": reason,
                })
                .to_string(),
            )));
            *resp.status_mut() = StatusCode::FORBIDDEN;
            resp.headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            return Ok(resp);
        } else {
            state.engine.metrics.warned_total.fetch_add(1, Ordering::Relaxed);
        }
    }

    let source_ip = resolve_client_ip(
        peer_addr.ip(),
        headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()),
        &state.trusted_proxies,
    );

    let session_id = headers
        .get("x-matesec-session")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("ip-{source_ip}"));

    let user_agent = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();

    let mut headers_joined = String::new();
    for (k, v) in &headers {
        if let Ok(val) = v.to_str() {
            headers_joined.push_str(k.as_str());
            headers_joined.push(':');
            headers_joined.push(' ');
            headers_joined.push_str(val);
            headers_joined.push('\n');
        }
    }

    // Allowlisted paths/CIDRs bypass request-body buffering so large uploads stream cleanly.
    let policy_snap = state.engine.current_state();
    if state.engine.defense_mode() != DefenseMode::PanicBlockAll
        && policy_snap.l0.is_allowlisted(&source_ip, &path)
    {
        state.engine.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
        state.engine.metrics.allowed_total.fetch_add(1, Ordering::Relaxed);
        return forward_streaming_to_upstream(
            &state,
            &method,
            &path_and_query,
            &headers,
            req.into_body().boxed(),
        )
        .await;
    }

    let body_bytes = match Limited::new(req.into_body(), state.max_body_bytes)
        .collect()
        .await
    {
        Ok(collected) => collected.to_bytes(),
        Err(e) => {
            tracing::warn!(error = %e, limit = state.max_body_bytes, "request body read failed or exceeded limit");
            let mut resp = Response::new(full_body(Bytes::from(
                r#"{"error":"request body too large or unreadable"}"#,
            )));
            *resp.status_mut() = StatusCode::PAYLOAD_TOO_LARGE;
            resp.headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            return Ok(resp);
        }
    };

    let body_str = String::from_utf8_lossy(&body_bytes).to_string();
    let mcp = McpInspection::parse(&body_str);

    let req_ctx = RequestContext {
        method: method.clone(),
        path: path.clone(),
        source_ip: source_ip.clone(),
        session_id: session_id.clone(),
        user_agent: user_agent.clone(),
        headers_joined,
        body: body_str,
        mcp_method: mcp.method.clone(),
        mcp_tool: mcp.tool_name.clone(),
        mcp_args: mcp.args_json.clone(),
    };

    let decision = state.engine.evaluate(&req_ctx);

    tracing::info!(
        method = %method,
        path = %path,
        session = %session_id,
        mcp_tool = %mcp.tool_name,
        action = %decision.action.as_str(),
        stage = %decision.stage.as_str(),
        rules = %decision.matched_rules.join(","),
        rpm = decision.req_rate_rpm,
        decision_latency_us = decision.latency_us,
        decision_latency_ms = format!("{:.3}", decision.latency_us as f64 / 1000.0),
        "decision"
    );

    // Record OCSF Detection Finding into SQLite WAL storage (never panic on failure).
    record_ocsf_event(&state, &req_ctx, &decision);

    match decision.action {
        Action::Tarpit => {
            let resp = state
                .tarpit
                .respond(&decision, &policy_snap.tarpit_templates, &policy_snap.honey_loot)
                .await;
            let (parts, body) = resp.into_parts();
            Ok(Response::from_parts(
                parts,
                body.map_err(|never: Infallible| match never {}).boxed(),
            ))
        }
        Action::Block => {
            let body_json = if mcp.is_mcp {
                mcp.build_error_response(-32003, &format!("MateSec blocked: {}", decision.reason))
            } else {
                serde_json::json!({
                    "error": "blocked_by_matesec",
                    "reason": decision.reason,
                    "rules": decision.matched_rules,
                })
                .to_string()
            };
            let mut resp = Response::new(full_body(Bytes::from(body_json)));
            *resp.status_mut() = StatusCode::FORBIDDEN;
            resp.headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            if state.demo_headers {
                attach_demo_headers(resp.headers_mut(), &decision);
            }
            Ok(resp)
        }
        Action::Allow | Action::Warn => {
            let mut outbound_body = body_bytes;
            let mut req_dlp_hits: Vec<String> = Vec::new();
            if !outbound_body.is_empty() {
                if let Ok(req_text) = std::str::from_utf8(&outbound_body) {
                    let (redacted, hits) = state.dlp.redact_text(req_text);
                    if !hits.is_empty() {
                        state
                            .engine
                            .metrics
                            .dlp_redactions_total
                            .fetch_add(hits.len() as u64, Ordering::Relaxed);
                        let is_monitor = state.engine.defense_mode() == DefenseMode::Monitor;
                        tracing::warn!(
                            categories = %hits.join(","),
                            mode = %state.engine.defense_mode().as_str(),
                            "Request-body DLP detected credentials in outbound request"
                        );
                        let ev = OcsfSecurityEvent::new(
                            state.agent_id.clone(),
                            "MateSec Request DLP".to_string(),
                            format!(
                                "{} credentials in request body ({})",
                                if is_monitor { "Observed" } else { "Redacted" },
                                hits.join(",")
                            ),
                            4,
                            source_ip.clone(),
                            state.upstream_host.clone(),
                            session_id.clone(),
                            user_agent.clone(),
                            MateSecExtension {
                                action: if is_monitor { "warn" } else { "redact" }.to_string(),
                                engine_stage: "request_dlp".to_string(),
                                decision_latency_us: decision.latency_us,
                                matched_rules: hits.clone(),
                                matched_tags: vec!["request_dlp".to_string()],
                                request_method: method.clone(),
                                request_path: path.clone(),
                                mcp_method: mcp.method.clone(),
                                mcp_tool: mcp.tool_name.clone(),
                                honey_loot_triggered: false,
                                session_isolated: false,
                                req_rate_rpm: decision.req_rate_rpm,
                                bundle_version: decision.bundle_version.clone(),
                                mitre_tactic: "Exfiltration".to_string(),
                                mitre_technique: "T1552".to_string(),
                                owasp_llm: "LLM02".to_string(),
                            },
                        );
                        let _ = state.store.record_event(&ev);
                        if !is_monitor {
                            outbound_body = Bytes::from(redacted);
                        }
                        req_dlp_hits = hits;
                    }
                }
            }
            let mut resp = forward_to_upstream(
                &state,
                &method,
                &path_and_query,
                &headers,
                outbound_body,
                &decision,
            )
            .await?;
            if state.demo_headers && !req_dlp_hits.is_empty() {
                if let Ok(hv) = HeaderValue::from_str(&req_dlp_hits.join(",")) {
                    resp.headers_mut()
                        .insert("x-matesec-request-dlp-redacted", hv);
                }
            }
            Ok(resp)
        }
    }
}

async fn forward_to_upstream(
    state: &ProxyState,
    method: &str,
    path_and_query: &str,
    orig_headers: &hyper::HeaderMap,
    body_bytes: Bytes,
    decision: &Decision,
) -> std::result::Result<Response<ProxyBody>, Infallible> {
    let target_url = format!("{}{}", state.upstream_base, path_and_query);
    let uri: Uri = match target_url.parse() {
        Ok(u) => u,
        Err(e) => {
            tracing::error!(url = %target_url, error = %e, "invalid upstream URI");
            let mut resp = Response::new(full_body(Bytes::from(r#"{"error":"invalid upstream"}"#)));
            *resp.status_mut() = StatusCode::BAD_GATEWAY;
            return Ok(resp);
        }
    };

    let hyper_method: hyper::Method = match method.parse() {
        Ok(m) => m,
        Err(_) => hyper::Method::GET,
    };

    let mut builder = Request::builder().method(hyper_method).uri(uri);
    for (k, v) in orig_headers {
        let name = k.as_str();
        // Skip hop-by-hop headers and rewrite Host to upstream.
        if name.eq_ignore_ascii_case("host")
            || name.eq_ignore_ascii_case("connection")
            || name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("transfer-encoding")
        {
            continue;
        }
        builder = builder.header(k, v);
    }
    builder = builder.header(HOST, &state.upstream_host);

    let out_req = match builder.body(full_body(body_bytes)) {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(error = %e, "failed to build upstream request");
            let mut resp = Response::new(full_body(Bytes::from(
                r#"{"error":"proxy request build failed"}"#,
            )));
            *resp.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
            return Ok(resp);
        }
    };

    let timeout_dur = Duration::from_secs(state.upstream_timeout_secs);
    let upstream_res = match tokio::time::timeout(timeout_dur, state.client.request(out_req)).await {
        Ok(res) => res,
        Err(_) => {
            tracing::warn!(upstream = %target_url, timeout_secs = state.upstream_timeout_secs, "upstream request timed out");
            let mut resp = Response::new(full_body(Bytes::from(
                r#"{"error":"upstream_timeout"}"#,
            )));
            *resp.status_mut() = StatusCode::GATEWAY_TIMEOUT;
            resp.headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            return Ok(resp);
        }
    };

    match upstream_res {
        Ok(upstream_resp) => {
            let (mut parts, body) = upstream_resp.into_parts();
            let content_type = parts
                .headers
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_ascii_lowercase();
            let is_sse = content_type.contains("text/event-stream");
            let is_inspectable_text = !is_sse
                && (content_type.contains("application/json") || content_type.starts_with("text/"));

            if state.demo_headers {
                attach_demo_headers(&mut parts.headers, decision);
            }

            if is_inspectable_text {
                if let Ok(collected) = Limited::new(body, MAX_DLP_BODY_BYTES).collect().await {
                    let raw_bytes = collected.to_bytes();
                    let raw_text = String::from_utf8_lossy(&raw_bytes);

                    // 1. MCP Tool Poisoning & Rug-Pull response defense.
                    let mcp_out = state.mcp_guard.inspect(&raw_text);
                    if !mcp_out.findings.is_empty() {
                        state
                            .engine
                            .metrics
                            .mcp_poisoning_blocked
                            .fetch_add(mcp_out.findings.len() as u64, Ordering::Relaxed);
                        tracing::warn!(
                            findings = %mcp_out.findings.join(","),
                            "McpResponseGuard sanitized untrusted MCP response"
                        );
                        let class = matesec_core::classify_threat(&[], &mcp_out.findings, false);
                        let ev = OcsfSecurityEvent::new(
                            state.agent_id.clone(),
                            "MateSec MCP Guard Sanitization".to_string(),
                            format!("Sanitized MCP response ({})", mcp_out.findings.join(",")),
                            5,
                            state.upstream_host.clone(),
                            state.upstream_host.clone(),
                            "mcp-response-guard".to_string(),
                            "matesec-proxy".to_string(),
                            MateSecExtension {
                                action: "block".to_string(),
                                engine_stage: "mcp_response_guard".to_string(),
                                decision_latency_us: decision.latency_us,
                                matched_rules: mcp_out.findings.clone(),
                                matched_tags: mcp_out.findings.clone(),
                                request_method: "RESP".to_string(),
                                request_path: "/mcp".to_string(),
                                mcp_method: "tools/list".to_string(),
                                mcp_tool: String::new(),
                                honey_loot_triggered: false,
                                session_isolated: false,
                                req_rate_rpm: 0,
                                bundle_version: decision.bundle_version.clone(),
                                mitre_tactic: class.mitre_tactic,
                                mitre_technique: class.mitre_technique,
                                owasp_llm: class.owasp_llm,
                            },
                        );
                        let _ = state.store.record_event(&ev);
                        if state.demo_headers {
                            if let Ok(hv) = HeaderValue::from_str(&mcp_out.findings.join(",")) {
                                parts.headers.insert("x-matesec-mcp-guard", hv);
                            }
                        }
                    }

                    // 2. Egress DLP secret redaction (preserves Honey-LOOT decoys).
                    let (redacted, dlp_hits) = state.dlp.redact_text(&mcp_out.body);
                    if !dlp_hits.is_empty() {
                        state
                            .engine
                            .metrics
                            .dlp_redactions_total
                            .fetch_add(dlp_hits.len() as u64, Ordering::Relaxed);
                        tracing::warn!(
                            categories = %dlp_hits.join(","),
                            "Egress DLP redacted secrets from upstream response"
                        );
                        if state.demo_headers {
                            if let Ok(hv) = HeaderValue::from_str(&dlp_hits.join(",")) {
                                parts.headers.insert("x-matesec-dlp-redacted", hv);
                            }
                        }
                    }

                    if mcp_out.mutated || !dlp_hits.is_empty() {
                        let out_bytes = Bytes::from(redacted);
                        if let Ok(cl) = HeaderValue::from_str(&out_bytes.len().to_string()) {
                            parts.headers.insert(CONTENT_LENGTH, cl);
                        }
                        return Ok(Response::from_parts(parts, full_body(out_bytes)));
                    }
                    return Ok(Response::from_parts(parts, full_body(raw_bytes)));
                }
                let mut resp = Response::new(full_body(Bytes::from(
                    r#"{"error":"upstream_response_too_large"}"#,
                )));
                *resp.status_mut() = StatusCode::BAD_GATEWAY;
                return Ok(resp);
            }

            // Stream SSE and binary upstream responses untouched.
            Ok(Response::from_parts(parts, body.boxed()))
        }
        Err(e) => {
            tracing::warn!(upstream = %target_url, error = %e, "upstream connection failed");
            let mut resp = Response::new(full_body(Bytes::from(
                serde_json::json!({
                    "error": "upstream_unreachable",
                    "detail": e.to_string(),
                })
                .to_string(),
            )));
            *resp.status_mut() = StatusCode::BAD_GATEWAY;
            resp.headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            if state.demo_headers {
                attach_demo_headers(resp.headers_mut(), decision);
            }
            Ok(resp)
        }
    }
}

async fn forward_streaming_to_upstream(
    state: &ProxyState,
    method: &str,
    path_and_query: &str,
    orig_headers: &hyper::HeaderMap,
    body: ProxyBody,
) -> std::result::Result<Response<ProxyBody>, Infallible> {
    let target_url = format!("{}{}", state.upstream_base, path_and_query);
    let uri: Uri = match target_url.parse() {
        Ok(u) => u,
        Err(_) => {
            let mut resp = Response::new(full_body(Bytes::from(r#"{"error":"invalid upstream"}"#)));
            *resp.status_mut() = StatusCode::BAD_GATEWAY;
            return Ok(resp);
        }
    };
    let hyper_method: hyper::Method = method.parse().unwrap_or(hyper::Method::GET);
    let mut builder = Request::builder().method(hyper_method).uri(uri);
    for (k, v) in orig_headers {
        let name = k.as_str();
        if name.eq_ignore_ascii_case("host")
            || name.eq_ignore_ascii_case("connection")
            || name.eq_ignore_ascii_case("transfer-encoding")
        {
            continue;
        }
        builder = builder.header(k, v);
    }
    builder = builder.header(HOST, &state.upstream_host);

    let out_req = match builder.body(body) {
        Ok(r) => r,
        Err(_) => {
            let mut resp = Response::new(full_body(Bytes::from(
                r#"{"error":"proxy request build failed"}"#,
            )));
            *resp.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
            return Ok(resp);
        }
    };

    let timeout_dur = Duration::from_secs(state.upstream_timeout_secs);
    match tokio::time::timeout(timeout_dur, state.client.request(out_req)).await {
        Ok(Ok(upstream_resp)) => {
            let (parts, body) = upstream_resp.into_parts();
            Ok(Response::from_parts(parts, body.boxed()))
        }
        Ok(Err(e)) => {
            let mut resp = Response::new(full_body(Bytes::from(
                serde_json::json!({"error":"upstream_unreachable","detail":e.to_string()}).to_string(),
            )));
            *resp.status_mut() = StatusCode::BAD_GATEWAY;
            resp.headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            Ok(resp)
        }
        Err(_) => {
            let mut resp = Response::new(full_body(Bytes::from(
                r#"{"error":"upstream_timeout"}"#,
            )));
            *resp.status_mut() = StatusCode::GATEWAY_TIMEOUT;
            resp.headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            Ok(resp)
        }
    }
}

fn record_ocsf_event(state: &ProxyState, req: &RequestContext, decision: &Decision) {
    let event = OcsfSecurityEvent::new(
        state.agent_id.clone(),
        format!("MateSec {} ({})", decision.action.as_str(), decision.stage.as_str()),
        decision.reason.clone(),
        decision.severity_id,
        req.source_ip.clone(),
        state.upstream_host.clone(),
        req.session_id.clone(),
        req.user_agent.clone(),
        MateSecExtension {
            action: decision.action.as_str().to_string(),
            engine_stage: decision.stage.as_str().to_string(),
            decision_latency_us: decision.latency_us,
            matched_rules: decision.matched_rules.clone(),
            matched_tags: decision.matched_tags.clone(),
            request_method: req.method.clone(),
            request_path: req.path.clone(),
            mcp_method: req.mcp_method.clone(),
            mcp_tool: req.mcp_tool.clone(),
            honey_loot_triggered: decision.honey_loot_triggered,
            session_isolated: decision.isolate_session,
            req_rate_rpm: decision.req_rate_rpm,
            bundle_version: decision.bundle_version.clone(),
            mitre_tactic: decision.mitre_tactic.clone(),
            mitre_technique: decision.mitre_technique.clone(),
            owasp_llm: decision.owasp_llm.clone(),
        },
    );
    if let Err(err) = state.store.record_event(&event) {
        tracing::warn!(error = %err, "failed to persist OCSF audit event");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_client_ip_blocks_spoofed_xff_when_untrusted() {
        let empty = TrustedProxyMatcher::default();
        let peer: IpAddr = "203.0.113.50".parse().expect("valid ip");
        assert_eq!(
            resolve_client_ip(peer, Some("10.20.0.1"), &empty),
            "203.0.113.50"
        );

        let trusted = TrustedProxyMatcher::from_list(&["127.0.0.1".into(), "10.0.0.0/8".into()]);
        assert_eq!(
            resolve_client_ip(peer, Some("10.20.0.1"), &trusted),
            "203.0.113.50"
        );
    }

    #[test]
    fn resolve_client_ip_walks_right_to_left_for_trusted_proxies() {
        let trusted = TrustedProxyMatcher::from_list(&["127.0.0.1".into(), "10.0.0.0/8".into()]);
        let peer: IpAddr = "127.0.0.1".parse().expect("valid ip");
        // Attacker spoofed "192.0.2.99", real client is "198.51.100.7", LB is "10.1.2.3".
        assert_eq!(
            resolve_client_ip(peer, Some("192.0.2.99, 198.51.100.7, 10.1.2.3"), &trusted),
            "198.51.100.7"
        );
        // Single-hop trusted Nginx forwarding real client.
        assert_eq!(
            resolve_client_ip(peer, Some("203.0.113.9"), &trusted),
            "203.0.113.9"
        );
        // All hops trusted -> fall back to leftmost valid entry.
        assert_eq!(
            resolve_client_ip(peer, Some("10.20.0.5, 10.0.0.2"), &trusted),
            "10.20.0.5"
        );
    }

    #[tokio::test]
    async fn healthz_returns_200_and_slow_upstream_times_out_504() {
        use matesec_core::load_bundle_from_dir;
        use std::path::PathBuf;

        // Spin up a slow upstream TCP listener that never responds quickly.
        let slow_lis = TcpListener::bind("127.0.0.1:0").await.expect("bind slow upstream");
        let slow_addr = slow_lis.local_addr().expect("local addr");
        let slow_task = tokio::spawn(async move {
            if let Ok((_sock, _)) = slow_lis.accept().await {
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
        });

        let bundle_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("bundles")
            .join("default");
        let bundle = load_bundle_from_dir(&bundle_dir).expect("load default bundle");
        let engine = Arc::new(HotReloadEngine::from_bundle(&bundle).expect("init engine"));
        let store = AuditStore::open_in_memory().expect("init memory store");

        let proxy_lis = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy probe");
        let proxy_addr = proxy_lis.local_addr().expect("proxy addr");
        drop(proxy_lis);

        let proxy = ProxyServer::new_with_options(
            engine,
            store,
            format!("http://{slow_addr}"),
            "agent-test".into(),
            false,
            ProxyOptions {
                trusted_proxies: vec![],
                upstream_timeout_secs: 1,
                max_body_bytes: 64 * 1024,
                ..ProxyOptions::default()
            },
        );
        let shutdown = Arc::new(tokio::sync::Notify::new());
        let sd = Arc::clone(&shutdown);
        let server_task = tokio::spawn(async move {
            let _ = proxy
                .run_until(&proxy_addr.to_string(), async move {
                    sd.notified().await;
                })
                .await;
        });

        tokio::time::sleep(Duration::from_millis(60)).await;
        let client: Client<HttpConnector, Full<Bytes>> =
            Client::builder(TokioExecutor::new()).build(HttpConnector::new());

        // 1. /_matesec/healthz returns 200 OK JSON without touching upstream.
        let health_uri: Uri = format!("http://{proxy_addr}/_matesec/healthz")
            .parse()
            .expect("uri");
        let resp = client.get(health_uri).await.expect("healthz req");
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = resp.into_body().collect().await.expect("body").to_bytes();
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("\"status\":\"ok\""), "unexpected body: {text}");

        // 2. Slow upstream triggers 504 Gateway Timeout.
        let api_uri: Uri = format!("http://{proxy_addr}/api/slow").parse().expect("uri");
        let resp2 = client.get(api_uri).await.expect("slow req");
        assert_eq!(resp2.status(), StatusCode::GATEWAY_TIMEOUT);

        shutdown.notify_waiters();
        let _ = server_task.await;
        slow_task.abort();
    }

    #[tokio::test]
    async fn request_body_dlp_redacts_secrets_before_upstream() {
        use matesec_core::load_bundle_from_dir;
        use std::path::PathBuf;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let received = Arc::new(tokio::sync::Mutex::new(String::new()));
        let rec_clone = Arc::clone(&received);
        let up_lis = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
        let up_addr = up_lis.local_addr().expect("addr");
        let up_task = tokio::spawn(async move {
            if let Ok((mut sock, _)) = up_lis.accept().await {
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                *rec_clone.lock().await = String::from_utf8_lossy(&buf[..n]).to_string();
                let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}";
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let bundle_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("bundles")
            .join("default");
        let bundle = load_bundle_from_dir(&bundle_dir).expect("load bundle");
        let engine = Arc::new(HotReloadEngine::from_bundle(&bundle).expect("engine"));
        let store = AuditStore::open_in_memory().expect("store");
        let proxy_lis = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
        let proxy_addr = proxy_lis.local_addr().expect("proxy addr");
        drop(proxy_lis);

        let proxy = ProxyServer::new(
            engine,
            store,
            format!("http://{up_addr}"),
            "agent-dlp".into(),
            true,
        );
        let shutdown = Arc::new(tokio::sync::Notify::new());
        let sd = Arc::clone(&shutdown);
        let server_task = tokio::spawn(async move {
            let _ = proxy
                .run_until(&proxy_addr.to_string(), async move { sd.notified().await })
                .await;
        });

        tokio::time::sleep(Duration::from_millis(60)).await;
        let client: Client<HttpConnector, Full<Bytes>> =
            Client::builder(TokioExecutor::new()).build(HttpConnector::new());
        let req = Request::builder()
            .method(hyper::Method::POST)
            .uri(format!("http://{proxy_addr}/v1/chat"))
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(
                r#"{"prompt":"my key is sk-proj-FAKESECRET1234567890abcdef"}"#,
            )))
            .expect("build req");
        let resp = client.request(req).await.expect("send req");
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("x-matesec-request-dlp-redacted")
                .and_then(|v| v.to_str().ok()),
            Some("api_secret_key")
        );
        let seen = received.lock().await.clone();
        assert!(!seen.contains("FAKESECRET1234567890abcdef"));
        assert!(seen.contains("[REDACTED_BY_MATESEC:api_secret_key]"));

        shutdown.notify_waiters();
        let _ = server_task.await;
        up_task.abort();
    }

    #[test]
    fn check_dns_rebinding_blocks_untrusted_host_and_origin() {
        // Loopback Host passes cleanly.
        assert!(check_dns_rebinding(true, Some("127.0.0.1:11435"), None, &[], true).is_none());
        assert!(check_dns_rebinding(true, Some("localhost:11435"), Some("http://localhost:3000"), &[], true).is_none());
        // Attacker DNS rebinding Host rejected.
        let r1 = check_dns_rebinding(true, Some("evil.attacker.com:11435"), None, &[], true);
        assert_eq!(r1.map(|x| x.0), Some("L0_DNS_REBINDING_HOST"));
        // Cross-site Origin rejected.
        let r2 = check_dns_rebinding(true, Some("127.0.0.1:11435"), Some("https://evil.example"), &[], true);
        assert_eq!(r2.map(|x| x.0), Some("L0_CROSS_SITE_ORIGIN"));
        // Explicit allowed_hosts accepted.
        let allow = vec!["api.company.internal".to_string()];
        assert!(check_dns_rebinding(true, Some("api.company.internal"), Some("https://api.company.internal"), &allow, true).is_none());
    }
}
