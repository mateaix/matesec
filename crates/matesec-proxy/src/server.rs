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
use matesec_core::{MateSecError, MateSecExtension, OcsfSecurityEvent, Result};
use matesec_engine::{Action, Decision, HotReloadEngine, RequestContext};
use matesec_storage::AuditStore;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::net::TcpListener;

/// Maximum buffered request body size inspected in memory (2 MiB).
const MAX_INSPECT_BODY_BYTES: usize = 2 * 1024 * 1024;
/// Maximum buffered upstream response body inspected for DLP redaction (1 MiB).
const MAX_DLP_BODY_BYTES: usize = 1024 * 1024;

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
    client: Client<HttpConnector, Full<Bytes>>,
    upstream_base: String,
    upstream_host: String,
    agent_id: String,
    demo_headers: bool,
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
        let initial_loot = engine.current_state().honey_loot.clone();
        let trimmed = upstream_url.trim_end_matches('/').to_string();
        let upstream_host = trimmed
            .parse::<Uri>()
            .ok()
            .and_then(|u| u.authority().map(|a| a.to_string()))
            .unwrap_or_else(|| "127.0.0.1".to_string());

        let connector = HttpConnector::new();
        let client = Client::builder(TokioExecutor::new()).build(connector);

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

    let source_ip = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| peer_addr.ip().to_string());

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

    let body_bytes = match Limited::new(req.into_body(), MAX_INSPECT_BODY_BYTES)
        .collect()
        .await
    {
        Ok(collected) => collected.to_bytes(),
        Err(e) => {
            tracing::warn!(error = %e, "request body read failed or exceeded 2MiB limit");
            let mut resp = Response::new(full_body(Bytes::from(
                r#"{"error":"request body too large or unreadable"}"#,
            )));
            *resp.status_mut() = StatusCode::PAYLOAD_TOO_LARGE;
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

    let policy_snap = state.engine.current_state();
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
            forward_to_upstream(
                &state,
                &method,
                &path_and_query,
                &headers,
                body_bytes,
                &decision,
            )
            .await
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

    let out_req = match builder.body(Full::new(body_bytes)) {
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

    match state.client.request(out_req).await {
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
