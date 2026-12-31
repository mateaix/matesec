//! Alert channel dispatcher (benchmarked from Octop's IM channel bridges).
//!
//! Formats and delivers high-severity OCSF Detection Findings to:
//! - Generic Webhook
//! - Slack Incoming Webhook
//! - Feishu / Lark Bot Webhook
//! - DingTalk Bot Webhook
//!
//! Built with in-memory anti-storm deduplication and zero extra dependencies
//! (reuses `hyper` + `hyper-util`).

use bytes::Bytes;
use http_body_util::Full;
use hyper::header::CONTENT_TYPE;
use hyper::{Method, Request, Uri};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use matesec_core::{MateSecError, OcsfSecurityEvent, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Supported outbound security alert channel formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertChannelKind {
    Webhook,
    Slack,
    Feishu,
    DingTalk,
}

/// Configuration for one outbound alert webhook sink.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertConfig {
    pub kind: AlertChannelKind,
    pub url: String,
    #[serde(default = "default_min_severity")]
    pub min_severity: i32,
    #[serde(default = "default_dedup_secs")]
    pub dedup_window_secs: u64,
}

fn default_min_severity() -> i32 {
    4
}
fn default_dedup_secs() -> u64 {
    60
}

/// Format an [`OcsfSecurityEvent`] into the target IM/Webhook JSON contract.
pub fn format_alert_payload(kind: AlertChannelKind, event: &OcsfSecurityEvent) -> serde_json::Value {
    let ext = &event.matesec_ext;
    let headline = format!(
        "[MateSec] {} on {} (session={}, sev={}, mitre={})",
        ext.action.to_uppercase(),
        ext.request_path,
        event.actor.session_uid,
        event.severity_id,
        if ext.mitre_technique.is_empty() {
            ext.engine_stage.as_str()
        } else {
            ext.mitre_technique.as_str()
        }
    );

    match kind {
        AlertChannelKind::Slack => serde_json::json!({
            "text": headline,
            "blocks": [{
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": format!(
                        "*{}*\nRules: `{}`\nLatency: `{}µs` | Isolated: `{}` | Honey-LOOT: `{}`",
                        headline,
                        ext.matched_rules.join(","),
                        ext.decision_latency_us,
                        ext.session_isolated,
                        ext.honey_loot_triggered
                    )
                }
            }]
        }),
        AlertChannelKind::Feishu => serde_json::json!({
            "msg_type": "text",
            "content": {
                "text": format!(
                    "{headline}\nRules: {}\nOWASP LLM: {}\nLatency: {}µs",
                    ext.matched_rules.join(","),
                    ext.owasp_llm,
                    ext.decision_latency_us
                )
            }
        }),
        AlertChannelKind::DingTalk => serde_json::json!({
            "msgtype": "markdown",
            "markdown": {
                "title": "MateSec Alert",
                "text": format!(
                    "### {headline}\n- **Rules**: `{}`\n- **MITRE**: `{}`\n- **Latency**: `{}µs`",
                    ext.matched_rules.join(","),
                    ext.mitre_technique,
                    ext.decision_latency_us
                )
            }
        }),
        AlertChannelKind::Webhook => serde_json::json!({
            "summary": headline,
            "event": event,
        }),
    }
}

/// Deduplicating async webhook dispatcher.
#[derive(Clone)]
pub struct AlertDispatcher {
    config: AlertConfig,
    client: Client<HttpConnector, Full<Bytes>>,
    dedup: Arc<Mutex<HashMap<String, Instant>>>,
}

impl AlertDispatcher {
    pub fn new(config: AlertConfig) -> Self {
        let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());
        Self {
            config,
            client,
            dedup: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn should_send(&self, event: &OcsfSecurityEvent) -> bool {
        if event.severity_id < self.config.min_severity {
            return false;
        }
        let key = format!(
            "{}:{}:{}",
            event.actor.session_uid,
            event.matesec_ext.request_path,
            event.matesec_ext.matched_rules.join(",")
        );
        let now = Instant::now();
        let window = Duration::from_secs(self.config.dedup_window_secs);
        let mut map = self.dedup.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(last) = map.get(&key) {
            if now.duration_since(*last) < window {
                return false;
            }
        }
        map.insert(key, now);
        true
    }

    /// Deliver an alert if severity meets threshold and dedup window allows.
    /// Returns `Ok(true)` when actually sent, `Ok(false)` when suppressed.
    pub async fn dispatch(&self, event: &OcsfSecurityEvent) -> Result<bool> {
        if !self.should_send(event) {
            return Ok(false);
        }
        let payload = format_alert_payload(self.config.kind, event);
        let uri: Uri = self
            .config
            .url
            .parse()
            .map_err(|e| MateSecError::Config(format!("invalid alert URL: {e}")))?;
        let req = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(payload.to_string())))
            .map_err(|e| MateSecError::Proxy(format!("alert request build failed: {e}")))?;
        let resp = self
            .client
            .request(req)
            .await
            .map_err(|e| MateSecError::Proxy(format!("alert delivery failed: {e}")))?;
        Ok(resp.status().is_success())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use matesec_core::MateSecExtension;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn sample_event(sev: i32) -> OcsfSecurityEvent {
        OcsfSecurityEvent::new(
            "a-1".into(),
            "alert test".into(),
            "desc".into(),
            sev,
            "10.0.0.5".into(),
            "127.0.0.1:19000".into(),
            "s-alert".into(),
            "curl".into(),
            MateSecExtension {
                action: "tarpit".into(),
                engine_stage: "l1_cel".into(),
                decision_latency_us: 120,
                matched_rules: vec!["P002_CROSS_TOOL_EXFIL".into()],
                matched_tags: vec![],
                request_method: "POST".into(),
                request_path: "/mcp".into(),
                mcp_method: "tools/call".into(),
                mcp_tool: "http_post".into(),
                honey_loot_triggered: false,
                session_isolated: true,
                req_rate_rpm: 3,
                bundle_version: "1.0.0".into(),
                mitre_tactic: "TA0010 Exfiltration".into(),
                mitre_technique: "T1041 Exfiltration Over C2".into(),
                owasp_llm: "LLM06 Excessive Agency".into(),
            },
        )
    }

    #[test]
    fn formats_all_four_channel_contracts() {
        let ev = sample_event(5);
        assert!(format_alert_payload(AlertChannelKind::Slack, &ev).get("blocks").is_some());
        assert_eq!(
            format_alert_payload(AlertChannelKind::Feishu, &ev)["msg_type"],
            "text"
        );
        assert_eq!(
            format_alert_payload(AlertChannelKind::DingTalk, &ev)["msgtype"],
            "markdown"
        );
        assert!(format_alert_payload(AlertChannelKind::Webhook, &ev).get("event").is_some());
    }

    #[tokio::test]
    async fn dispatches_once_and_deduplicates_within_window() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.expect("accept");
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await;
        });

        let dispatcher = AlertDispatcher::new(AlertConfig {
            kind: AlertChannelKind::Feishu,
            url: format!("http://{addr}/hook"),
            min_severity: 4,
            dedup_window_secs: 60,
        });

        assert!(!dispatcher.dispatch(&sample_event(2)).await.expect("low sev suppressed"));
        assert!(dispatcher.dispatch(&sample_event(5)).await.expect("first high sev sent"));
        assert!(!dispatcher.dispatch(&sample_event(5)).await.expect("duplicate suppressed"));
        let _ = server.await;
    }
}
