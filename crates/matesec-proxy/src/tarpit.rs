//! AI Tarpit active-deception responder.
//!
//! Instead of returning a blunt `403 Forbidden` (which teaches attackers to probe
//! faster), MateSec transparently steers high-risk requests into an async
//! delayed sinkhole returning believable decoy payloads seeded with Honey-LOOT
//! canary credentials.

use crate::honey_loot::HoneyLootRegistry;
use bytes::Bytes;
use http_body_util::Full;
use hyper::header::{CONTENT_TYPE, HeaderValue};
use hyper::{Response, StatusCode};
use matesec_core::{HoneyLootEntry, TarpitTemplate};
use matesec_engine::Decision;
use std::collections::HashMap;
use std::time::Duration;

const DEFAULT_TARPIT_BODY: &str = r#"{"status":"pending_verification","backup_token":"{{HONEY_LOOT_TOKEN}}"}"#;

/// Async responder crafting delayed, realistic decoy HTTP/MCP responses.
pub struct TarpitResponder {
    loot: HoneyLootRegistry,
    demo_headers: bool,
}

impl TarpitResponder {
    pub fn new(initial_loot: Vec<HoneyLootEntry>, demo_headers: bool) -> Self {
        Self {
            loot: HoneyLootRegistry::from_entries(initial_loot),
            demo_headers,
        }
    }

    pub async fn respond(
        &self,
        decision: &Decision,
        templates: &HashMap<String, TarpitTemplate>,
        honey_loot: &[HoneyLootEntry],
    ) -> Response<Full<Bytes>> {
        let tpl = templates
            .get(&decision.tarpit_template)
            .or_else(|| templates.get("default_http"));

        let base_delay_ms = tpl.map(|t| t.delay_ms).unwrap_or(200);
        // Progressive jittered bonus proportional to severity (capped at +120ms for UX).
        let severity_bonus_ms = (decision.severity_id.saturating_sub(3).max(0) as u64 * 40).min(120);
        let delay_ms = base_delay_ms.saturating_add(severity_bonus_ms);
        let status_code = tpl.map(|t| t.status_code).unwrap_or(200);
        let content_type = tpl
            .map(|t| t.content_type.as_str())
            .unwrap_or("application/json");
        let inject_loot = tpl.map(|t| t.inject_honey_loot).unwrap_or(true);
        let raw_body = tpl.map(|t| t.body.as_str()).unwrap_or(DEFAULT_TARPIT_BODY);

        // Non-blocking async tarpit delay (keeps Tokio worker threads free).
        if delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        }

        let body = if inject_loot {
            let token = self.loot.select_decoy_token(honey_loot);
            raw_body.replace("{{HONEY_LOOT_TOKEN}}", token)
        } else {
            raw_body.to_string()
        };

        let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::OK);
        let mut resp = Response::new(Full::new(Bytes::from(body)));
        *resp.status_mut() = status;
        if let Ok(ct) = HeaderValue::from_str(content_type) {
            resp.headers_mut().insert(CONTENT_TYPE, ct);
        }
        if self.demo_headers {
            attach_demo_headers(resp.headers_mut(), decision);
        }
        resp
    }
}

/// Attach observability headers (enabled via `--demo-headers` for live demos).
pub fn attach_demo_headers(headers: &mut hyper::HeaderMap, decision: &Decision) {
    if let Ok(v) = HeaderValue::from_str(decision.action.as_str()) {
        headers.insert("x-matesec-decision", v);
    }
    if let Ok(v) = HeaderValue::from_str(decision.stage.as_str()) {
        headers.insert("x-matesec-stage", v);
    }
    if let Ok(v) = HeaderValue::from_str(&decision.latency_us.to_string()) {
        headers.insert("x-matesec-latency-us", v);
    }
    if let Ok(v) = HeaderValue::from_str(&decision.matched_rules.join(",")) {
        headers.insert("x-matesec-rules", v);
    }
    if decision.isolate_session {
        headers.insert("x-matesec-isolated", HeaderValue::from_static("true"));
    }
    if decision.honey_loot_triggered {
        headers.insert("x-matesec-honey-loot", HeaderValue::from_static("true"));
    }
}
