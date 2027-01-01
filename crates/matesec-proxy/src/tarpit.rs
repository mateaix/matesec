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
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

const DEFAULT_TARPIT_BODY: &str = r#"{"status":"pending_verification","backup_token":"{{HONEY_LOOT_TOKEN}}"}"#;
const DEFAULT_MAX_CONCURRENT_TARPITS: usize = 256;

/// Lock-free concurrency budget preventing Tarpit sleepers from exhausting FDs/memory under flood.
#[derive(Debug)]
pub struct TarpitBudget {
    in_flight: AtomicUsize,
    max_concurrent: usize,
    shed_total: AtomicUsize,
}

/// RAII permit automatically releasing one Tarpit concurrency slot on drop.
pub struct TarpitPermit<'a> {
    budget: &'a TarpitBudget,
}

impl Drop for TarpitPermit<'_> {
    fn drop(&mut self) {
        self.budget.in_flight.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Default for TarpitBudget {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_CONCURRENT_TARPITS)
    }
}

impl TarpitBudget {
    pub fn new(max_concurrent: usize) -> Self {
        Self {
            in_flight: AtomicUsize::new(0),
            max_concurrent: max_concurrent.max(1),
            shed_total: AtomicUsize::new(0),
        }
    }

    /// Try to acquire a slot; returns `None` when saturated (caller returns instant decoy).
    pub fn try_acquire(&self) -> Option<TarpitPermit<'_>> {
        let mut current = self.in_flight.load(Ordering::Relaxed);
        while current < self.max_concurrent {
            match self.in_flight.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Some(TarpitPermit { budget: self }),
                Err(actual) => current = actual,
            }
        }
        self.shed_total.fetch_add(1, Ordering::Relaxed);
        None
    }

    /// Adaptively scale sleep delay down once utilization crosses 75% to protect tail availability.
    pub fn adaptive_delay_ms(&self, base_ms: u64) -> u64 {
        let active = self.in_flight.load(Ordering::Relaxed);
        if active >= self.max_concurrent {
            return 0;
        }
        let util_pct = (active * 100) / self.max_concurrent;
        if util_pct >= 90 {
            base_ms / 4
        } else if util_pct >= 75 {
            base_ms / 2
        } else {
            base_ms
        }
    }

    pub fn in_flight(&self) -> usize {
        self.in_flight.load(Ordering::Relaxed)
    }

    pub fn shed_total(&self) -> usize {
        self.shed_total.load(Ordering::Relaxed)
    }
}

/// Async responder crafting delayed, realistic decoy HTTP/MCP responses.
pub struct TarpitResponder {
    loot: HoneyLootRegistry,
    budget: Arc<TarpitBudget>,
    demo_headers: bool,
}

impl TarpitResponder {
    pub fn new(initial_loot: Vec<HoneyLootEntry>, demo_headers: bool) -> Self {
        Self {
            loot: HoneyLootRegistry::from_entries(initial_loot),
            budget: Arc::new(TarpitBudget::default()),
            demo_headers,
        }
    }

    pub fn with_budget(mut self, budget: Arc<TarpitBudget>) -> Self {
        self.budget = budget;
        self
    }

    pub fn budget(&self) -> Arc<TarpitBudget> {
        Arc::clone(&self.budget)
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
        let raw_delay_ms = base_delay_ms.saturating_add(severity_bonus_ms);
        let status_code = tpl.map(|t| t.status_code).unwrap_or(200);
        let content_type = tpl
            .map(|t| t.content_type.as_str())
            .unwrap_or("application/json");
        let inject_loot = tpl.map(|t| t.inject_honey_loot).unwrap_or(true);
        let raw_body = tpl.map(|t| t.body.as_str()).unwrap_or(DEFAULT_TARPIT_BODY);

        // Acquire bounded permit; shed delay to instant decoy response when saturated.
        if let Some(_permit) = self.budget.try_acquire() {
            let delay_ms = self.budget.adaptive_delay_ms(raw_delay_ms);
            if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tarpit_budget_caps_concurrency_and_scales_delay() {
        let budget = TarpitBudget::new(4);
        let p1 = budget.try_acquire().expect("slot 1");
        let p2 = budget.try_acquire().expect("slot 2");
        assert_eq!(budget.adaptive_delay_ms(200), 200); // 50%

        let p3 = budget.try_acquire().expect("slot 3");
        assert_eq!(budget.adaptive_delay_ms(200), 100); // 75%

        let p4 = budget.try_acquire().expect("slot 4");
        assert_eq!(budget.adaptive_delay_ms(200), 0); // 100%

        // Saturated -> sheds cleanly.
        assert!(budget.try_acquire().is_none());
        assert_eq!(budget.shed_total(), 1);

        drop((p1, p2, p3, p4));
        assert_eq!(budget.in_flight(), 0);
        assert!(budget.try_acquire().is_some());
    }
}
