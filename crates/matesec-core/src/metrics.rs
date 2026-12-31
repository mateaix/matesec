//! Lock-free in-memory runtime counters (modeled after Octop's METRICS facade,
//! implemented with zero-contention Rust atomics for the hot path).

use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};

/// Snapshot of runtime counters exported over IPC and Hub heartbeats.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MetricsSnapshot {
    pub requests_total: u64,
    pub allowed_total: u64,
    pub warned_total: u64,
    pub blocked_total: u64,
    pub tarpitted_total: u64,
    pub honey_loot_hits: u64,
    pub avg_decision_us: u64,
    pub max_decision_us: u64,
    pub policy_reloads: u64,
    pub active_isolated_sessions: u64,
    #[serde(default)]
    pub dlp_redactions_total: u64,
    #[serde(default)]
    pub mcp_poisoning_blocked: u64,
}

/// Atomic metrics collector safe to share across all Tokio worker threads.
#[derive(Debug, Default)]
pub struct RuntimeMetrics {
    pub requests_total: AtomicU64,
    pub allowed_total: AtomicU64,
    pub warned_total: AtomicU64,
    pub blocked_total: AtomicU64,
    pub tarpitted_total: AtomicU64,
    pub honey_loot_hits: AtomicU64,
    pub total_decision_us: AtomicU64,
    pub max_decision_us: AtomicU64,
    pub policy_reloads: AtomicU64,
    pub active_isolated_sessions: AtomicU64,
    pub dlp_redactions_total: AtomicU64,
    pub mcp_poisoning_blocked: AtomicU64,
}

impl RuntimeMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a decision latency in microseconds and atomically update the max watermark.
    pub fn record_latency_us(&self, latency_us: u64) {
        self.total_decision_us
            .fetch_add(latency_us, Ordering::Relaxed);
        let mut current = self.max_decision_us.load(Ordering::Relaxed);
        while latency_us > current {
            match self.max_decision_us.compare_exchange_weak(
                current,
                latency_us,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }
    }

    pub fn snapshot(&self) -> MetricsSnapshot {
        let requests_total = self.requests_total.load(Ordering::Relaxed);
        let total_us = self.total_decision_us.load(Ordering::Relaxed);
        let avg_decision_us = total_us.checked_div(requests_total).unwrap_or(0);
        MetricsSnapshot {
            requests_total,
            allowed_total: self.allowed_total.load(Ordering::Relaxed),
            warned_total: self.warned_total.load(Ordering::Relaxed),
            blocked_total: self.blocked_total.load(Ordering::Relaxed),
            tarpitted_total: self.tarpitted_total.load(Ordering::Relaxed),
            honey_loot_hits: self.honey_loot_hits.load(Ordering::Relaxed),
            avg_decision_us,
            max_decision_us: self.max_decision_us.load(Ordering::Relaxed),
            policy_reloads: self.policy_reloads.load(Ordering::Relaxed),
            active_isolated_sessions: self.active_isolated_sessions.load(Ordering::Relaxed),
            dlp_redactions_total: self.dlp_redactions_total.load(Ordering::Relaxed),
            mcp_poisoning_blocked: self.mcp_poisoning_blocked.load(Ordering::Relaxed),
        }
    }
}
