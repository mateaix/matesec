//! Lock-free in-memory runtime counters & latency percentile histogram
//! (modeled after Octop's METRICS facade, implemented with zero-contention
//! Rust atomics and zero heap allocation on the hot path).

use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};

const HISTOGRAM_BUCKETS: usize = 12;

/// Upper bounds in microseconds for each logarithmic latency bucket.
const BUCKET_UPPER_US: [u64; HISTOGRAM_BUCKETS] = [
    50, 100, 200, 400, 800, 1_500, 3_000, 6_000, 12_000, 25_000, 50_000, u64::MAX,
];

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
    #[serde(default)]
    pub p50_us: u64,
    #[serde(default)]
    pub p95_us: u64,
    #[serde(default)]
    pub p99_us: u64,
    pub policy_reloads: u64,
    pub active_isolated_sessions: u64,
    #[serde(default)]
    pub dlp_redactions_total: u64,
    #[serde(default)]
    pub mcp_poisoning_blocked: u64,
}

/// Atomic metrics collector safe to share across all Tokio worker threads.
#[derive(Debug)]
pub struct RuntimeMetrics {
    pub requests_total: AtomicU64,
    pub allowed_total: AtomicU64,
    pub warned_total: AtomicU64,
    pub blocked_total: AtomicU64,
    pub tarpitted_total: AtomicU64,
    pub honey_loot_hits: AtomicU64,
    pub total_decision_us: AtomicU64,
    pub max_decision_us: AtomicU64,
    pub latency_buckets: [AtomicU64; HISTOGRAM_BUCKETS],
    pub policy_reloads: AtomicU64,
    pub active_isolated_sessions: AtomicU64,
    pub dlp_redactions_total: AtomicU64,
    pub mcp_poisoning_blocked: AtomicU64,
}

impl Default for RuntimeMetrics {
    fn default() -> Self {
        Self {
            requests_total: AtomicU64::new(0),
            allowed_total: AtomicU64::new(0),
            warned_total: AtomicU64::new(0),
            blocked_total: AtomicU64::new(0),
            tarpitted_total: AtomicU64::new(0),
            honey_loot_hits: AtomicU64::new(0),
            total_decision_us: AtomicU64::new(0),
            max_decision_us: AtomicU64::new(0),
            latency_buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            policy_reloads: AtomicU64::new(0),
            active_isolated_sessions: AtomicU64::new(0),
            dlp_redactions_total: AtomicU64::new(0),
            mcp_poisoning_blocked: AtomicU64::new(0),
        }
    }
}

fn bucket_index(latency_us: u64) -> usize {
    for (idx, &upper) in BUCKET_UPPER_US.iter().enumerate() {
        if latency_us <= upper {
            return idx;
        }
    }
    HISTOGRAM_BUCKETS - 1
}

impl RuntimeMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a decision latency in microseconds and atomically update histogram + max watermark.
    pub fn record_latency_us(&self, latency_us: u64) {
        self.total_decision_us
            .fetch_add(latency_us, Ordering::Relaxed);
        let idx = bucket_index(latency_us);
        self.latency_buckets[idx].fetch_add(1, Ordering::Relaxed);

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

    fn percentile_us(&self, pct: f64, max_seen: u64) -> u64 {
        let mut counts = [0u64; HISTOGRAM_BUCKETS];
        let mut total: u64 = 0;
        for (i, b) in self.latency_buckets.iter().enumerate() {
            let v = b.load(Ordering::Relaxed);
            counts[i] = v;
            total = total.saturating_add(v);
        }
        if total == 0 {
            return 0;
        }
        let target = ((total as f64) * pct).ceil().max(1.0) as u64;
        let mut cum = 0u64;
        for (i, &c) in counts.iter().enumerate() {
            cum = cum.saturating_add(c);
            if cum >= target {
                return BUCKET_UPPER_US[i].min(max_seen.max(BUCKET_UPPER_US[0]));
            }
        }
        max_seen
    }

    pub fn snapshot(&self) -> MetricsSnapshot {
        let requests_total = self.requests_total.load(Ordering::Relaxed);
        let total_us = self.total_decision_us.load(Ordering::Relaxed);
        let max_decision_us = self.max_decision_us.load(Ordering::Relaxed);
        let avg_decision_us = total_us.checked_div(requests_total).unwrap_or(0);
        MetricsSnapshot {
            requests_total,
            allowed_total: self.allowed_total.load(Ordering::Relaxed),
            warned_total: self.warned_total.load(Ordering::Relaxed),
            blocked_total: self.blocked_total.load(Ordering::Relaxed),
            tarpitted_total: self.tarpitted_total.load(Ordering::Relaxed),
            honey_loot_hits: self.honey_loot_hits.load(Ordering::Relaxed),
            avg_decision_us,
            max_decision_us,
            p50_us: self.percentile_us(0.50, max_decision_us),
            p95_us: self.percentile_us(0.95, max_decision_us),
            p99_us: self.percentile_us(0.99, max_decision_us),
            policy_reloads: self.policy_reloads.load(Ordering::Relaxed),
            active_isolated_sessions: self.active_isolated_sessions.load(Ordering::Relaxed),
            dlp_redactions_total: self.dlp_redactions_total.load(Ordering::Relaxed),
            mcp_poisoning_blocked: self.mcp_poisoning_blocked.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn histogram_computes_accurate_percentiles_over_1000_samples() {
        let m = RuntimeMetrics::new();
        for i in 1..=1000u64 {
            m.requests_total.fetch_add(1, Ordering::Relaxed);
            // 500 fast (<=100us), 450 medium (<=400us), 40 slow (<=1500us), 10 tail (<=6000us)
            let lat = if i <= 500 {
                80
            } else if i <= 950 {
                350
            } else if i <= 990 {
                1200
            } else {
                5500
            };
            m.record_latency_us(lat);
        }
        let snap = m.snapshot();
        assert_eq!(snap.p50_us, 100);
        assert_eq!(snap.p95_us, 400);
        assert_eq!(snap.p99_us, 1500);
        assert_eq!(snap.max_decision_us, 5500);
    }
}
