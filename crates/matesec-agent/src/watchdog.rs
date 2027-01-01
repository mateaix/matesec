//! Lock-free watchdog for 24×7 unattended agent patrol loops.
//!
//! Tracks heartbeat timestamps, consecutive failure streaks, and storage pressure
//! using pure atomics so health checks never contend with the data plane.

use crate::loop_guard::full_jitter_backoff_ms;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const STATE_HEALTHY: u8 = 0;
const STATE_DEGRADED: u8 = 1;
const STATE_RECOVERING: u8 = 2;

/// Health posture reported by [`AgentWatchdog`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatchdogState {
    Healthy,
    Degraded,
    Recovering,
}

impl WatchdogState {
    fn from_u8(v: u8) -> Self {
        match v {
            STATE_DEGRADED => WatchdogState::Degraded,
            STATE_RECOVERING => WatchdogState::Recovering,
            _ => WatchdogState::Healthy,
        }
    }
}

/// Serializable watchdog snapshot exported over status IPC/telemetry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchdogSnapshot {
    pub state: WatchdogState,
    pub last_heartbeat_ms: u64,
    pub consecutive_failures: u64,
    pub total_recoveries: u64,
    pub storage_pressure: bool,
    pub stale: bool,
}

/// Lock-free self-healing watchdog shared between patrol loops and status handlers.
#[derive(Debug)]
pub struct AgentWatchdog {
    state: AtomicU8,
    last_heartbeat_ms: AtomicU64,
    consecutive_failures: AtomicU64,
    total_recoveries: AtomicU64,
    storage_pressure: AtomicBool,
    degrade_after_failures: u64,
    stale_after_ms: u64,
}

impl Default for AgentWatchdog {
    fn default() -> Self {
        Self::new(3, 120_000)
    }
}

impl AgentWatchdog {
    pub fn new(degrade_after_failures: u64, stale_after_ms: u64) -> Self {
        Self {
            state: AtomicU8::new(STATE_HEALTHY),
            last_heartbeat_ms: AtomicU64::new(now_ms()),
            consecutive_failures: AtomicU64::new(0),
            total_recoveries: AtomicU64::new(0),
            storage_pressure: AtomicBool::new(false),
            degrade_after_failures: degrade_after_failures.max(1),
            stale_after_ms: stale_after_ms.max(1),
        }
    }

    /// Record a successful patrol tick; transitions `Degraded -> Recovering -> Healthy`.
    pub fn record_success(&self) {
        self.last_heartbeat_ms.store(now_ms(), Ordering::Relaxed);
        let prev_failures = self.consecutive_failures.swap(0, Ordering::Relaxed);
        let prev_state = self.state.load(Ordering::Relaxed);
        if prev_state == STATE_DEGRADED || prev_failures >= self.degrade_after_failures {
            self.state.store(STATE_RECOVERING, Ordering::Relaxed);
            self.total_recoveries.fetch_add(1, Ordering::Relaxed);
        } else if prev_state == STATE_RECOVERING {
            self.state.store(STATE_HEALTHY, Ordering::Relaxed);
        }
    }

    /// Record a failed tick and return the recommended jittered backoff in milliseconds.
    pub fn record_failure(&self) -> u64 {
        let fails = self.consecutive_failures.fetch_add(1, Ordering::Relaxed) + 1;
        if fails >= self.degrade_after_failures {
            self.state.store(STATE_DEGRADED, Ordering::Relaxed);
        }
        full_jitter_backoff_ms(1_000, 60_000, fails as usize, fails.wrapping_mul(31))
    }

    /// Flag or clear local SQLite/disk pressure.
    pub fn set_storage_pressure(&self, high: bool) {
        self.storage_pressure.store(high, Ordering::Relaxed);
        if high && self.state.load(Ordering::Relaxed) == STATE_HEALTHY {
            self.state.store(STATE_DEGRADED, Ordering::Relaxed);
        } else if !high
            && self.consecutive_failures.load(Ordering::Relaxed) == 0
            && self.state.load(Ordering::Relaxed) == STATE_DEGRADED
        {
            self.state.store(STATE_HEALTHY, Ordering::Relaxed);
        }
    }

    pub fn snapshot(&self) -> WatchdogSnapshot {
        let last = self.last_heartbeat_ms.load(Ordering::Relaxed);
        let stale = now_ms().saturating_sub(last) > self.stale_after_ms;
        let state = if stale {
            WatchdogState::Degraded
        } else {
            WatchdogState::from_u8(self.state.load(Ordering::Relaxed))
        };
        WatchdogSnapshot {
            state,
            last_heartbeat_ms: last,
            consecutive_failures: self.consecutive_failures.load(Ordering::Relaxed),
            total_recoveries: self.total_recoveries.load(Ordering::Relaxed),
            storage_pressure: self.storage_pressure.load(Ordering::Relaxed),
            stale,
        }
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transitions_healthy_degraded_recovering_healthy() {
        let wd = AgentWatchdog::new(2, 60_000);
        assert_eq!(wd.snapshot().state, WatchdogState::Healthy);

        let b1 = wd.record_failure();
        assert!(b1 >= 1000);
        assert_eq!(wd.snapshot().state, WatchdogState::Healthy);

        let _b2 = wd.record_failure();
        assert_eq!(wd.snapshot().state, WatchdogState::Degraded);

        wd.record_success();
        assert_eq!(wd.snapshot().state, WatchdogState::Recovering);
        assert_eq!(wd.snapshot().total_recoveries, 1);

        wd.record_success();
        assert_eq!(wd.snapshot().state, WatchdogState::Healthy);
    }

    #[test]
    fn storage_pressure_degrades_and_clears() {
        let wd = AgentWatchdog::new(3, 60_000);
        wd.set_storage_pressure(true);
        assert_eq!(wd.snapshot().state, WatchdogState::Degraded);
        wd.set_storage_pressure(false);
        assert_eq!(wd.snapshot().state, WatchdogState::Healthy);
    }
}
