//! Consecutive-tool and ping-pong loop breaker with jittered exponential backoff
//! (benchmarked from Octop `ConsecutiveToolCallMiddleware` & `RetryBudget`).
//!
//! Stops runaway 24×7 AI agents stuck repeating identical failed tool calls or
//! oscillating `A -> B -> A -> B` loops that burn tokens and flood target APIs.

use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

/// Verdict emitted after recording a single tool invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LoopVerdict {
    Allow,
    Warn { pattern: String, count: usize },
    Break { pattern: String, count: usize, cooldown_ms: u64 },
}

/// Bounded per-session tool-call loop detector.
#[derive(Debug, Clone)]
pub struct ToolLoopGuard {
    history: VecDeque<String>,
    max_history: usize,
    consecutive_limit: usize,
    ping_pong_pairs_limit: usize,
}

impl Default for ToolLoopGuard {
    fn default() -> Self {
        Self::new(16, 4, 3)
    }
}

impl ToolLoopGuard {
    pub fn new(max_history: usize, consecutive_limit: usize, ping_pong_pairs_limit: usize) -> Self {
        Self {
            history: VecDeque::with_capacity(max_history.max(8)),
            max_history: max_history.max(8),
            consecutive_limit: consecutive_limit.max(2),
            ping_pong_pairs_limit: ping_pong_pairs_limit.max(2),
        }
    }

    /// Record a tool invocation signature (`tool_name` + normalized args hash/key).
    pub fn record_call(&mut self, signature: &str) -> LoopVerdict {
        if self.history.len() >= self.max_history {
            self.history.pop_front();
        }
        self.history.push_back(signature.to_string());

        // 1. Identical consecutive repeats: A, A, A, A
        let consecutive = self
            .history
            .iter()
            .rev()
            .take_while(|s| s.as_str() == signature)
            .count();
        if consecutive >= self.consecutive_limit {
            return LoopVerdict::Break {
                pattern: "consecutive_repeat".to_string(),
                count: consecutive,
                cooldown_ms: full_jitter_backoff_ms(1000, 60_000, consecutive, 42),
            };
        }
        if consecutive + 1 == self.consecutive_limit {
            return LoopVerdict::Warn {
                pattern: "consecutive_repeat".to_string(),
                count: consecutive,
            };
        }

        // 2. Ping-pong oscillation: A, B, A, B, A, B
        let needed = self.ping_pong_pairs_limit * 2;
        if self.history.len() >= needed {
            let tail: Vec<&String> = self.history.iter().rev().take(needed).collect();
            let b = tail[0];
            let a = tail[1];
            if a != b {
                let oscillating = tail
                    .iter()
                    .enumerate()
                    .all(|(i, s)| if i % 2 == 0 { *s == b } else { *s == a });
                if oscillating {
                    return LoopVerdict::Break {
                        pattern: "ping_pong_oscillation".to_string(),
                        count: self.ping_pong_pairs_limit,
                        cooldown_ms: full_jitter_backoff_ms(
                            1500,
                            60_000,
                            self.ping_pong_pairs_limit,
                            77,
                        ),
                    };
                }
            }
        }

        LoopVerdict::Allow
    }

    pub fn reset(&mut self) {
        self.history.clear();
    }
}

/// Deterministic full-jitter exponential backoff (`0..=min(max_ms, base_ms * 2^attempt)`).
/// Deterministic seed keeps tests reproducible while spreading fleet retries in production.
pub fn full_jitter_backoff_ms(base_ms: u64, max_ms: u64, attempt: usize, seed: u64) -> u64 {
    let shift = attempt.min(16) as u32;
    let exp = base_ms.saturating_mul(1u64 << shift).min(max_ms.max(base_ms));
    // SplitMix-inspired mixing for uniform spread without external rand crate.
    let mut z = seed.wrapping_add(attempt as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    let floor = (exp / 2).max(1);
    floor.saturating_add(z % (exp.saturating_sub(floor).max(1)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn breaks_consecutive_identical_tool_calls() {
        let mut g = ToolLoopGuard::new(16, 4, 3);
        assert_eq!(g.record_call("bash:whoami"), LoopVerdict::Allow);
        assert_eq!(g.record_call("bash:whoami"), LoopVerdict::Allow);
        assert!(matches!(
            g.record_call("bash:whoami"),
            LoopVerdict::Warn { count: 3, .. }
        ));
        assert!(matches!(
            g.record_call("bash:whoami"),
            LoopVerdict::Break { pattern, count: 4, cooldown_ms }
            if pattern == "consecutive_repeat" && cooldown_ms >= 1000
        ));
    }

    #[test]
    fn breaks_ping_pong_oscillation_loop() {
        let mut g = ToolLoopGuard::new(16, 5, 3);
        for _ in 0..2 {
            assert_eq!(g.record_call("read_file:.env"), LoopVerdict::Allow);
            assert_eq!(g.record_call("http_get:status"), LoopVerdict::Allow);
        }
        assert_eq!(g.record_call("read_file:.env"), LoopVerdict::Allow);
        assert!(matches!(
            g.record_call("http_get:status"),
            LoopVerdict::Break { pattern, .. } if pattern == "ping_pong_oscillation"
        ));
    }

    #[test]
    fn jittered_backoff_stays_within_bounds() {
        for attempt in 0..10 {
            let d = full_jitter_backoff_ms(500, 10_000, attempt, 12345);
            assert!(d <= 10_000, "backoff {d} exceeded cap");
            assert!(d >= 250, "backoff {d} below half-floor");
        }
    }
}
