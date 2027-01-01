//! Security-aware context window compaction engine
//! (benchmarked from Octop `compaction.py`).
//!
//! Guarantees that pinned security events (active alerts, IOCs, Honey-LOOT hits,
//! micro-isolation decisions) are NEVER evicted during 24×7 unattended compaction
//! while trimming low-priority chatter to stay safely under `max_input_tokens`.

use serde::{Deserialize, Serialize};

/// Compaction thresholds modeled after Octop's `compaction.py`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompactionPolicy {
    pub trigger_fraction: f32,
    pub keep_fraction: f32,
    pub trim_tokens: usize,
    pub max_input_tokens: usize,
}

impl Default for CompactionPolicy {
    fn default() -> Self {
        Self {
            trigger_fraction: 0.80,
            keep_fraction: 0.10,
            trim_tokens: 8_000,
            max_input_tokens: 128_000,
        }
    }
}

/// One conversation/tool turn held in an agent's long-running working memory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextTurn {
    pub role: String,
    pub content: String,
    pub tokens: usize,
    pub pinned_security: bool,
}

/// Result emitted by `compact_turns`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompactionResult {
    pub triggered: bool,
    pub evicted_count: usize,
    pub evicted_tokens: usize,
    pub remaining_tokens: usize,
    pub summary_stub: String,
    pub kept_turns: Vec<ContextTurn>,
}

/// Compact `turns` when total token volume crosses `trigger_fraction * max_input_tokens`.
/// Pinned security turns and the newest tail within `keep_budget` are preserved verbatim.
pub fn compact_turns(turns: &[ContextTurn], policy: &CompactionPolicy) -> CompactionResult {
    let total_tokens: usize = turns.iter().map(|t| t.tokens).sum();
    let trigger_at = ((policy.max_input_tokens as f32) * policy.trigger_fraction.clamp(0.1, 1.0)) as usize;
    if total_tokens <= trigger_at {
        return CompactionResult {
            triggered: false,
            evicted_count: 0,
            evicted_tokens: 0,
            remaining_tokens: total_tokens,
            summary_stub: String::new(),
            kept_turns: turns.to_vec(),
        };
    }

    let keep_budget = ((policy.max_input_tokens as f32) * policy.keep_fraction.clamp(0.05, 0.5)) as usize;
    let mut keep_flags = vec![false; turns.len()];
    let mut tail_tokens = 0usize;

    // Always keep pinned security turns.
    for (i, t) in turns.iter().enumerate() {
        if t.pinned_security {
            keep_flags[i] = true;
        }
    }

    // Keep the newest turns up to keep_budget (at least the very last turn).
    for (i, t) in turns.iter().enumerate().rev() {
        if i == turns.len().saturating_sub(1) || tail_tokens + t.tokens <= keep_budget {
            keep_flags[i] = true;
            tail_tokens = tail_tokens.saturating_add(t.tokens);
        } else if !keep_flags[i] {
            break;
        }
    }

    let mut kept = Vec::new();
    let mut evicted_count = 0usize;
    let mut evicted_tokens = 0usize;
    let mut evicted_roles = Vec::new();
    for (i, t) in turns.iter().enumerate() {
        if keep_flags[i] {
            kept.push(t.clone());
        } else {
            evicted_count += 1;
            evicted_tokens = evicted_tokens.saturating_add(t.tokens);
            if evicted_roles.len() < 3 && !evicted_roles.contains(&t.role) {
                evicted_roles.push(t.role.clone());
            }
        }
    }

    let remaining_tokens: usize = kept.iter().map(|t| t.tokens).sum();
    let summary_stub = if evicted_count > 0 {
        format!(
            "[compacted {evicted_count} turn(s), ~{evicted_tokens} tokens evicted (roles: {})]",
            evicted_roles.join(",")
        )
    } else {
        String::new()
    };

    CompactionResult {
        triggered: true,
        evicted_count,
        evicted_tokens,
        remaining_tokens,
        summary_stub,
        kept_turns: kept,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_pinned_security_turns_during_compaction() {
        let policy = CompactionPolicy {
            trigger_fraction: 0.5,
            keep_fraction: 0.15,
            trim_tokens: 100,
            max_input_tokens: 1_000,
        };
        let turns = vec![
            ContextTurn {
                role: "assistant".into(),
                content: "old chatter 1".into(),
                tokens: 200,
                pinned_security: false,
            },
            ContextTurn {
                role: "security".into(),
                content: "HL_DB_DSN_03 honey-loot triggered by 10.0.2.9".into(),
                tokens: 80,
                pinned_security: true,
            },
            ContextTurn {
                role: "tool".into(),
                content: "verbose scan output".into(),
                tokens: 250,
                pinned_security: false,
            },
            ContextTurn {
                role: "user".into(),
                content: "latest status?".into(),
                tokens: 100,
                pinned_security: false,
            },
        ];

        let res = compact_turns(&turns, &policy);
        assert!(res.triggered);
        assert!(res.evicted_count >= 1);
        assert!(res
            .kept_turns
            .iter()
            .any(|t| t.pinned_security && t.content.contains("HL_DB_DSN_03")));
        assert!(res.kept_turns.iter().any(|t| t.content == "latest status?"));
    }

    #[test]
    fn skips_compaction_below_trigger_threshold() {
        let policy = CompactionPolicy::default();
        let turns = vec![ContextTurn {
            role: "user".into(),
            content: "hi".into(),
            tokens: 10,
            pinned_security: false,
        }];
        let res = compact_turns(&turns, &policy);
        assert!(!res.triggered);
        assert_eq!(res.evicted_count, 0);
    }
}
