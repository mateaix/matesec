//! Per-session trust, taint, tool-chain history, and sliding-window rate tracker.
//!
//! Inspired by Octop's `HitlSessionPolicy` sticky per-thread state, extended for
//! active defense with secret-read taint flags and automatic session micro-isolation.

use crate::killchain::{
    classify_phase, evaluate_kill_chain_and_fingerprint, AgentFingerprint, ChainEdge,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::RwLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_RECENT_TOOLS: usize = 32;
const MAX_UNIQUE_PATHS: usize = 64;
const MAX_CHAIN_EDGES: usize = 32;
const DEFAULT_ISOLATION_SECS: u64 = 300;

/// Per-session trust / containment mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionMode {
    Normal,
    Smart,
    Restricted,
    Isolated,
}

impl SessionMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            SessionMode::Normal => "normal",
            SessionMode::Smart => "smart",
            SessionMode::Restricted => "restricted",
            SessionMode::Isolated => "isolated",
        }
    }
}

#[derive(Debug, Clone)]
struct SessionState {
    timestamps: VecDeque<Instant>,
    last_seen: Instant,
    recent_tools: VecDeque<String>,
    unique_paths: HashSet<String>,
    chain_edges: VecDeque<ChainEdge>,
    next_step_index: u32,
    retry_after_block: u32,
    last_blocked: bool,
    read_secret: bool,
    risk_score: i64,
    mode: SessionMode,
    isolated_until: Option<Instant>,
}

impl Default for SessionState {
    fn default() -> Self {
        Self {
            timestamps: VecDeque::new(),
            last_seen: Instant::now(),
            recent_tools: VecDeque::new(),
            unique_paths: HashSet::new(),
            chain_edges: VecDeque::new(),
            next_step_index: 1,
            retry_after_block: 0,
            last_blocked: false,
            read_secret: false,
            risk_score: 0,
            mode: SessionMode::Normal,
            isolated_until: None,
        }
    }
}

/// Immutable snapshot passed into L0/L1/L2 evaluation for the current request.
#[derive(Debug, Clone)]
pub struct SessionSnapshot {
    pub rate_rpm: u64,
    pub recent_tools: Vec<String>,
    pub unique_paths_count: usize,
    pub chain_edges: Vec<ChainEdge>,
    pub retry_after_block: u32,
    pub read_secret: bool,
    pub risk_score: i64,
    pub mode: SessionMode,
    pub is_isolated: bool,
}

/// Serializable session summary exported over IPC, CLI, REPL, and TUI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionInfo {
    pub session_id: String,
    pub mode: SessionMode,
    pub rate_rpm: u64,
    pub recent_tools: Vec<String>,
    pub read_secret: bool,
    pub risk_score: i64,
}

/// Thread-safe session tracker using sliding windows and bounded tool histories.
pub struct SessionTracker {
    sessions: RwLock<HashMap<String, SessionState>>,
    max_sessions: usize,
}

impl Default for SessionTracker {
    fn default() -> Self {
        Self::new(10_000)
    }
}

impl SessionTracker {
    pub fn new(max_sessions: usize) -> Self {
        Self {
            sessions: RwLock::new(HashMap::new()),
            max_sessions,
        }
    }

    /// Record an incoming request in the sliding window and return the updated snapshot.
    pub fn record_request(
        &self,
        session_id: &str,
        window_secs: u64,
        path: &str,
        mcp_tool: &str,
        read_secret_hint: bool,
    ) -> SessionSnapshot {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        self.record_request_with_context(
            session_id,
            window_secs,
            path,
            mcp_tool,
            "",
            0.0,
            read_secret_hint,
            now_ms,
        )
    }

    /// Record an incoming request along with MCP args, payload entropy, and explicit timestamp.
    #[allow(clippy::too_many_arguments)]
    pub fn record_request_with_context(
        &self,
        session_id: &str,
        window_secs: u64,
        path: &str,
        mcp_tool: &str,
        mcp_args: &str,
        entropy: f32,
        read_secret_hint: bool,
        timestamp_ms: i64,
    ) -> SessionSnapshot {
        let now = Instant::now();
        let window = Duration::from_secs(window_secs.max(1));

        let mut map = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        if map.len() >= self.max_sessions && !map.contains_key(session_id) {
            // LRU eviction that protects actively isolated sessions from being displaced by flood traffic.
            let evict_key = map
                .iter()
                .filter(|(_, st)| {
                    !(st.mode == SessionMode::Isolated
                        && st.isolated_until.map(|u| now < u).unwrap_or(true))
                })
                .min_by_key(|(_, st)| st.last_seen)
                .map(|(k, _)| k.clone())
                .or_else(|| {
                    map.iter()
                        .min_by_key(|(_, st)| st.last_seen)
                        .map(|(k, _)| k.clone())
                });
            if let Some(key) = evict_key {
                map.remove(&key);
            }
        }

        let state = map.entry(session_id.to_string()).or_default();
        state.last_seen = now;

        // Expire old isolation if timer elapsed.
        if let Some(until) = state.isolated_until {
            if now >= until {
                state.isolated_until = None;
                state.mode = SessionMode::Restricted;
            }
        }

        // Slide rate window.
        while let Some(front) = state.timestamps.front() {
            if now.duration_since(*front) > window {
                state.timestamps.pop_front();
            } else {
                break;
            }
        }
        state.timestamps.push_back(now);

        if state.last_blocked {
            state.retry_after_block = state.retry_after_block.saturating_add(1);
        }

        if !path.is_empty() && state.unique_paths.len() < MAX_UNIQUE_PATHS {
            state.unique_paths.insert(path.to_string());
        }

        if !mcp_tool.is_empty() && !state.recent_tools.iter().any(|t| t == mcp_tool) {
            if state.recent_tools.len() >= MAX_RECENT_TOOLS {
                state.recent_tools.pop_front();
            }
            state.recent_tools.push_back(mcp_tool.to_string());
        }

        if read_secret_hint {
            state.read_secret = true;
            state.risk_score = state.risk_score.saturating_add(20).min(100);
        }

        let phase = classify_phase(mcp_tool, path, mcp_args, read_secret_hint);
        if phase == crate::killchain::KillChainPhase::SecretAccess {
            state.read_secret = true;
        }
        if state.chain_edges.len() >= MAX_CHAIN_EDGES {
            state.chain_edges.pop_front();
        }
        let step_index = state.next_step_index;
        state.next_step_index = state.next_step_index.saturating_add(1);
        state.chain_edges.push_back(ChainEdge {
            step_index,
            timestamp_ms,
            tool: mcp_tool.to_string(),
            path: path.to_string(),
            phase,
            tainted: state.read_secret,
            entropy,
            action: "pending".to_string(),
        });

        // Normalize to requests-per-minute even if window differs from 60s.
        let count = state.timestamps.len() as u64;
        let rate_rpm = if window_secs == 60 || window_secs == 0 {
            count
        } else {
            count.saturating_mul(60) / window_secs
        };

        SessionSnapshot {
            rate_rpm,
            recent_tools: state.recent_tools.iter().cloned().collect(),
            unique_paths_count: state.unique_paths.len(),
            chain_edges: state.chain_edges.iter().cloned().collect(),
            retry_after_block: state.retry_after_block,
            read_secret: state.read_secret,
            risk_score: state.risk_score,
            mode: state.mode,
            is_isolated: state.mode == SessionMode::Isolated,
        }
    }

    /// Record the enforcement action for the session's latest step to track retry persistence.
    pub fn record_decision_outcome(&self, session_id: &str, action: &str, blocked_or_tarpit: bool) {
        let mut map = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        if let Some(state) = map.get_mut(session_id) {
            state.last_blocked = blocked_or_tarpit;
            if let Some(last) = state.chain_edges.back_mut() {
                last.action = action.to_string();
            }
        }
    }

    /// Compute the live agentic behavioral fingerprint for one session.
    pub fn session_fingerprint(&self, session_id: &str) -> Option<AgentFingerprint> {
        let map = self.sessions.read().unwrap_or_else(|e| e.into_inner());
        let state = map.get(session_id)?;
        let edges: Vec<ChainEdge> = state.chain_edges.iter().cloned().collect();
        let (fp, _) = evaluate_kill_chain_and_fingerprint(
            session_id,
            &edges,
            state.read_secret,
            state.retry_after_block,
            state.risk_score,
        );
        Some(fp)
    }

    /// Return behavioral fingerprints for all tracked sessions sorted by risk score descending.
    pub fn list_fingerprints(&self) -> Vec<AgentFingerprint> {
        let map = self.sessions.read().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<AgentFingerprint> = map
            .iter()
            .map(|(id, state)| {
                let edges: Vec<ChainEdge> = state.chain_edges.iter().cloned().collect();
                let (fp, _) = evaluate_kill_chain_and_fingerprint(
                    id,
                    &edges,
                    state.read_secret,
                    state.retry_after_block,
                    state.risk_score,
                );
                fp
            })
            .collect();
        out.sort_by(|a, b| {
            b.risk_score
                .cmp(&a.risk_score)
                .then_with(|| b.bot_score.cmp(&a.bot_score))
                .then_with(|| a.session_id.cmp(&b.session_id))
        });
        out
    }

    /// Place a session into temporary micro-isolation (all future requests steered to Tarpit).
    pub fn isolate(&self, session_id: &str, duration_secs: Option<u64>) {
        let mut map = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        let state = map.entry(session_id.to_string()).or_default();
        state.mode = SessionMode::Isolated;
        state.risk_score = 100;
        state.isolated_until =
            Some(Instant::now() + Duration::from_secs(duration_secs.unwrap_or(DEFAULT_ISOLATION_SECS)));
    }

    /// Add risk score to a session after a suspicious decision.
    pub fn add_risk(&self, session_id: &str, delta: i64) {
        let mut map = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        let state = map.entry(session_id.to_string()).or_default();
        state.risk_score = state.risk_score.saturating_add(delta).min(100);
    }

    /// Reset a session back to normal trust state.
    pub fn reset(&self, session_id: &str) {
        let mut map = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        map.remove(session_id);
    }

    /// Count currently isolated sessions.
    pub fn isolated_count(&self) -> u64 {
        let now = Instant::now();
        let map = self.sessions.read().unwrap_or_else(|e| e.into_inner());
        map.values()
            .filter(|s| {
                s.mode == SessionMode::Isolated
                    && s.isolated_until.map(|u| now < u).unwrap_or(true)
            })
            .count() as u64
    }

    /// Return all tracked sessions sorted by descending risk score, then session ID.
    pub fn list_sessions(&self) -> Vec<SessionInfo> {
        let now = Instant::now();
        let map = self.sessions.read().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<SessionInfo> = map
            .iter()
            .map(|(id, state)| {
                let mode = match (state.mode, state.isolated_until) {
                    (SessionMode::Isolated, Some(until)) if now >= until => SessionMode::Restricted,
                    (m, _) => m,
                };
                SessionInfo {
                    session_id: id.clone(),
                    mode,
                    rate_rpm: state.timestamps.len() as u64,
                    recent_tools: state.recent_tools.iter().cloned().collect(),
                    read_secret: state.read_secret,
                    risk_score: state.risk_score,
                }
            })
            .collect();
        out.sort_by(|a, b| {
            b.risk_score
                .cmp(&a.risk_score)
                .then_with(|| a.session_id.cmp(&b.session_id))
        });
        out
    }

    /// Current number of sessions retained in memory.
    pub fn session_count(&self) -> usize {
        let map = self.sessions.read().unwrap_or_else(|e| e.into_inner());
        map.len()
    }

    /// Evict non-isolated sessions (and expired isolations) idle longer than `idle_ttl`.
    pub fn sweep_idle(&self, idle_ttl: Duration) -> usize {
        let now = Instant::now();
        let mut map = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        let before = map.len();
        map.retain(|_, state| {
            let active_iso = state.mode == SessionMode::Isolated
                && state.isolated_until.map(|u| now < u).unwrap_or(true);
            if active_iso {
                return true;
            }
            now.duration_since(state.last_seen) <= idle_ttl
        });
        before.saturating_sub(map.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lru_eviction_protects_isolated_sessions_from_flood() {
        let tracker = SessionTracker::new(3);
        tracker.record_request("attacker", 60, "/mcp", "read_file", true);
        tracker.isolate("attacker", Some(300));
        std::thread::sleep(Duration::from_millis(2));
        tracker.record_request("user-old", 60, "/api/health", "", false);
        std::thread::sleep(Duration::from_millis(2));
        tracker.record_request("user-new", 60, "/api/health", "", false);
        std::thread::sleep(Duration::from_millis(2));
        // Triggers eviction of oldest non-isolated (`user-old`), preserving `attacker`.
        tracker.record_request("user-flood", 60, "/api/health", "", false);

        assert_eq!(tracker.session_count(), 3);
        let ids: Vec<String> = tracker.list_sessions().into_iter().map(|s| s.session_id).collect();
        assert!(ids.contains(&"attacker".to_string()), "isolated session must survive flood");
        assert!(!ids.contains(&"user-old".to_string()), "oldest non-isolated should be evicted");
    }

    #[test]
    fn sweep_idle_frees_stale_but_keeps_isolated() {
        let tracker = SessionTracker::new(10);
        tracker.record_request("stale", 60, "/docs", "", false);
        tracker.record_request("isolated", 60, "/mcp", "bash", true);
        tracker.isolate("isolated", Some(60));
        std::thread::sleep(Duration::from_millis(15));
        let evicted = tracker.sweep_idle(Duration::from_millis(5));
        assert_eq!(evicted, 1);
        assert_eq!(tracker.session_count(), 1);
    }
}
