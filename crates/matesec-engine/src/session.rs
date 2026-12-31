//! Per-session trust, taint, tool-chain history, and sliding-window rate tracker.
//!
//! Inspired by Octop's `HitlSessionPolicy` sticky per-thread state, extended for
//! active defense with secret-read taint flags and automatic session micro-isolation.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::RwLock;
use std::time::{Duration, Instant};

const MAX_RECENT_TOOLS: usize = 32;
const MAX_UNIQUE_PATHS: usize = 64;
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
    recent_tools: VecDeque<String>,
    unique_paths: HashSet<String>,
    read_secret: bool,
    risk_score: i64,
    mode: SessionMode,
    isolated_until: Option<Instant>,
}

impl Default for SessionState {
    fn default() -> Self {
        Self {
            timestamps: VecDeque::new(),
            recent_tools: VecDeque::new(),
            unique_paths: HashSet::new(),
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
        let now = Instant::now();
        let window = Duration::from_secs(window_secs.max(1));

        let mut map = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        if map.len() >= self.max_sessions && !map.contains_key(session_id) {
            // Simple bounded eviction to prevent unbounded memory growth under flood.
            if let Some(evict_key) = map.keys().next().cloned() {
                map.remove(&evict_key);
            }
        }

        let state = map.entry(session_id.to_string()).or_default();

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
            read_secret: state.read_secret,
            risk_score: state.risk_score,
            mode: state.mode,
            is_isolated: state.mode == SessionMode::Isolated,
        }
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
}
