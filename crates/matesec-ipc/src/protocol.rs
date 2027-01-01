//! Newline-delimited JSON RPC frames for local daemon control.

use serde::{Deserialize, Serialize};

/// Control request sent over Unix Domain Socket (or Named Pipe on Windows).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum IpcRequest {
    Status,
    LoadBundle {
        path: String,
    },
    SetPanic {
        enabled: bool,
        #[serde(default = "default_panic_mode")]
        mode: String,
    },
    ListEvents {
        #[serde(default = "default_event_limit")]
        limit: usize,
    },
    ListSessions,
    IsolateSession {
        session_id: String,
    },
    ResetSession {
        session_id: String,
    },
    GetThreatIntel,
    CompactStorage {
        #[serde(default = "default_max_events")]
        max_events: usize,
    },
    DryRunGuard {
        method: String,
        path: String,
        #[serde(default)]
        tool: Option<String>,
        #[serde(default)]
        body: Option<String>,
        #[serde(default = "default_dry_run_session")]
        session_id: String,
    },
}

fn default_max_events() -> usize {
    50_000
}

fn default_dry_run_session() -> String {
    "ipc-dryrun".to_string()
}

fn default_panic_mode() -> String {
    "block_all".to_string()
}

fn default_event_limit() -> usize {
    50
}

/// Control response returned by the daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcResponse {
    pub ok: bool,
    pub message: String,
    #[serde(default)]
    pub data: serde_json::Value,
}

impl IpcResponse {
    pub fn ok(message: impl Into<String>, data: serde_json::Value) -> Self {
        Self {
            ok: true,
            message: message.into(),
            data,
        }
    }

    pub fn err(message: impl Into<String>) -> Self {
        Self {
            ok: false,
            message: message.into(),
            data: serde_json::Value::Null,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_ipc_variants_round_trip_json() {
        let cases = vec![
            IpcRequest::GetThreatIntel,
            IpcRequest::CompactStorage { max_events: 1000 },
            IpcRequest::DryRunGuard {
                method: "POST".into(),
                path: "/mcp".into(),
                tool: Some("read_file".into()),
                body: Some("{\"path\":\"/etc/shadow\"}".into()),
                session_id: "sess-1".into(),
            },
        ];
        for req in cases {
            let encoded = match serde_json::to_string(&req) {
                Ok(s) => s,
                Err(e) => panic!("serialize failed: {e}"),
            };
            let decoded: IpcRequest = match serde_json::from_str(&encoded) {
                Ok(v) => v,
                Err(e) => panic!("deserialize failed: {e}"),
            };
            let reencoded = match serde_json::to_string(&decoded) {
                Ok(s) => s,
                Err(e) => panic!("re-serialize failed: {e}"),
            };
            assert_eq!(encoded, reencoded);
        }
    }
}
