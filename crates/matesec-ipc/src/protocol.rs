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
