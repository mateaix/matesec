//! MCP JSON-RPC 2.0 request inspection helpers.

use serde_json::Value;

/// Parsed MCP metadata extracted from HTTP JSON request bodies.
#[derive(Debug, Clone, Default)]
pub struct McpInspection {
    pub is_mcp: bool,
    pub id: Value,
    pub method: String,
    pub tool_name: String,
    pub args_json: String,
}

impl McpInspection {
    /// Attempt to parse a JSON-RPC 2.0 MCP message from the request body.
    pub fn parse(body: &str) -> Self {
        let trimmed = body.trim();
        if !trimmed.starts_with('{') {
            return Self::default();
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            return Self::default();
        };
        let is_jsonrpc = val
            .get("jsonrpc")
            .and_then(Value::as_str)
            .map(|v| v == "2.0")
            .unwrap_or(false);
        let method = val
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        if !is_jsonrpc || method.is_empty() {
            return Self::default();
        }

        let id = val.get("id").cloned().unwrap_or(Value::Null);
        let params = val.get("params");
        let tool_name = params
            .and_then(|p| p.get("name"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let args_json = params
            .and_then(|p| p.get("arguments"))
            .map(|a| a.to_string())
            .unwrap_or_default();

        Self {
            is_mcp: true,
            id,
            method,
            tool_name,
            args_json,
        }
    }

    /// Build a JSON-RPC 2.0 error response for hard-blocked MCP tool calls.
    pub fn build_error_response(&self, code: i64, message: &str) -> String {
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": self.id,
            "error": {
                "code": code,
                "message": message
            }
        })
        .to_string()
    }
}
