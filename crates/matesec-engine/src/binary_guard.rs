//! Binary-read and oversized-payload guard (benchmarked from Octop `binary_read_guard.py`).
//!
//! Prevents 24×7 AI agents from stuffing raw binary streams, database files,
//! NUL-byte blobs, or oversized payloads (`> 512 KiB`) into the LLM context
//! window or bypassing text-based L0/L1 inspection.

use serde::{Deserialize, Serialize};

/// Maximum inspection/forward text payload before triggering oversized protection (512 KiB).
pub const MAX_PAYLOAD_BYTES: usize = 512 * 1024;

const BLOCKED_BINARY_EXTS: &[&str] = &[
    ".pdf", ".zip", ".bin", ".exe", ".dll", ".so", ".dylib", ".sqlite", ".sqlite3", ".db",
    ".docx", ".xlsx", ".pptx", ".tar", ".gz", ".7z", ".rar", ".wasm", ".pyc", ".class",
];

const FILE_READ_TOOLS: &[&str] = &[
    "read_file",
    "cat_file",
    "open_file",
    "load_file",
    "get_file",
    "view_file",
    "fs_read",
];

/// Outcome emitted by `inspect_binary_and_size`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryGuardHit {
    pub rule_id: &'static str,
    pub reason: String,
    pub severity_id: i32,
}

fn is_file_read_tool(tool: &str) -> bool {
    let lower = tool.trim().to_ascii_lowercase();
    FILE_READ_TOOLS.iter().any(|t| lower == *t || lower.ends_with(t))
}

fn has_blocked_extension(text: &str) -> Option<&'static str> {
    let lower = text.to_ascii_lowercase();
    for ext in BLOCKED_BINARY_EXTS {
        let mut search = lower.as_str();
        while let Some(idx) = search.find(ext) {
            let after = idx + ext.len();
            let boundary = match search.as_bytes().get(after) {
                None => true,
                Some(b) => matches!(
                    b,
                    b'"' | b'\'' | b' ' | b'\n' | b'\r' | b'\t' | b',' | b'}' | b']' | b'?' | b'#'
                ),
            };
            if boundary {
                return Some(ext);
            }
            search = &search[after..];
        }
    }
    None
}

/// Inspect request path, MCP tool arguments, and body for binary-read or oversized risks.
pub fn inspect_binary_and_size(
    path: &str,
    mcp_tool: &str,
    mcp_args: &str,
    body: &str,
) -> Option<BinaryGuardHit> {
    if body.len() > MAX_PAYLOAD_BYTES || mcp_args.len() > MAX_PAYLOAD_BYTES {
        let len = body.len().max(mcp_args.len());
        return Some(BinaryGuardHit {
            rule_id: "L0_OVERSIZED_PAYLOAD",
            reason: format!(
                "Payload size ({len} bytes) exceeds 512 KiB context-protection ceiling"
            ),
            severity_id: 4,
        });
    }

    // Check raw NUL bytes in body or MCP args (classic binary smuggling / parser confusion).
    if body.as_bytes().iter().take(4096).any(|&b| b == 0)
        || mcp_args.as_bytes().iter().take(4096).any(|&b| b == 0)
    {
        return Some(BinaryGuardHit {
            rule_id: "L0_BINARY_READ_GUARD",
            reason: "Detected raw NUL byte stream in text/MCP payload".to_string(),
            severity_id: 4,
        });
    }

    if is_file_read_tool(mcp_tool) {
        if let Some(ext) = has_blocked_extension(mcp_args).or_else(|| has_blocked_extension(path)) {
            return Some(BinaryGuardHit {
                rule_id: "L0_BINARY_READ_GUARD",
                reason: format!(
                    "Blocked {mcp_tool} on non-image binary extension '{ext}' to protect agent context"
                ),
                severity_id: 3,
            });
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_binary_extensions_on_read_file() {
        let hit = inspect_binary_and_size(
            "/mcp",
            "read_file",
            r#"{"path":"/data/secrets.sqlite"}"#,
            "",
        );
        assert_eq!(hit.map(|h| h.rule_id), Some("L0_BINARY_READ_GUARD"));

        // Allow image and text extensions.
        assert!(inspect_binary_and_size("/mcp", "read_file", r#"{"path":"diagram.png"}"#, "").is_none());
        assert!(inspect_binary_and_size("/mcp", "read_file", r#"{"path":"notes.md"}"#, "").is_none());
    }

    #[test]
    fn blocks_nul_bytes_and_oversized_payloads() {
        let nul = inspect_binary_and_size("/api/chat", "", "", "abc\0def");
        assert_eq!(nul.map(|h| h.rule_id), Some("L0_BINARY_READ_GUARD"));

        let big = "a".repeat(MAX_PAYLOAD_BYTES + 1);
        let over = inspect_binary_and_size("/api/chat", "", "", &big);
        assert_eq!(over.map(|h| h.rule_id), Some("L0_OVERSIZED_PAYLOAD"));
    }
}
