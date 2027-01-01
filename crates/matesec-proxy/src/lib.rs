//! Transparent HTTP/SSE/MCP reverse proxy with active deception (`tarpit`,
//! `honey_loot`) and millisecond OCSF telemetry.

#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod dlp;
pub mod honey_loot;
pub mod mcp;
pub mod mcp_guard;
pub mod server;
pub mod tarpit;

pub use dlp::DlpScanner;
pub use honey_loot::{
    attribute_decoy_token, issue_watermarked_decoy, DecoyAttribution, HoneyLootRegistry,
    WatermarkedDecoy,
};
pub use mcp::McpInspection;
pub use mcp_guard::{McpGuardOutcome, McpResponseGuard};
pub use server::{ProxyOptions, ProxyServer};
pub use tarpit::{TarpitBudget, TarpitPermit, TarpitResponder};
