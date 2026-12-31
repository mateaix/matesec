//! SQLite WAL persistence for MateSec OCSF audit events, offline Hub sync
//! queues, and durable session micro-isolation policies.

#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod sqlite;

pub use sqlite::{AuditStore, QueuedEvent};
