//! Local IPC control protocol between `matesec-cli`, Tauri v2 desktop shell,
//! and the running `matesec` proxy daemon.

#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod protocol;
pub mod transport;

pub use protocol::{IpcRequest, IpcResponse};
pub use transport::{send_request, serve_ipc};
