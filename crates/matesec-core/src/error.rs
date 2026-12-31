//! Shared error taxonomy for all MateSec crates.

use thiserror::Error;

pub type Result<T> = std::result::Result<T, MateSecError>;

#[derive(Debug, Error)]
pub enum MateSecError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("bundle error: {0}")]
    Bundle(String),

    #[error("bundle signature verification failed: {0}")]
    SignatureInvalid(String),

    #[error("tar.zst archive error: {0}")]
    TarZst(String),

    #[error("CEL compile error in rule '{rule_id}': {message}")]
    CelCompile { rule_id: String, message: String },

    #[error("CEL evaluation error: {0}")]
    CelEval(String),

    #[error("storage error: {0}")]
    Storage(String),

    #[error("IPC error: {0}")]
    Ipc(String),

    #[error("proxy error: {0}")]
    Proxy(String),
}
