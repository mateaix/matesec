//! Async Unix Domain Socket IPC server and client (with Windows stub).

use crate::protocol::{IpcRequest, IpcResponse};
use matesec_core::{MateSecError, Result};
use std::future::Future;
use std::path::Path;
use std::sync::Arc;

#[cfg(unix)]
pub async fn serve_ipc<F, Fut, S>(socket_path: &Path, handler: F, shutdown: S) -> Result<()>
where
    F: Fn(IpcRequest) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = IpcResponse> + Send,
    S: Future<Output = ()> + Send,
{
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;

    if let Some(parent) = socket_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    if socket_path.exists() {
        let _ = std::fs::remove_file(socket_path);
    }

    let listener = UnixListener::bind(socket_path)
        .map_err(|e| MateSecError::Ipc(format!("failed to bind socket {}: {e}", socket_path.display())))?;
    tracing::info!(socket = %socket_path.display(), "MateSec IPC server listening");

    let handler = Arc::new(handler);
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                let _ = std::fs::remove_file(socket_path);
                break;
            }
            res = listener.accept() => {
                let (stream, _) = match res {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::warn!(error = %e, "IPC accept failed");
                        continue;
                    }
                };
                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    let (reader, mut writer) = stream.into_split();
                    let mut buf_reader = BufReader::new(reader);
                    let mut line = String::new();
                    if buf_reader.read_line(&mut line).await.is_ok() && !line.trim().is_empty() {
                        let resp = match serde_json::from_str::<IpcRequest>(&line) {
                            Ok(req) => handler(req).await,
                            Err(e) => IpcResponse::err(format!("invalid IPC request: {e}")),
                        };
                        if let Ok(mut out) = serde_json::to_string(&resp) {
                            out.push('\n');
                            let _ = writer.write_all(out.as_bytes()).await;
                            let _ = writer.flush().await;
                        }
                    }
                });
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
pub async fn send_request(socket_path: &Path, req: &IpcRequest) -> Result<IpcResponse> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixStream;

    let stream = UnixStream::connect(socket_path)
        .await
        .map_err(|e| MateSecError::Ipc(format!("failed to connect {}: {e}", socket_path.display())))?;
    let (reader, mut writer) = stream.into_split();

    let mut payload = serde_json::to_string(req)
        .map_err(|e| MateSecError::Ipc(format!("failed to encode request: {e}")))?;
    payload.push('\n');
    writer.write_all(payload.as_bytes()).await?;
    writer.flush().await?;

    let mut line = String::new();
    let mut buf_reader = BufReader::new(reader);
    buf_reader.read_line(&mut line).await?;

    serde_json::from_str::<IpcResponse>(&line)
        .map_err(|e| MateSecError::Ipc(format!("invalid IPC response: {e}")))
}

#[cfg(not(unix))]
pub async fn serve_ipc<F, Fut, S>(_socket_path: &Path, _handler: F, shutdown: S) -> Result<()>
where
    F: Fn(IpcRequest) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = IpcResponse> + Send,
    S: Future<Output = ()> + Send,
{
    // Windows Named Pipe transport placeholder for MVP.
    shutdown.await;
    Ok(())
}

#[cfg(not(unix))]
pub async fn send_request(_socket_path: &Path, _req: &IpcRequest) -> Result<IpcResponse> {
    Err(MateSecError::Ipc("Named Pipe client not yet implemented on this platform".into()))
}
