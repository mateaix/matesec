//! MateSec Tauri v2 desktop application skeleton.
//!
//! Responsibilities:
//! - Supervise local `matesec-cli` sidecar daemon lifecycle (UDS IPC socket).
//! - Provide system tray quick actions (Show Console, Panic Mode Toggle, Reload, Quit).
//! - Expose typed `#[tauri::command]` endpoints used by Vue 3's `TauriIpcAdapter`.

use matesec_ipc::{send_request, IpcRequest, IpcResponse};
use std::path::PathBuf;
use tauri::{
    menu::{Menu, MenuItem},
    tray::TrayIconBuilder,
    Manager,
};

fn default_socket_path() -> PathBuf {
    if let Ok(path) = std::env::var("MATESEC_SOCKET") {
        return PathBuf::from(path);
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".matesec").join("matesec.sock");
    }
    PathBuf::from("/tmp/matesec.sock")
}

async fn call_daemon(req: IpcRequest) -> Result<IpcResponse, String> {
    let sock = default_socket_path();
    send_request(&sock, &req)
        .await
        .map_err(|e| format!("IPC error ({}): {}", sock.display(), e))
}

#[tauri::command]
async fn get_status() -> Result<serde_json::Value, String> {
    let resp = call_daemon(IpcRequest::Status).await?;
    serde_json::to_value(resp).map_err(|e| e.to_string())
}

#[tauri::command]
async fn load_policy(path: String) -> Result<serde_json::Value, String> {
    let resp = call_daemon(IpcRequest::LoadBundle { path }).await?;
    serde_json::to_value(resp).map_err(|e| e.to_string())
}

#[tauri::command]
async fn set_panic(enabled: bool, mode: Option<String>) -> Result<serde_json::Value, String> {
    let resp = call_daemon(IpcRequest::SetPanic {
        enabled,
        mode: mode.unwrap_or_else(|| "block_all".to_string()),
    })
    .await?;
    serde_json::to_value(resp).map_err(|e| e.to_string())
}

#[tauri::command]
async fn list_events(limit: Option<usize>) -> Result<serde_json::Value, String> {
    let resp = call_daemon(IpcRequest::ListEvents {
        limit: limit.unwrap_or(50),
    })
    .await?;
    serde_json::to_value(resp).map_err(|e| e.to_string())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let builder = tauri::Builder::default()
        .setup(|app| {
            let open_item = MenuItem::with_id(app, "open", "Open Console", true, None::<&str>)?;
            let panic_item = MenuItem::with_id(app, "panic", "Toggle Panic Mode", true, None::<&str>)?;
            let quit_item = MenuItem::with_id(app, "quit", "Quit MateSec", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&open_item, &panic_item, &quit_item])?;

            TrayIconBuilder::new()
                .menu(&menu)
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "open" => {
                        if let Some(window) = app.get_webview_window("main") {
                            let _ = window.show();
                            let _ = window.set_focus();
                        }
                    }
                    "panic" => {
                        tauri::async_runtime::spawn(async {
                            let _ = call_daemon(IpcRequest::SetPanic {
                                enabled: true,
                                mode: "block_all".to_string(),
                            })
                            .await;
                        });
                    }
                    "quit" => {
                        app.exit(0);
                    }
                    _ => {}
                })
                .build(app)?;

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_status,
            load_policy,
            set_panic,
            list_events
        ]);

    let _ = builder.run(tauri::generate_context!());
}
