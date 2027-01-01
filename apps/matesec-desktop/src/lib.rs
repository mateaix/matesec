//! MateSec Tauri v2 desktop application (Local AI Bodyguard + Remote Hub Console).
//!
//! Responsibilities:
//! - Supervise local `matesec-cli` sidecar daemon lifecycle (UDS IPC socket).
//! - Provide smart system tray quick actions (Show Console, Toggle Panic Mode
//!   reflecting real daemon state, Hot-Reload Policy, Compact Local Storage, Quit).
//! - Expose 15 typed `#[tauri::command]` endpoints used by Vue 3's `TauriIpcAdapter`.

mod sidecar;

use matesec_ipc::{send_request, IpcRequest, IpcResponse};
use sidecar::{default_socket_path, DaemonStatus, DaemonSupervisor, DesktopConfig};
use std::sync::Arc;
use tauri::{
    menu::{Menu, MenuItem},
    tray::TrayIconBuilder,
    Manager, State,
};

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

#[tauri::command]
async fn list_sessions() -> Result<serde_json::Value, String> {
    let resp = call_daemon(IpcRequest::ListSessions).await?;
    serde_json::to_value(resp).map_err(|e| e.to_string())
}

#[tauri::command]
async fn isolate_session(session_id: String) -> Result<serde_json::Value, String> {
    let resp = call_daemon(IpcRequest::IsolateSession { session_id }).await?;
    serde_json::to_value(resp).map_err(|e| e.to_string())
}

#[tauri::command]
async fn reset_session(session_id: String) -> Result<serde_json::Value, String> {
    let resp = call_daemon(IpcRequest::ResetSession { session_id }).await?;
    serde_json::to_value(resp).map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_threat_intel() -> Result<serde_json::Value, String> {
    let resp = call_daemon(IpcRequest::GetThreatIntel).await?;
    serde_json::to_value(resp).map_err(|e| e.to_string())
}

#[tauri::command]
async fn compact_storage(max_events: Option<usize>) -> Result<serde_json::Value, String> {
    let resp = call_daemon(IpcRequest::CompactStorage {
        max_events: max_events.unwrap_or(50_000),
    })
    .await?;
    serde_json::to_value(resp).map_err(|e| e.to_string())
}

#[tauri::command]
async fn dry_run_guard(
    method: String,
    path: String,
    tool: Option<String>,
    body: Option<String>,
    session_id: Option<String>,
) -> Result<serde_json::Value, String> {
    let resp = call_daemon(IpcRequest::DryRunGuard {
        method,
        path,
        tool,
        body,
        session_id: session_id.unwrap_or_else(|| "desktop-dryrun".to_string()),
    })
    .await?;
    serde_json::to_value(resp).map_err(|e| e.to_string())
}

#[tauri::command]
async fn daemon_status(sup: State<'_, Arc<DaemonSupervisor>>) -> Result<DaemonStatus, String> {
    let reachable = call_daemon(IpcRequest::Status).await.is_ok();
    Ok(sup.status(default_socket_path(), reachable))
}

#[tauri::command]
async fn daemon_start(
    sup: State<'_, Arc<DaemonSupervisor>>,
    config: Option<DesktopConfig>,
) -> Result<DaemonStatus, String> {
    sup.start(config)
}

#[tauri::command]
async fn daemon_stop(sup: State<'_, Arc<DaemonSupervisor>>) -> Result<DaemonStatus, String> {
    Ok(sup.stop())
}

#[tauri::command]
fn get_desktop_config(sup: State<'_, Arc<DaemonSupervisor>>) -> DesktopConfig {
    sup.get_config()
}

#[tauri::command]
fn save_desktop_config(
    sup: State<'_, Arc<DaemonSupervisor>>,
    config: DesktopConfig,
) -> Result<DesktopConfig, String> {
    sup.save_config(config)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let supervisor = Arc::new(DaemonSupervisor::default());
    let setup_sup = supervisor.clone();

    let builder = tauri::Builder::default()
        .manage(supervisor)
        .setup(move |app| {
            let cfg = setup_sup.get_config();
            if cfg.auto_start_daemon {
                let _ = setup_sup.start(None);
            }

            let open_item = MenuItem::with_id(app, "open", "Open Console", true, None::<&str>)?;
            let panic_item =
                MenuItem::with_id(app, "panic", "Toggle Panic Mode", true, None::<&str>)?;
            let reload_item =
                MenuItem::with_id(app, "reload", "Hot-Reload Policy", true, None::<&str>)?;
            let slim_item =
                MenuItem::with_id(app, "compact", "Compact Local Storage", true, None::<&str>)?;
            let quit_item = MenuItem::with_id(app, "quit", "Quit MateSec", true, None::<&str>)?;
            let menu = Menu::with_items(
                app,
                &[
                    &open_item,
                    &panic_item,
                    &reload_item,
                    &slim_item,
                    &quit_item,
                ],
            )?;

            let tray_sup = setup_sup.clone();
            TrayIconBuilder::new()
                .menu(&menu)
                .on_menu_event(move |app, event| match event.id.as_ref() {
                    "open" => {
                        if let Some(window) = app.get_webview_window("main") {
                            let _ = window.show();
                            let _ = window.set_focus();
                        }
                    }
                    "panic" => {
                        tauri::async_runtime::spawn(async {
                            let next_enabled = match call_daemon(IpcRequest::Status).await {
                                Ok(resp) => !resp
                                    .data
                                    .get("panic_enabled")
                                    .and_then(|v| v.as_bool())
                                    .unwrap_or(false),
                                Err(_) => true,
                            };
                            let _ = call_daemon(IpcRequest::SetPanic {
                                enabled: next_enabled,
                                mode: "block_all".to_string(),
                            })
                            .await;
                        });
                    }
                    "reload" => {
                        let bundle_path = tray_sup.get_config().bundle_path;
                        tauri::async_runtime::spawn(async move {
                            let _ =
                                call_daemon(IpcRequest::LoadBundle { path: bundle_path }).await;
                        });
                    }
                    "compact" => {
                        tauri::async_runtime::spawn(async {
                            let _ = call_daemon(IpcRequest::CompactStorage {
                                max_events: 50_000,
                            })
                            .await;
                        });
                    }
                    "quit" => {
                        let _ = tray_sup.stop();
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
            list_events,
            list_sessions,
            isolate_session,
            reset_session,
            get_threat_intel,
            compact_storage,
            dry_run_guard,
            daemon_status,
            daemon_start,
            daemon_stop,
            get_desktop_config,
            save_desktop_config
        ]);

    let _ = builder.run(tauri::generate_context!());
}
