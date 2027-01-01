//! System service template generator (`launchd` / `systemd`) and local SQLite WAL slimming.

use clap::Subcommand;
use matesec_core::{MateSecError, PathLayout, Result};
use matesec_storage::AuditStore;
use std::path::PathBuf;

#[derive(Debug, Subcommand)]
pub enum ServiceCommands {
    /// Generate a macOS launchd plist or Linux systemd unit file
    Print {
        /// Target init system: launchd | systemd
        #[arg(long, default_value = "launchd")]
        target: String,
        #[arg(long, default_value = "127.0.0.1:18080")]
        listen: String,
        #[arg(long, default_value = "127.0.0.1:19000")]
        upstream: String,
        #[arg(long, default_value = "bundles/default")]
        bundle: String,
        #[arg(long)]
        hub: Option<String>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
pub enum StorageCommands {
    /// Prune old events, truncate SQLite WAL, and optimize indexes
    Slim {
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long, default_value_t = 50_000)]
        max_events: usize,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

pub fn render_launchd_plist(listen: &str, upstream: &str, bundle: &str, hub: Option<&str>) -> String {
    let exe = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "/usr/local/bin/matesec-cli".to_string());
    let mut args = vec![
        format!("    <string>{exe}</string>"),
        "    <string>up</string>".to_string(),
        "    <string>--listen</string>".to_string(),
        format!("    <string>{listen}</string>"),
        "    <string>--upstream</string>".to_string(),
        format!("    <string>{upstream}</string>"),
        "    <string>--bundle</string>".to_string(),
        format!("    <string>{bundle}</string>"),
    ];
    if let Some(h) = hub {
        if !h.trim().is_empty() {
            args.push("    <string>--hub</string>".to_string());
            args.push(format!("    <string>{}</string>", h.trim()));
        }
    }
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>io.matesec.agent</string>
  <key>ProgramArguments</key>
  <array>
{}
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
</dict>
</plist>
"#,
        args.join("\n")
    )
}

pub fn render_systemd_unit(listen: &str, upstream: &str, bundle: &str, hub: Option<&str>) -> String {
    let exe = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "/usr/local/bin/matesec-cli".to_string());
    let mut exec = format!("{exe} up --listen {listen} --upstream {upstream} --bundle {bundle}");
    if let Some(h) = hub {
        if !h.trim().is_empty() {
            exec.push_str(&format!(" --hub {}", h.trim()));
        }
    }
    format!(
        r#"[Unit]
Description=MateSec Active Defense Agent
After=network-online.target

[Service]
Type=simple
ExecStart={exec}
Restart=always
RestartSec=3
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
"#
    )
}

pub fn run_service_command(cmd: ServiceCommands) -> Result<()> {
    match cmd {
        ServiceCommands::Print {
            target,
            listen,
            upstream,
            bundle,
            hub,
            out,
        } => {
            let content = match target.to_ascii_lowercase().as_str() {
                "launchd" | "macos" => {
                    render_launchd_plist(&listen, &upstream, &bundle, hub.as_deref())
                }
                "systemd" | "linux" => {
                    render_systemd_unit(&listen, &upstream, &bundle, hub.as_deref())
                }
                other => {
                    return Err(MateSecError::Config(format!(
                        "unsupported service target '{other}' (expected launchd or systemd)"
                    )));
                }
            };
            if let Some(path) = out {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)?;
                    }
                }
                std::fs::write(&path, &content)?;
                println!("Wrote {target} service unit to {}", path.display());
            } else {
                print!("{content}");
            }
            Ok(())
        }
    }
}

pub fn run_storage_command(cmd: StorageCommands) -> Result<()> {
    match cmd {
        StorageCommands::Slim {
            db,
            max_events,
            json,
        } => {
            let db_path = db.unwrap_or_else(|| PathLayout::default_layout().db_path());
            let store = AuditStore::open(&db_path)?;
            let before = store.storage_stats()?;
            let pruned = store.compact_and_prune(max_events, 0)?;
            let after = store.storage_stats()?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "db_path": db_path.display().to_string(),
                        "pruned": pruned,
                        "before": {
                            "db_bytes": before.db_bytes,
                            "wal_bytes": before.wal_bytes,
                            "event_count": before.event_count,
                        },
                        "after": {
                            "db_bytes": after.db_bytes,
                            "wal_bytes": after.wal_bytes,
                            "event_count": after.event_count,
                        },
                    }))
                    .unwrap_or_default()
                );
            } else {
                println!("SQLite WAL slim completed: {}", db_path.display());
                println!(
                    "  Pruned : {pruned} row(s) | Events: {} -> {}",
                    before.event_count, after.event_count
                );
                println!(
                    "  DB/WAL : {}B / {}B -> {}B / {}B",
                    before.db_bytes, before.wal_bytes, after.db_bytes, after.wal_bytes
                );
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_launchd_and_systemd_with_hub() {
        let plist = render_launchd_plist("127.0.0.1:18080", "127.0.0.1:19000", "bundles/default", Some("http://127.0.0.1:9443"));
        assert!(plist.contains("io.matesec.agent"));
        assert!(plist.contains("http://127.0.0.1:9443"));
        let unit = render_systemd_unit("127.0.0.1:18080", "127.0.0.1:19000", "bundles/default", Some("http://127.0.0.1:9443"));
        assert!(unit.contains("[Service]"));
        assert!(unit.contains("--hub http://127.0.0.1:9443"));
    }
}
