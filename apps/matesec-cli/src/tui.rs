//! Minimalist real-time terminal War Room (`ratatui` + `crossterm`).
//!
//! Features:
//! - Dark / Light theme palettes (toggle live with `t`).
//! - 12 global languages shared with the Vue 3 web console (cycle live with `l`).
//! - Live IPC polling with graceful offline SQLite WAL fallback.
//! - `--snapshot` headless frame rendering using `TestBackend` (no TTY required).

use crate::i18n::{next_locale, normalize_locale, tr};
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use matesec_agent::{ExpertStore, HarnessStore, ModelConfigStore};
use matesec_core::{load_bundle_auto, MetricsSnapshot, OcsfSecurityEvent, Result};
use matesec_engine::SessionInfo;
use matesec_ipc::{send_request, IpcRequest};
use matesec_storage::AuditStore;
use ratatui::backend::{CrosstermBackend, TestBackend};
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table};
use ratatui::{Frame, Terminal};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct TuiPalette {
    pub bg: Color,
    pub surface: Color,
    pub fg: Color,
    pub muted: Color,
    pub border: Color,
    pub accent: Color,
    pub ok: Color,
    pub warn: Color,
    pub danger: Color,
    pub loot: Color,
}

impl TuiPalette {
    pub fn for_theme(theme: &str) -> Self {
        if theme.eq_ignore_ascii_case("light") {
            Self {
                bg: Color::Rgb(248, 250, 252),
                surface: Color::Rgb(255, 255, 255),
                fg: Color::Rgb(15, 23, 42),
                muted: Color::Rgb(71, 85, 105),
                border: Color::Rgb(203, 213, 225),
                accent: Color::Rgb(2, 132, 199),
                ok: Color::Rgb(5, 150, 105),
                warn: Color::Rgb(217, 119, 6),
                danger: Color::Rgb(220, 38, 38),
                loot: Color::Rgb(147, 51, 234),
            }
        } else {
            Self {
                bg: Color::Rgb(2, 6, 23),
                surface: Color::Rgb(15, 23, 42),
                fg: Color::Rgb(226, 232, 240),
                muted: Color::Rgb(148, 163, 184),
                border: Color::Rgb(51, 65, 85),
                accent: Color::Rgb(56, 189, 248),
                ok: Color::Rgb(52, 211, 153),
                warn: Color::Rgb(251, 191, 36),
                danger: Color::Rgb(248, 113, 113),
                loot: Color::Rgb(192, 132, 252),
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct DashboardSnapshot {
    pub live: bool,
    pub defense_mode: String,
    pub panic_enabled: bool,
    pub bundle_version: String,
    pub metrics: MetricsSnapshot,
    pub events: Vec<OcsfSecurityEvent>,
    pub sessions: Vec<SessionInfo>,
    pub active_model: String,
    pub experts_enabled: usize,
    pub guard_rules_enabled: usize,
    pub status_line: String,
}

impl Default for DashboardSnapshot {
    fn default() -> Self {
        Self {
            live: false,
            defense_mode: "offline".to_string(),
            panic_enabled: false,
            bundle_version: "-".to_string(),
            metrics: MetricsSnapshot::default(),
            events: Vec::new(),
            sessions: Vec::new(),
            active_model: "offline-heuristic/matesec-l3-guard".to_string(),
            experts_enabled: 4,
            guard_rules_enabled: 8,
            status_line: String::new(),
        }
    }
}

fn load_agent_studio_summary(db_path: &Path) -> (String, usize, usize) {
    let active_model = ModelConfigStore::open(db_path)
        .and_then(|s| s.get_pool())
        .map(|p| {
            let prov = if p.primary.provider_id == "offline-heuristic" {
                "offline"
            } else {
                &p.primary.provider_id
            };
            format!("{prov}/{}", p.primary.model_id)
        })
        .unwrap_or_else(|_| "offline/matesec-l3-guard".to_string());
    let experts_enabled = ExpertStore::open(db_path)
        .and_then(|s| s.list())
        .map(|list| list.iter().filter(|e| e.enabled).count())
        .unwrap_or(4);
    let guard_rules_enabled = HarnessStore::open(db_path)
        .and_then(|s| s.get_config())
        .map(|c| c.tool_guard_rules.iter().filter(|r| r.enabled).count())
        .unwrap_or(8);
    (active_model, experts_enabled, guard_rules_enabled)
}

pub async fn fetch_snapshot(
    socket_path: &Path,
    db_path: &Path,
    bundle_path: &Path,
) -> DashboardSnapshot {
    if let Ok(resp) = send_request(socket_path, &IpcRequest::Status).await {
        if resp.ok {
            let metrics: MetricsSnapshot = resp
                .data
                .get("metrics")
                .cloned()
                .and_then(|v| serde_json::from_value(v).ok())
                .unwrap_or_default();
            let defense_mode = resp
                .data
                .get("defense_mode")
                .and_then(|v| v.as_str())
                .unwrap_or("active")
                .to_string();
            let panic_enabled = resp
                .data
                .get("panic_enabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let bundle_version = resp
                .data
                .get("bundle_version")
                .and_then(|v| v.as_str())
                .unwrap_or("-")
                .to_string();

            let events: Vec<OcsfSecurityEvent> =
                match send_request(socket_path, &IpcRequest::ListEvents { limit: 15 }).await {
                    Ok(ev_resp) if ev_resp.ok => ev_resp
                        .data
                        .get("events")
                        .cloned()
                        .and_then(|v| serde_json::from_value(v).ok())
                        .unwrap_or_default(),
                    _ => Vec::new(),
                };
            let sessions: Vec<SessionInfo> =
                match send_request(socket_path, &IpcRequest::ListSessions).await {
                    Ok(s_resp) if s_resp.ok => s_resp
                        .data
                        .get("sessions")
                        .cloned()
                        .and_then(|v| serde_json::from_value(v).ok())
                        .unwrap_or_default(),
                    _ => Vec::new(),
                };

            let (active_model, experts_enabled, guard_rules_enabled) =
                load_agent_studio_summary(db_path);
            return DashboardSnapshot {
                live: true,
                defense_mode,
                panic_enabled,
                bundle_version,
                metrics,
                events,
                sessions,
                active_model,
                experts_enabled,
                guard_rules_enabled,
                status_line: format!("IPC {}", socket_path.display()),
            };
        }
    }

    // Offline SQLite WAL fallback.
    let bundle_version = load_bundle_auto(bundle_path, None, true)
        .map(|b| b.manifest.version)
        .unwrap_or_else(|_| "-".to_string());
    let events = AuditStore::open(db_path)
        .and_then(|s| s.recent_events(15))
        .unwrap_or_default();
    let mut metrics = MetricsSnapshot {
        requests_total: events.len() as u64,
        ..MetricsSnapshot::default()
    };
    let mut sum_us = 0u64;
    for ev in &events {
        let ext = &ev.matesec_ext;
        sum_us = sum_us.saturating_add(ext.decision_latency_us);
        if ext.decision_latency_us > metrics.max_decision_us {
            metrics.max_decision_us = ext.decision_latency_us;
        }
        if ext.honey_loot_triggered {
            metrics.honey_loot_hits += 1;
        }
        match ext.action.as_str() {
            "allow" => metrics.allowed_total += 1,
            "warn" => metrics.warned_total += 1,
            "block" => metrics.blocked_total += 1,
            "tarpit" => metrics.tarpitted_total += 1,
            _ => {}
        }
    }
    metrics.avg_decision_us = sum_us.checked_div(metrics.requests_total).unwrap_or(0);

    let (active_model, experts_enabled, guard_rules_enabled) =
        load_agent_studio_summary(db_path);
    DashboardSnapshot {
        live: false,
        defense_mode: "offline".to_string(),
        panic_enabled: false,
        bundle_version,
        metrics,
        events,
        sessions: Vec::new(),
        active_model,
        experts_enabled,
        guard_rules_enabled,
        status_line: format!("SQLite {}", db_path.display()),
    }
}

/// Render the full War Room layout into a Ratatui frame.
pub fn draw_dashboard(
    frame: &mut Frame<'_>,
    snap: &DashboardSnapshot,
    locale: &str,
    theme: &str,
) {
    let pal = TuiPalette::for_theme(theme);
    let area = frame.area();
    frame.render_widget(
        Block::default().style(Style::default().bg(pal.bg).fg(pal.fg)),
        area,
    );

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .margin(1)
        .constraints([
            Constraint::Length(3), // header
            Constraint::Length(4), // KPI strip
            Constraint::Min(8),    // events + sessions
            Constraint::Length(2), // footer
        ])
        .split(area);

    // 1. Header bar
    let source_badge = if snap.live {
        Span::styled(
            format!(" ● {} ", tr(locale, "source_live")),
            Style::default().fg(pal.ok).add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(
            format!(" ○ {} ", tr(locale, "source_offline")),
            Style::default().fg(pal.warn).add_modifier(Modifier::BOLD),
        )
    };
    let theme_label = if theme.eq_ignore_ascii_case("light") {
        tr(locale, "theme_light")
    } else {
        tr(locale, "theme_dark")
    };
    let header_line = Line::from(vec![
        Span::styled(
            format!(" {} ", tr(locale, "tui_title")),
            Style::default().fg(pal.accent).add_modifier(Modifier::BOLD),
        ),
        Span::styled("│", Style::default().fg(pal.border)),
        source_badge,
        Span::styled("│ ", Style::default().fg(pal.border)),
        Span::styled(
            format!("v{} ", snap.bundle_version),
            Style::default().fg(pal.fg),
        ),
        Span::styled(
            format!("[{}] ", snap.defense_mode),
            Style::default().fg(if snap.panic_enabled { pal.danger } else { pal.ok }),
        ),
        Span::styled(
            format!(
                "│ model:{} │ exp:{} │ guard:{} │ ",
                snap.active_model, snap.experts_enabled, snap.guard_rules_enabled
            ),
            Style::default().fg(pal.muted),
        ),
        Span::styled(
            format!("{} / {}", normalize_locale(locale), theme_label),
            Style::default().fg(pal.muted),
        ),
    ]);
    let header = Paragraph::new(header_line).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(pal.border))
            .style(Style::default().bg(pal.surface)),
    );
    frame.render_widget(header, chunks[0]);

    // 2. KPI strip (5 equal cards)
    let kpi_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(20),
            Constraint::Percentage(20),
            Constraint::Percentage(20),
            Constraint::Percentage(20),
            Constraint::Percentage(20),
        ])
        .split(chunks[1]);

    let m = &snap.metrics;
    let kpis = [
        (tr(locale, "kpi_requests"), m.requests_total.to_string(), pal.fg),
        (tr(locale, "kpi_tarpit"), m.tarpitted_total.to_string(), pal.warn),
        (tr(locale, "kpi_blocked"), m.blocked_total.to_string(), pal.danger),
        (tr(locale, "kpi_honey"), m.honey_loot_hits.to_string(), pal.loot),
        (
            tr(locale, "kpi_latency"),
            format!("{}µs / {}µs", m.avg_decision_us, m.max_decision_us),
            pal.ok,
        ),
    ];
    for (i, (label, value, color)) in kpis.iter().enumerate() {
        let card = Paragraph::new(Line::from(Span::styled(
            value.clone(),
            Style::default().fg(*color).add_modifier(Modifier::BOLD),
        )))
        .block(
            Block::default()
                .title(Span::styled(format!(" {label} "), Style::default().fg(pal.muted)))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(pal.border))
                .style(Style::default().bg(pal.surface)),
        );
        frame.render_widget(card, kpi_cols[i]);
    }

    // 3. Main split: Events table + Sessions table
    let body_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(65), Constraint::Percentage(35)])
        .split(chunks[2]);

    let ev_header = Row::new(vec![
        Cell::from(tr(locale, "col_action")),
        Cell::from(tr(locale, "col_stage")),
        Cell::from(tr(locale, "col_path")),
        Cell::from(tr(locale, "col_latency")),
        Cell::from(tr(locale, "col_rules")),
    ])
    .style(Style::default().fg(pal.muted).add_modifier(Modifier::BOLD));

    let events_block = Block::default()
        .title(Span::styled(
            format!(" {} ", tr(locale, "events_title")),
            Style::default().fg(pal.accent).add_modifier(Modifier::BOLD),
        ))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(pal.border))
        .style(Style::default().bg(pal.surface));

    if snap.events.is_empty() {
        let empty = Paragraph::new(Line::from(Span::styled(
            tr(locale, "no_events"),
            Style::default().fg(pal.muted),
        )))
        .block(events_block);
        frame.render_widget(empty, body_cols[0]);
    } else {
        let ev_rows: Vec<Row<'_>> = snap
            .events
            .iter()
            .take(12)
            .map(|ev| {
                let ext = &ev.matesec_ext;
                let action_color = match ext.action.as_str() {
                    "allow" => pal.ok,
                    "tarpit" | "warn" => pal.warn,
                    "block" => pal.danger,
                    _ => pal.fg,
                };
                let path_mcp = if ext.mcp_tool.is_empty() {
                    ext.request_path.clone()
                } else {
                    format!("{}[{}]", ext.request_path, ext.mcp_tool)
                };
                Row::new(vec![
                    Cell::from(ext.action.to_uppercase()).style(Style::default().fg(action_color)),
                    Cell::from(ext.engine_stage.clone()).style(Style::default().fg(pal.fg)),
                    Cell::from(path_mcp).style(Style::default().fg(pal.fg)),
                    Cell::from(format!("{}µs", ext.decision_latency_us))
                        .style(Style::default().fg(pal.ok)),
                    Cell::from(ext.matched_rules.join(",")).style(Style::default().fg(pal.loot)),
                ])
            })
            .collect();

        let events_table = Table::new(
            ev_rows,
            [
                Constraint::Length(8),
                Constraint::Length(14),
                Constraint::Min(14),
                Constraint::Length(9),
                Constraint::Min(12),
            ],
        )
        .header(ev_header)
        .block(events_block);
        frame.render_widget(events_table, body_cols[0]);
    }

    let sess_header = Row::new(vec![
        Cell::from(tr(locale, "col_session")),
        Cell::from(tr(locale, "col_mode")),
        Cell::from(tr(locale, "col_risk")),
        Cell::from(tr(locale, "col_tools")),
    ])
    .style(Style::default().fg(pal.muted).add_modifier(Modifier::BOLD));

    let sessions_block = Block::default()
        .title(Span::styled(
            format!(" {} ", tr(locale, "sessions_title")),
            Style::default().fg(pal.accent).add_modifier(Modifier::BOLD),
        ))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(pal.border))
        .style(Style::default().bg(pal.surface));

    if snap.sessions.is_empty() {
        let empty = Paragraph::new(Line::from(Span::styled(
            tr(locale, "no_sessions"),
            Style::default().fg(pal.muted),
        )))
        .block(sessions_block);
        frame.render_widget(empty, body_cols[1]);
    } else {
        let sess_rows: Vec<Row<'_>> = snap
            .sessions
            .iter()
            .take(12)
            .map(|s| {
                let mode_color = match s.mode.as_str() {
                    "isolated" => pal.danger,
                    "restricted" => pal.warn,
                    _ => pal.ok,
                };
                Row::new(vec![
                    Cell::from(s.session_id.clone()).style(Style::default().fg(pal.fg)),
                    Cell::from(s.mode.as_str().to_string()).style(Style::default().fg(mode_color)),
                    Cell::from(s.risk_score.to_string()).style(Style::default().fg(pal.warn)),
                    Cell::from(s.recent_tools.join(",")).style(Style::default().fg(pal.muted)),
                ])
            })
            .collect();

        let sessions_table = Table::new(
            sess_rows,
            [
                Constraint::Min(10),
                Constraint::Length(10),
                Constraint::Length(6),
                Constraint::Min(8),
            ],
        )
        .header(sess_header)
        .block(sessions_block);
        frame.render_widget(sessions_table, body_cols[1]);
    }

    // 4. Footer keybinding bar (shows DLP redaction count when active)
    let dlp_tag = if m.dlp_redactions_total > 0 {
        format!("  │  DLP={}", m.dlp_redactions_total)
    } else {
        String::new()
    };
    let footer_text = if snap.status_line.is_empty() {
        format!("{}{}", tr(locale, "footer_keys"), dlp_tag)
    } else {
        format!("{}   │   {}{}", tr(locale, "footer_keys"), snap.status_line, dlp_tag)
    };
    let footer = Paragraph::new(Line::from(Span::styled(
        footer_text,
        Style::default().fg(pal.muted),
    )));
    frame.render_widget(footer, chunks[3]);
}

/// Render one snapshot frame to a plain UTF-8 string (for `--snapshot` and unit tests).
pub fn render_snapshot_text(
    snap: &DashboardSnapshot,
    locale: &str,
    theme: &str,
    width: u16,
    height: u16,
) -> Result<String> {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend)?;
    terminal.draw(|f| draw_dashboard(f, snap, locale, theme))?;
    let buf = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..buf.area.height {
        let mut line = String::new();
        for x in 0..buf.area.width {
            let cell = &buf[(x, y)];
            line.push_str(cell.symbol());
        }
        out.push_str(line.trim_end());
        out.push('\n');
    }
    Ok(out)
}

/// Launch the interactive TUI War Room (or print one headless frame if `snapshot == true`).
pub async fn run_tui(
    socket_path: PathBuf,
    db_path: PathBuf,
    bundle_path: PathBuf,
    mut locale: String,
    mut theme: String,
    snapshot_only: bool,
) -> Result<()> {
    locale = normalize_locale(&locale).to_string();
    theme = if theme.eq_ignore_ascii_case("light") {
        "light".to_string()
    } else {
        "dark".to_string()
    };

    if snapshot_only {
        let snap = fetch_snapshot(&socket_path, &db_path, &bundle_path).await;
        let text = render_snapshot_text(&snap, &locale, &theme, 100, 26)?;
        print!("{text}");
        return Ok(());
    }

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = match Terminal::new(backend) {
        Ok(t) => t,
        Err(e) => {
            let _ = disable_raw_mode();
            let _ = execute!(io::stdout(), LeaveAlternateScreen);
            return Err(e.into());
        }
    };

    let mut snap = fetch_snapshot(&socket_path, &db_path, &bundle_path).await;
    let mut last_tick = Instant::now();
    let res: Result<()> = loop {
        if let Err(e) = terminal.draw(|f| draw_dashboard(f, &snap, &locale, &theme)) {
            break Err(e.into());
        }

        let timeout = Duration::from_millis(200);
        if event::poll(timeout).unwrap_or(false) {
            if let Ok(Event::Key(key)) = event::read() {
                if key.kind == KeyEventKind::Press {
                    if key.code == KeyCode::Char('c')
                        && key.modifiers.contains(KeyModifiers::CONTROL)
                    {
                        break Ok(());
                    }
                    match key.code {
                        KeyCode::Char('q') | KeyCode::Esc => break Ok(()),
                        KeyCode::Char('t') => {
                            theme = if theme == "dark" {
                                "light".to_string()
                            } else {
                                "dark".to_string()
                            };
                        }
                        KeyCode::Char('l') => {
                            locale = next_locale(&locale).to_string();
                        }
                        KeyCode::Char('r') => {
                            snap = fetch_snapshot(&socket_path, &db_path, &bundle_path).await;
                            snap.status_line = "Refreshed".to_string();
                        }
                        KeyCode::Char('p') => {
                            let next_panic = !snap.panic_enabled;
                            if let Ok(resp) = send_request(
                                &socket_path,
                                &IpcRequest::SetPanic {
                                    enabled: next_panic,
                                    mode: "block_all".to_string(),
                                },
                            )
                            .await
                            {
                                snap.status_line = resp.message;
                                snap = fetch_snapshot(&socket_path, &db_path, &bundle_path).await;
                            } else {
                                snap.status_line = "Daemon offline — cannot toggle panic".to_string();
                            }
                        }
                        _ => {}
                    }
                }
            }
        }

        if last_tick.elapsed() >= Duration::from_secs(1) {
            snap = fetch_snapshot(&socket_path, &db_path, &bundle_path).await;
            last_tick = Instant::now();
        }
    };

    let _ = disable_raw_mode();
    let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen);
    let _ = terminal.show_cursor();
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tui_renders_dark_and_light_across_locales() {
        let snap = DashboardSnapshot {
            live: true,
            defense_mode: "active".into(),
            panic_enabled: false,
            bundle_version: "1.0.0".into(),
            metrics: MetricsSnapshot {
                requests_total: 42,
                allowed_total: 30,
                tarpitted_total: 8,
                blocked_total: 4,
                honey_loot_hits: 2,
                avg_decision_us: 185,
                max_decision_us: 740,
                ..MetricsSnapshot::default()
            },
            events: Vec::new(),
            sessions: Vec::new(),
            active_model: "offline/matesec-l3-guard".into(),
            experts_enabled: 4,
            guard_rules_enabled: 8,
            status_line: "test".into(),
        };

        for (loc, theme) in [("zh-CN", "dark"), ("en", "light"), ("ja", "dark"), ("ar", "light")] {
            let rendered = render_snapshot_text(&snap, loc, theme, 100, 26)
                .expect("snapshot renders cleanly");
            assert!(rendered.contains("42"), "missing KPI count for {loc}/{theme}");
            assert!(rendered.contains("185µs"), "missing latency for {loc}/{theme}");
        }
    }
}
