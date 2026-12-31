//! Persistent SQLite WAL threat memory (benchmarked from Octop Memory).
//!
//! Stores recurring attacker indicators, micro-isolated sessions, Honey-LOOT
//! replay attributions, and MITRE ATT&CK technique patterns inside the same
//! self-hosted `matesec.db` SQLite WAL database.

use chrono::Utc;
use matesec_core::{MateSecError, OcsfSecurityEvent, Result};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::{Arc, Mutex};

/// One remembered threat pattern or IoC indicator.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatMemoryEntry {
    pub key: String,
    pub kind: String,
    pub confidence: i32,
    pub mitre_tag: String,
    pub summary: String,
    pub seen_count: u64,
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
}

/// Thread-safe SQLite WAL threat memory store.
#[derive(Clone)]
pub struct ThreatMemoryStore {
    conn: Arc<Mutex<Connection>>,
}

impl ThreatMemoryStore {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path)
            .map_err(|e| MateSecError::Storage(format!("failed opening threat memory db: {e}")))?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()
            .map_err(|e| MateSecError::Storage(format!("failed opening memory db: {e}")))?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS threat_memory (
                 key TEXT PRIMARY KEY,
                 kind TEXT NOT NULL,
                 confidence INTEGER NOT NULL,
                 mitre_tag TEXT NOT NULL,
                 summary TEXT NOT NULL,
                 seen_count INTEGER NOT NULL DEFAULT 1,
                 first_seen_ms INTEGER NOT NULL,
                 last_seen_ms INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_tm_last_seen ON threat_memory(last_seen_ms DESC);",
        )
        .map_err(|e| MateSecError::Storage(format!("threat_memory schema failed: {e}")))?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    fn lock_conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Upsert a threat memory entry, reinforcing `seen_count` and keeping max confidence.
    pub fn remember(
        &self,
        key: &str,
        kind: &str,
        confidence: i32,
        mitre_tag: &str,
        summary: &str,
    ) -> Result<()> {
        let now_ms = Utc::now().timestamp_millis();
        let conn = self.lock_conn();
        conn.execute(
            "INSERT INTO threat_memory (key, kind, confidence, mitre_tag, summary, seen_count, first_seen_ms, last_seen_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, ?6)
             ON CONFLICT(key) DO UPDATE SET
               confidence = MAX(confidence, excluded.confidence),
               mitre_tag = CASE WHEN excluded.mitre_tag != '' THEN excluded.mitre_tag ELSE mitre_tag END,
               summary = excluded.summary,
               seen_count = seen_count + 1,
               last_seen_ms = excluded.last_seen_ms",
            params![key, kind, confidence.clamp(0, 100), mitre_tag, summary, now_ms],
        )
        .map_err(|e| MateSecError::Storage(format!("threat_memory remember failed: {e}")))?;
        Ok(())
    }

    /// Search remembered threat entries matching `query` across key, kind, mitre_tag, and summary.
    pub fn recall(&self, query: &str, limit: usize) -> Result<Vec<ThreatMemoryEntry>> {
        let pattern = format!("%{}%", query.trim());
        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare(
                "SELECT key, kind, confidence, mitre_tag, summary, seen_count, first_seen_ms, last_seen_ms
                 FROM threat_memory
                 WHERE key LIKE ?1 OR kind LIKE ?1 OR mitre_tag LIKE ?1 OR summary LIKE ?1
                 ORDER BY seen_count DESC, last_seen_ms DESC
                 LIMIT ?2",
            )
            .map_err(|e| MateSecError::Storage(format!("threat_memory recall prepare failed: {e}")))?;
        let rows = stmt
            .query_map(params![pattern, limit.min(200) as i64], map_row)
            .map_err(|e| MateSecError::Storage(format!("threat_memory recall query failed: {e}")))?;
        Ok(rows.flatten().collect())
    }

    /// List most recently observed threat memory entries.
    pub fn list_recent(&self, limit: usize) -> Result<Vec<ThreatMemoryEntry>> {
        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare(
                "SELECT key, kind, confidence, mitre_tag, summary, seen_count, first_seen_ms, last_seen_ms
                 FROM threat_memory
                 ORDER BY last_seen_ms DESC, seen_count DESC
                 LIMIT ?1",
            )
            .map_err(|e| MateSecError::Storage(format!("threat_memory list prepare failed: {e}")))?;
        let rows = stmt
            .query_map(params![limit.min(200) as i64], map_row)
            .map_err(|e| MateSecError::Storage(format!("threat_memory list query failed: {e}")))?;
        Ok(rows.flatten().collect())
    }

    /// Automatically distill high-severity OCSF events into durable threat memory.
    pub fn ingest_ocsf_event(&self, ev: &OcsfSecurityEvent) -> Result<bool> {
        let ext = &ev.matesec_ext;
        if ev.severity_id < 4 && !ext.honey_loot_triggered && !ext.session_isolated {
            return Ok(false);
        }
        let tech = if ext.mitre_technique.is_empty() {
            ext.engine_stage.as_str()
        } else {
            ext.mitre_technique.as_str()
        };
        let summary = format!(
            "{} on {} (rules={}, tool={})",
            ext.action.to_uppercase(),
            ext.request_path,
            ext.matched_rules.join(","),
            if ext.mcp_tool.is_empty() { "-" } else { &ext.mcp_tool }
        );
        if !ev.actor.session_uid.is_empty() {
            self.remember(
                &format!("session:{}", ev.actor.session_uid),
                "hostile_session",
                if ext.honey_loot_triggered { 98 } else { 80 },
                tech,
                &summary,
            )?;
        }
        if !ext.mitre_technique.is_empty() {
            self.remember(
                &format!("technique:{}", ext.mitre_technique),
                "mitre_pattern",
                85,
                &ext.mitre_technique,
                &summary,
            )?;
        }
        Ok(true)
    }
}

fn map_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ThreatMemoryEntry> {
    Ok(ThreatMemoryEntry {
        key: row.get(0)?,
        kind: row.get(1)?,
        confidence: row.get(2)?,
        mitre_tag: row.get(3)?,
        summary: row.get(4)?,
        seen_count: row.get::<_, i64>(5)?.max(0) as u64,
        first_seen_ms: row.get(6)?,
        last_seen_ms: row.get(7)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remember_reinforces_and_recalls() {
        let mem = ThreatMemoryStore::open_in_memory().expect("open mem");
        mem.remember("session:s-evil", "hostile_session", 70, "T1041", "exfil attempt 1")
            .expect("remember 1");
        mem.remember("session:s-evil", "hostile_session", 95, "T1041", "exfil attempt 2")
            .expect("remember 2");

        let hits = mem.recall("T1041", 10).expect("recall");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].seen_count, 2);
        assert_eq!(hits[0].confidence, 95);
        assert_eq!(hits[0].summary, "exfil attempt 2");
    }
}
