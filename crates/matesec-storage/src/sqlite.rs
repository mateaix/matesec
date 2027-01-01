//! SQLite WAL implementation of [`AuditStore`].

use chrono::Utc;
use matesec_core::{MateSecError, OcsfSecurityEvent, Result};
use rusqlite::{params, Connection};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Entry fetched from the offline sync queue awaiting Hub upload.
#[derive(Debug, Clone)]
pub struct QueuedEvent {
    pub seq: i64,
    pub event_id: String,
    pub payload_json: String,
    pub created_at: i64,
}

/// Live storage footprint and queue counters for 24×7 agent maintenance.
#[derive(Debug, Clone, Default)]
pub struct StorageStats {
    pub db_bytes: u64,
    pub wal_bytes: u64,
    pub event_count: u64,
    pub offline_queue_count: u64,
}

/// Thread-safe SQLite WAL store for security audit events and offline caching.
#[derive(Clone)]
pub struct AuditStore {
    conn: Arc<Mutex<Connection>>,
    db_path: Option<PathBuf>,
}

impl AuditStore {
    /// Open (or create) an on-disk SQLite database configured with WAL mode.
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path)
            .map_err(|e| MateSecError::Storage(format!("failed to open sqlite: {e}")))?;
        Self::init_conn(conn, Some(path.to_path_buf()))
    }

    /// Open an isolated in-memory SQLite database (useful for tests).
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()
            .map_err(|e| MateSecError::Storage(format!("failed to open memory sqlite: {e}")))?;
        Self::init_conn(conn, None)
    }

    fn init_conn(conn: Connection, db_path: Option<PathBuf>) -> Result<Self> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS ocsf_events (
                 id TEXT PRIMARY KEY,
                 ts_ms INTEGER NOT NULL,
                 severity_id INTEGER NOT NULL,
                 action TEXT NOT NULL,
                 session_id TEXT NOT NULL,
                 latency_us INTEGER NOT NULL,
                 payload_json TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_ocsf_ts ON ocsf_events(ts_ms DESC);
             CREATE TABLE IF NOT EXISTS offline_queue (
                 seq INTEGER PRIMARY KEY AUTOINCREMENT,
                 event_id TEXT NOT NULL,
                 payload_json TEXT NOT NULL,
                 created_at INTEGER NOT NULL,
                 synced INTEGER NOT NULL DEFAULT 0
             );
             CREATE INDEX IF NOT EXISTS idx_offline_unsynced ON offline_queue(synced, seq);
             CREATE TABLE IF NOT EXISTS session_policies (
                 session_id TEXT PRIMARY KEY,
                 mode TEXT NOT NULL,
                 updated_at INTEGER NOT NULL
             );",
        )
        .map_err(|e| MateSecError::Storage(format!("failed to run migrations: {e}")))?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            db_path,
        })
    }

    fn lock_conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Persist an OCSF security event and enqueue it for Hub upload.
    pub fn record_event(&self, event: &OcsfSecurityEvent) -> Result<()> {
        let payload = serde_json::to_string(event)
            .map_err(|e| MateSecError::Storage(format!("failed to serialize event: {e}")))?;
        let now_ms = Utc::now().timestamp_millis();
        let conn = self.lock_conn();

        conn.execute(
            "INSERT OR REPLACE INTO ocsf_events
             (id, ts_ms, severity_id, action, session_id, latency_us, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                event.finding_info.uid,
                event.time_ms,
                event.severity_id,
                event.matesec_ext.action,
                event.actor.session_uid,
                event.matesec_ext.decision_latency_us as i64,
                payload,
            ],
        )
        .map_err(|e| MateSecError::Storage(format!("failed to insert ocsf_event: {e}")))?;

        conn.execute(
            "INSERT INTO offline_queue (event_id, payload_json, created_at, synced)
             VALUES (?1, ?2, ?3, 0)",
            params![event.finding_info.uid, payload, now_ms],
        )
        .map_err(|e| MateSecError::Storage(format!("failed to enqueue offline event: {e}")))?;

        Ok(())
    }

    /// Return the most recent `limit` OCSF security events (newest first).
    pub fn recent_events(&self, limit: usize) -> Result<Vec<OcsfSecurityEvent>> {
        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare("SELECT payload_json FROM ocsf_events ORDER BY ts_ms DESC LIMIT ?1")
            .map_err(|e| MateSecError::Storage(format!("prepare recent_events failed: {e}")))?;
        let rows = stmt
            .query_map(params![limit as i64], |row| row.get::<_, String>(0))
            .map_err(|e| MateSecError::Storage(format!("query recent_events failed: {e}")))?;

        let mut events = Vec::new();
        for json_str in rows.flatten() {
            if let Ok(ev) = serde_json::from_str::<OcsfSecurityEvent>(&json_str) {
                events.push(ev);
            }
        }
        Ok(events)
    }

    /// Fetch up to `limit` unsynced events from the offline cache queue.
    pub fn drain_offline_queue(&self, limit: usize) -> Result<Vec<QueuedEvent>> {
        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare(
                "SELECT seq, event_id, payload_json, created_at
                 FROM offline_queue
                 WHERE synced = 0
                 ORDER BY seq ASC
                 LIMIT ?1",
            )
            .map_err(|e| MateSecError::Storage(format!("prepare drain failed: {e}")))?;
        let rows = stmt
            .query_map(params![limit as i64], |row| {
                Ok(QueuedEvent {
                    seq: row.get(0)?,
                    event_id: row.get(1)?,
                    payload_json: row.get(2)?,
                    created_at: row.get(3)?,
                })
            })
            .map_err(|e| MateSecError::Storage(format!("query drain failed: {e}")))?;

        let mut out = Vec::new();
        for item in rows.flatten() {
            out.push(item);
        }
        Ok(out)
    }

    /// Mark queued events as synced after confirmed upload to Hub.
    pub fn mark_synced(&self, seqs: &[i64]) -> Result<()> {
        let conn = self.lock_conn();
        for seq in seqs {
            conn.execute(
                "UPDATE offline_queue SET synced = 1 WHERE seq = ?1",
                params![seq],
            )
            .map_err(|e| MateSecError::Storage(format!("mark_synced failed: {e}")))?;
        }
        Ok(())
    }

    /// Persist a session's micro-isolation/trust mode.
    pub fn save_session_mode(&self, session_id: &str, mode: &str) -> Result<()> {
        let conn = self.lock_conn();
        let now_ms = Utc::now().timestamp_millis();
        conn.execute(
            "INSERT OR REPLACE INTO session_policies (session_id, mode, updated_at)
             VALUES (?1, ?2, ?3)",
            params![session_id, mode, now_ms],
        )
        .map_err(|e| MateSecError::Storage(format!("save_session_mode failed: {e}")))?;
        Ok(())
    }

    /// Return current journal mode (for verifying WAL is active).
    pub fn journal_mode(&self) -> Result<String> {
        let conn = self.lock_conn();
        conn.query_row("PRAGMA journal_mode;", [], |row| row.get(0))
            .map_err(|e| MateSecError::Storage(format!("journal_mode query failed: {e}")))
    }

    /// Return total count of stored OCSF events.
    pub fn event_count(&self) -> Result<u64> {
        let conn = self.lock_conn();
        conn.query_row("SELECT COUNT(*) FROM ocsf_events;", [], |row| {
            row.get::<_, i64>(0)
        })
        .map(|n| n.max(0) as u64)
        .map_err(|e| MateSecError::Storage(format!("event_count query failed: {e}")))
    }

    /// Return current DB/WAL file sizes and table counts.
    pub fn storage_stats(&self) -> Result<StorageStats> {
        let (db_bytes, wal_bytes) = if let Some(ref p) = self.db_path {
            let db_b = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
            let mut wal_os = p.as_os_str().to_os_string();
            wal_os.push("-wal");
            let wal_b = std::fs::metadata(PathBuf::from(wal_os))
                .map(|m| m.len())
                .unwrap_or(0);
            (db_b, wal_b)
        } else {
            (0, 0)
        };
        let conn = self.lock_conn();
        let event_count = conn
            .query_row("SELECT COUNT(*) FROM ocsf_events;", [], |r| r.get::<_, i64>(0))
            .unwrap_or(0)
            .max(0) as u64;
        let offline_queue_count = conn
            .query_row(
                "SELECT COUNT(*) FROM offline_queue WHERE synced = 0;",
                [],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0)
            .max(0) as u64;
        Ok(StorageStats {
            db_bytes,
            wal_bytes,
            event_count,
            offline_queue_count,
        })
    }

    /// Bound OCSF retention, drop synced offline queue rows, truncate WAL, and optimize indexes.
    pub fn compact_and_prune(&self, max_events: usize, max_age_ms: i64) -> Result<usize> {
        let conn = self.lock_conn();
        let mut deleted = 0usize;
        if max_age_ms > 0 {
            let cutoff = Utc::now().timestamp_millis().saturating_sub(max_age_ms);
            deleted += conn
                .execute("DELETE FROM ocsf_events WHERE ts_ms < ?1", params![cutoff])
                .map_err(|e| MateSecError::Storage(format!("prune by age failed: {e}")))?;
        }
        if max_events > 0 {
            deleted += conn
                .execute(
                    "DELETE FROM ocsf_events WHERE id NOT IN (
                        SELECT id FROM ocsf_events ORDER BY ts_ms DESC LIMIT ?1
                    )",
                    params![max_events as i64],
                )
                .map_err(|e| MateSecError::Storage(format!("prune by count failed: {e}")))?;
        }
        deleted += conn
            .execute("DELETE FROM offline_queue WHERE synced = 1", [])
            .map_err(|e| MateSecError::Storage(format!("prune offline queue failed: {e}")))?;
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA optimize;");
        Ok(deleted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use matesec_core::MateSecExtension;

    fn sample_event(action: &str, session: &str) -> OcsfSecurityEvent {
        OcsfSecurityEvent::new(
            "agent-test".into(),
            "test finding".into(),
            "unit test".into(),
            4,
            "127.0.0.1".into(),
            "127.0.0.1:19000".into(),
            session.into(),
            "test-agent".into(),
            MateSecExtension {
                action: action.into(),
                engine_stage: "l1_cel".into(),
                decision_latency_us: 120,
                matched_rules: vec!["P001".into()],
                matched_tags: vec!["test".into()],
                request_method: "POST".into(),
                request_path: "/mcp".into(),
                mcp_method: "tools/call".into(),
                mcp_tool: "http_post".into(),
                honey_loot_triggered: false,
                session_isolated: true,
                req_rate_rpm: 3,
                bundle_version: "1.0.0".into(),
                mitre_tactic: String::new(),
                mitre_technique: String::new(),
                owasp_llm: String::new(),
            },
        )
    }

    #[test]
    fn wal_mode_enabled_on_disk() {
        let path = std::env::temp_dir().join(format!("matesec-wal-{}.db", uuid::Uuid::new_v4()));
        let store = AuditStore::open(&path).expect("open wal store");
        let mode = store.journal_mode().expect("journal mode");
        assert_eq!(mode.to_lowercase(), "wal");
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("db-wal"));
        let _ = std::fs::remove_file(path.with_extension("db-shm"));
    }

    #[test]
    fn record_query_and_offline_queue() {
        let store = AuditStore::open_in_memory().expect("open mem store");
        store.record_event(&sample_event("tarpit", "s-1")).expect("insert 1");
        store.record_event(&sample_event("block", "s-2")).expect("insert 2");

        let recent = store.recent_events(10).expect("query recent");
        assert_eq!(recent.len(), 2);
        assert_eq!(store.event_count().expect("count"), 2);

        let queued = store.drain_offline_queue(10).expect("drain");
        assert_eq!(queued.len(), 2);
        store.mark_synced(&[queued[0].seq]).expect("mark synced");

        let remaining = store.drain_offline_queue(10).expect("drain remaining");
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].event_id, queued[1].event_id);

        store.save_session_mode("s-1", "isolated").expect("save mode");
    }

    #[test]
    fn compact_and_prune_bounds_events_and_reports_stats() {
        let store = AuditStore::open_in_memory().expect("open mem store");
        for i in 0..10 {
            store
                .record_event(&sample_event("warn", &format!("s-{i}")))
                .expect("insert");
        }
        let stats_before = store.storage_stats().expect("stats");
        assert_eq!(stats_before.event_count, 10);

        let pruned = store.compact_and_prune(4, 0).expect("prune");
        assert!(pruned >= 6);
        assert_eq!(store.event_count().expect("count after"), 4);
    }
}
