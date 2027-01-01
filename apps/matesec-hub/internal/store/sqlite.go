// Package store provides pure-Go SQLite WAL persistence for MateSec Hub.
package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"
)

type AgentRecord struct {
	AgentID             string `json:"agent_id"`
	Hostname            string `json:"hostname"`
	OS                  string `json:"os"`
	Arch                string `json:"arch"`
	Version             string `json:"version"`
	ActiveBundleVersion string `json:"active_bundle_version"`
	ActiveBundleETag    string `json:"active_bundle_etag"`
	DefenseMode         string `json:"defense_mode"`
	LastHeartbeatMs     int64  `json:"last_heartbeat_ms"`
}

type BundleHistoryRecord struct {
	ETag         string `json:"etag"`
	BundleID     string `json:"bundle_id"`
	Version      string `json:"version"`
	SHA256       string `json:"sha256"`
	RuleCount    int    `json:"rule_count"`
	SignatureHex string `json:"signature_hex"`
	CreatedAtMs  int64  `json:"created_at_ms"`
}

type Store struct {
	db     *sql.DB
	dbPath string
}

func Open(dbPath string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		return nil, fmt.Errorf("create db dir: %w", err)
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)

	stmts := []string{
		`PRAGMA journal_mode = WAL;`,
		`PRAGMA synchronous = NORMAL;`,
		`PRAGMA busy_timeout = 5000;`,
		`PRAGMA cache_size = -16000;`,
		`PRAGMA temp_store = MEMORY;`,
		`PRAGMA mmap_size = 67108864;`,
		`CREATE TABLE IF NOT EXISTS agents (
			agent_id TEXT PRIMARY KEY,
			hostname TEXT NOT NULL,
			os TEXT NOT NULL,
			arch TEXT NOT NULL,
			version TEXT NOT NULL,
			active_bundle_version TEXT NOT NULL,
			active_bundle_etag TEXT NOT NULL,
			defense_mode TEXT NOT NULL,
			last_heartbeat_ms INTEGER NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS ocsf_events (
			id TEXT PRIMARY KEY,
			agent_id TEXT NOT NULL,
			time_ms INTEGER NOT NULL,
			severity_id INTEGER NOT NULL,
			action TEXT NOT NULL,
			payload_json TEXT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_hub_ocsf_time ON ocsf_events(time_ms DESC);`,
		`CREATE TABLE IF NOT EXISTS bundle_history (
			etag TEXT PRIMARY KEY,
			bundle_id TEXT NOT NULL,
			version TEXT NOT NULL,
			sha256 TEXT NOT NULL,
			rule_count INTEGER NOT NULL,
			signature_hex TEXT NOT NULL,
			created_at_ms INTEGER NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS host_telemetry (
			hostname TEXT PRIMARY KEY,
			updated_at_ms INTEGER NOT NULL,
			payload_json TEXT NOT NULL
		);`,
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("init schema: %w", err)
		}
	}
	if err := initAgentStudioSchema(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := initGovernanceSchema(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := initHostResponseSchema(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Store{db: db, dbPath: dbPath}, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) UpsertAgent(a AgentRecord) error {
	if a.LastHeartbeatMs == 0 {
		a.LastHeartbeatMs = time.Now().UnixMilli()
	}
	_, err := s.db.Exec(
		`INSERT INTO agents (agent_id, hostname, os, arch, version, active_bundle_version, active_bundle_etag, defense_mode, last_heartbeat_ms)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(agent_id) DO UPDATE SET
		   hostname=excluded.hostname,
		   os=excluded.os,
		   arch=excluded.arch,
		   version=excluded.version,
		   active_bundle_version=excluded.active_bundle_version,
		   active_bundle_etag=excluded.active_bundle_etag,
		   defense_mode=excluded.defense_mode,
		   last_heartbeat_ms=excluded.last_heartbeat_ms`,
		a.AgentID, a.Hostname, a.OS, a.Arch, a.Version,
		a.ActiveBundleVersion, a.ActiveBundleETag, a.DefenseMode, a.LastHeartbeatMs,
	)
	return err
}

func (s *Store) ListAgents() ([]AgentRecord, error) {
	rows, err := s.db.Query(`SELECT agent_id, hostname, os, arch, version, active_bundle_version, active_bundle_etag, defense_mode, last_heartbeat_ms FROM agents ORDER BY last_heartbeat_ms DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]AgentRecord, 0)
	for rows.Next() {
		var r AgentRecord
		if err := rows.Scan(&r.AgentID, &r.Hostname, &r.OS, &r.Arch, &r.Version, &r.ActiveBundleVersion, &r.ActiveBundleETag, &r.DefenseMode, &r.LastHeartbeatMs); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) InsertEvent(id, agentID string, timeMs int64, severityID int, action string, raw json.RawMessage) error {
	_, err := s.db.Exec(
		`INSERT OR REPLACE INTO ocsf_events (id, agent_id, time_ms, severity_id, action, payload_json) VALUES (?, ?, ?, ?, ?, ?)`,
		id, agentID, timeMs, severityID, action, string(raw),
	)
	return err
}

func (s *Store) RecentEvents(limit int) ([]json.RawMessage, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	rows, err := s.db.Query(`SELECT payload_json FROM ocsf_events ORDER BY time_ms DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]json.RawMessage, 0)
	for rows.Next() {
		var payload string
		if err := rows.Scan(&payload); err != nil {
			return nil, err
		}
		out = append(out, json.RawMessage(payload))
	}
	return out, rows.Err()
}

func (s *Store) UpsertHostTelemetry(hostname string, updatedAtMs int64, raw json.RawMessage) error {
	if updatedAtMs == 0 {
		updatedAtMs = time.Now().UnixMilli()
	}
	_, err := s.db.Exec(
		`INSERT INTO host_telemetry (hostname, updated_at_ms, payload_json)
		 VALUES (?, ?, ?)
		 ON CONFLICT(hostname) DO UPDATE SET
		   updated_at_ms=excluded.updated_at_ms,
		   payload_json=excluded.payload_json`,
		hostname, updatedAtMs, string(raw),
	)
	return err
}

func (s *Store) ListHostTelemetry() ([]json.RawMessage, error) {
	rows, err := s.db.Query(`SELECT payload_json FROM host_telemetry ORDER BY updated_at_ms DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]json.RawMessage, 0)
	for rows.Next() {
		var payload string
		if err := rows.Scan(&payload); err != nil {
			return nil, err
		}
		out = append(out, json.RawMessage(payload))
	}
	return out, rows.Err()
}

func (s *Store) DeleteEventsByFilter(scope string) (int64, error) {
	var (
		res sql.Result
		err error
	)
	switch scope {
	case "all":
		res, err = s.db.Exec(`DELETE FROM ocsf_events`)
	case "sim":
		res, err = s.db.Exec(`DELETE FROM ocsf_events WHERE agent_id = 'agent-sim-01'`)
	default:
		res, err = s.db.Exec(
			`DELETE FROM ocsf_events WHERE payload_json LIKE '%WATCH_NEW_SIDEDOOR_53664%' OR payload_json LIKE '%matesec-watch-verify%'`,
		)
	}
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (s *Store) RecordBundle(rec BundleHistoryRecord) error {
	if rec.CreatedAtMs == 0 {
		rec.CreatedAtMs = time.Now().UnixMilli()
	}
	_, err := s.db.Exec(
		`INSERT OR REPLACE INTO bundle_history (etag, bundle_id, version, sha256, rule_count, signature_hex, created_at_ms)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		rec.ETag, rec.BundleID, rec.Version, rec.SHA256, rec.RuleCount, rec.SignatureHex, rec.CreatedAtMs,
	)
	return err
}

func (s *Store) ListBundleHistory(limit int) ([]BundleHistoryRecord, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := s.db.Query(
		`SELECT etag, bundle_id, version, sha256, rule_count, signature_hex, created_at_ms
		 FROM bundle_history ORDER BY created_at_ms DESC LIMIT ?`, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]BundleHistoryRecord, 0)
	for rows.Next() {
		var r BundleHistoryRecord
		if err := rows.Scan(&r.ETag, &r.BundleID, &r.Version, &r.SHA256, &r.RuleCount, &r.SignatureHex, &r.CreatedAtMs); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
