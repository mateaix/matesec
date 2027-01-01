package store

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

type HostAllowlistRecord struct {
	ID          string `json:"id"`
	Hostname    string `json:"hostname"`
	Kind        string `json:"kind"` // "process" | "port" | "process_port"
	Value       string `json:"value"`
	Note        string `json:"note"`
	CreatedAtMs int64  `json:"created_at_ms"`
}

type HostActionRecord struct {
	ID            string `json:"id"`
	Hostname      string `json:"hostname"`
	AgentID       string `json:"agent_id"`
	ActionType    string `json:"action_type"` // "HOST_AUDIT_PROBE" | "HOST_KILL_PID"
	Target        string `json:"target"`
	Status        string `json:"status"` // "queued" | "ok" | "failed"
	Message       string `json:"message"`
	Actor         string `json:"actor"`
	CreatedAtMs   int64  `json:"created_at_ms"`
	CompletedAtMs int64  `json:"completed_at_ms"`
}

func initHostResponseSchema(db *sql.DB) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS agent_credentials (
			agent_id TEXT PRIMARY KEY,
			secret_hash TEXT NOT NULL,
			created_at_ms INTEGER NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS host_allowlist (
			id TEXT PRIMARY KEY,
			hostname TEXT NOT NULL,
			kind TEXT NOT NULL,
			value TEXT NOT NULL,
			note TEXT NOT NULL,
			created_at_ms INTEGER NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_host_allowlist_host ON host_allowlist(hostname);`,
		`CREATE TABLE IF NOT EXISTS host_actions (
			id TEXT PRIMARY KEY,
			hostname TEXT NOT NULL,
			agent_id TEXT NOT NULL,
			action_type TEXT NOT NULL,
			target TEXT NOT NULL,
			status TEXT NOT NULL,
			message TEXT NOT NULL,
			actor TEXT NOT NULL,
			created_at_ms INTEGER NOT NULL,
			completed_at_ms INTEGER NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_host_actions_host_time ON host_actions(hostname, created_at_ms DESC);`,
		`CREATE TABLE IF NOT EXISTS host_audit_reports (
			hostname TEXT PRIMARY KEY,
			score INTEGER NOT NULL,
			updated_at_ms INTEGER NOT NULL,
			payload_json TEXT NOT NULL
		);`,
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			return fmt.Errorf("init host response schema: %w", err)
		}
	}
	return nil
}

func hashAgentSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// IssueAgentSecret generates a fresh per-agent credential (`ms_ag_<64-hex>`) and stores its SHA-256 hash.
func (s *Store) IssueAgentSecret(agentID string) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	secret := "ms_ag_" + hex.EncodeToString(raw)
	now := time.Now().UnixMilli()
	_, err := s.db.Exec(
		`INSERT INTO agent_credentials (agent_id, secret_hash, created_at_ms)
		 VALUES (?, ?, ?)
		 ON CONFLICT(agent_id) DO UPDATE SET
		   secret_hash=excluded.secret_hash,
		   created_at_ms=excluded.created_at_ms`,
		agentID, hashAgentSecret(secret), now,
	)
	if err != nil {
		return "", err
	}
	return secret, nil
}

// VerifyAgentSecret checks `(agentID, secret)` against the persisted SHA-256 hash in constant time.
func (s *Store) VerifyAgentSecret(agentID, secret string) bool {
	agentID = strings.TrimSpace(agentID)
	secret = strings.TrimSpace(secret)
	if agentID == "" || secret == "" {
		return false
	}
	var expected string
	err := s.db.QueryRow(`SELECT secret_hash FROM agent_credentials WHERE agent_id = ?`, agentID).Scan(&expected)
	if err != nil || expected == "" {
		return false
	}
	got := hashAgentSecret(secret)
	return subtle.ConstantTimeCompare([]byte(got), []byte(expected)) == 1
}

func (s *Store) AddHostAllowlist(rec HostAllowlistRecord) (HostAllowlistRecord, error) {
	if rec.ID == "" {
		rec.ID = fmt.Sprintf("hal-%d", time.Now().UnixNano())
	}
	if rec.Hostname == "" {
		rec.Hostname = "*"
	}
	if rec.CreatedAtMs == 0 {
		rec.CreatedAtMs = time.Now().UnixMilli()
	}
	_, err := s.db.Exec(
		`INSERT OR REPLACE INTO host_allowlist (id, hostname, kind, value, note, created_at_ms)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		rec.ID, rec.Hostname, rec.Kind, rec.Value, rec.Note, rec.CreatedAtMs,
	)
	return rec, err
}

func (s *Store) ListHostAllowlist(hostname string) ([]HostAllowlistRecord, error) {
	var (
		rows *sql.Rows
		err  error
	)
	hostname = strings.TrimSpace(hostname)
	if hostname == "" {
		rows, err = s.db.Query(
			`SELECT id, hostname, kind, value, note, created_at_ms FROM host_allowlist ORDER BY created_at_ms DESC`,
		)
	} else {
		rows, err = s.db.Query(
			`SELECT id, hostname, kind, value, note, created_at_ms FROM host_allowlist
			 WHERE hostname = ? OR hostname = '*' ORDER BY created_at_ms DESC`,
			hostname,
		)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]HostAllowlistRecord, 0)
	for rows.Next() {
		var r HostAllowlistRecord
		if err := rows.Scan(&r.ID, &r.Hostname, &r.Kind, &r.Value, &r.Note, &r.CreatedAtMs); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) DeleteHostAllowlist(id string) error {
	_, err := s.db.Exec(`DELETE FROM host_allowlist WHERE id = ?`, id)
	return err
}

func (s *Store) CreateHostAction(rec HostActionRecord) (HostActionRecord, error) {
	if rec.ID == "" {
		rec.ID = fmt.Sprintf("act-%d", time.Now().UnixNano())
	}
	if rec.Status == "" {
		rec.Status = "queued"
	}
	if rec.CreatedAtMs == 0 {
		rec.CreatedAtMs = time.Now().UnixMilli()
	}
	_, err := s.db.Exec(
		`INSERT INTO host_actions (id, hostname, agent_id, action_type, target, status, message, actor, created_at_ms, completed_at_ms)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.ID, rec.Hostname, rec.AgentID, rec.ActionType, rec.Target, rec.Status, rec.Message, rec.Actor, rec.CreatedAtMs, rec.CompletedAtMs,
	)
	return rec, err
}

func (s *Store) CompleteHostAction(id, status, message string) error {
	now := time.Now().UnixMilli()
	_, err := s.db.Exec(
		`UPDATE host_actions SET status = ?, message = ?, completed_at_ms = ? WHERE id = ?`,
		status, message, now, id,
	)
	return err
}

func (s *Store) ListHostActions(hostname string, limit int) ([]HostActionRecord, error) {
	if limit <= 0 || limit > 200 {
		limit = 30
	}
	var (
		rows *sql.Rows
		err  error
	)
	hostname = strings.TrimSpace(hostname)
	if hostname == "" {
		rows, err = s.db.Query(
			`SELECT id, hostname, agent_id, action_type, target, status, message, actor, created_at_ms, completed_at_ms
			 FROM host_actions ORDER BY created_at_ms DESC LIMIT ?`,
			limit,
		)
	} else {
		rows, err = s.db.Query(
			`SELECT id, hostname, agent_id, action_type, target, status, message, actor, created_at_ms, completed_at_ms
			 FROM host_actions WHERE hostname = ? ORDER BY created_at_ms DESC LIMIT ?`,
			hostname, limit,
		)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]HostActionRecord, 0)
	for rows.Next() {
		var r HostActionRecord
		if err := rows.Scan(&r.ID, &r.Hostname, &r.AgentID, &r.ActionType, &r.Target, &r.Status, &r.Message, &r.Actor, &r.CreatedAtMs, &r.CompletedAtMs); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) UpsertHostAuditReport(hostname string, score int, updatedAtMs int64, raw json.RawMessage) error {
	if updatedAtMs == 0 {
		updatedAtMs = time.Now().UnixMilli()
	}
	_, err := s.db.Exec(
		`INSERT INTO host_audit_reports (hostname, score, updated_at_ms, payload_json)
		 VALUES (?, ?, ?, ?)
		 ON CONFLICT(hostname) DO UPDATE SET
		   score=excluded.score,
		   updated_at_ms=excluded.updated_at_ms,
		   payload_json=excluded.payload_json`,
		hostname, score, updatedAtMs, string(raw),
	)
	return err
}

func (s *Store) GetHostAuditReport(hostname string) (json.RawMessage, error) {
	var payload string
	err := s.db.QueryRow(`SELECT payload_json FROM host_audit_reports WHERE hostname = ?`, hostname).Scan(&payload)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return json.RawMessage(payload), nil
}
