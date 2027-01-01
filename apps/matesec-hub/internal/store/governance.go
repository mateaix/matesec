package store

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

type PolicyRuleRecord struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Priority       int    `json:"priority"`
	Expr           string `json:"expr"`
	Action         string `json:"action"`
	IsolateSession bool   `json:"isolate_session"`
	TarpitTemplate string `json:"tarpit_template"`
	Severity       int    `json:"severity"`
	Description    string `json:"description"`
	Enabled        bool   `json:"enabled"`
	Builtin        bool   `json:"builtin"`
	UpdatedAtMs    int64  `json:"updated_at_ms"`
}

type JoinTokenRecord struct {
	TokenID     string `json:"token_id"`
	Label       string `json:"label"`
	Prefix      string `json:"prefix"`
	Role        string `json:"role"`
	ExpiresAtMs int64  `json:"expires_at_ms"`
	MaxUses     int    `json:"max_uses"`
	UsedCount   int    `json:"used_count"`
	Revoked     bool   `json:"revoked"`
	CreatedAtMs int64  `json:"created_at_ms"`
}

type AdminAuditLogRecord struct {
	ID          int64  `json:"id"`
	TimestampMs int64  `json:"timestamp_ms"`
	Actor       string `json:"actor"`
	Action      string `json:"action"`
	Target      string `json:"target"`
	Result      string `json:"result"`
	Detail      string `json:"detail"`
}

type AllowlistEntryRecord struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"` // "ip" (exact or CIDR) or "path_prefix"
	Value       string `json:"value"`
	Note        string `json:"note"`
	CreatedAtMs int64  `json:"created_at_ms"`
}

type BundleArchiveRecord struct {
	ETag         string
	BundleID     string
	Version      string
	SHA256       string
	RuleCount    int
	SignatureHex string
	ArchiveBlob  []byte
	PoliciesJSON string
	CreatedAtMs  int64
}

type AlertWebhookRecord struct {
	URL          string `json:"url"`
	Enabled      bool   `json:"enabled"`
	MinSeverity  int    `json:"min_severity"`
	CooldownSecs int    `json:"cooldown_secs"`
}

func initGovernanceSchema(db *sql.DB) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS policy_rules (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			priority INTEGER NOT NULL DEFAULT 100,
			expr TEXT NOT NULL,
			action TEXT NOT NULL DEFAULT 'tarpit',
			isolate_session INTEGER NOT NULL DEFAULT 0,
			tarpit_template TEXT NOT NULL DEFAULT 'default_http',
			severity INTEGER NOT NULL DEFAULT 4,
			description TEXT NOT NULL DEFAULT '',
			enabled INTEGER NOT NULL DEFAULT 1,
			builtin INTEGER NOT NULL DEFAULT 0,
			updated_at_ms INTEGER NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS join_tokens (
			token_id TEXT PRIMARY KEY,
			label TEXT NOT NULL,
			token_hash TEXT NOT NULL UNIQUE,
			prefix TEXT NOT NULL,
			role TEXT NOT NULL DEFAULT 'edge-agent',
			expires_at_ms INTEGER NOT NULL DEFAULT 0,
			max_uses INTEGER NOT NULL DEFAULT 0,
			used_count INTEGER NOT NULL DEFAULT 0,
			revoked INTEGER NOT NULL DEFAULT 0,
			created_at_ms INTEGER NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS admin_audit_logs (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			timestamp_ms INTEGER NOT NULL,
			actor TEXT NOT NULL,
			action TEXT NOT NULL,
			target TEXT NOT NULL,
			result TEXT NOT NULL,
			detail TEXT NOT NULL DEFAULT ''
		);`,
		`CREATE INDEX IF NOT EXISTS idx_admin_audit_time ON admin_audit_logs(timestamp_ms DESC);`,
		`CREATE TABLE IF NOT EXISTS allowlist_entries (
			id TEXT PRIMARY KEY,
			kind TEXT NOT NULL,
			value TEXT NOT NULL,
			note TEXT NOT NULL DEFAULT '',
			created_at_ms INTEGER NOT NULL
		);`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_allowlist_kind_value ON allowlist_entries(kind, value);`,
		`CREATE TABLE IF NOT EXISTS bundle_archives (
			etag TEXT PRIMARY KEY,
			bundle_id TEXT NOT NULL,
			version TEXT NOT NULL,
			sha256 TEXT NOT NULL,
			rule_count INTEGER NOT NULL DEFAULT 0,
			signature_hex TEXT NOT NULL DEFAULT '',
			archive_blob BLOB NOT NULL,
			policies_json TEXT NOT NULL DEFAULT '[]',
			created_at_ms INTEGER NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS alert_webhook_config (
			id INTEGER PRIMARY KEY CHECK (id = 1),
			url TEXT NOT NULL DEFAULT '',
			enabled INTEGER NOT NULL DEFAULT 0,
			min_severity INTEGER NOT NULL DEFAULT 4,
			cooldown_secs INTEGER NOT NULL DEFAULT 60,
			updated_at_ms INTEGER NOT NULL DEFAULT 0
		);`,
	}
	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			return fmt.Errorf("init governance schema: %w", err)
		}
	}
	return nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func hashToken(plain string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(plain)))
	return hex.EncodeToString(sum[:])
}

func (s *Store) SeedPolicyRulesIfEmpty(rules []PolicyRuleRecord) error {
	var count int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM policy_rules`).Scan(&count); err != nil {
		return err
	}
	if count > 0 || len(rules) == 0 {
		return nil
	}
	now := time.Now().UnixMilli()
	for _, r := range rules {
		r.Builtin = true
		r.Enabled = true
		r.UpdatedAtMs = now
		if err := s.UpsertPolicyRule(r); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) ListPolicyRules() ([]PolicyRuleRecord, error) {
	rows, err := s.db.Query(`SELECT id, name, priority, expr, action, isolate_session, tarpit_template, severity, description, enabled, builtin, updated_at_ms FROM policy_rules ORDER BY priority ASC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]PolicyRuleRecord, 0)
	for rows.Next() {
		var r PolicyRuleRecord
		var iso, enabled, builtin int
		if err := rows.Scan(&r.ID, &r.Name, &r.Priority, &r.Expr, &r.Action, &iso, &r.TarpitTemplate, &r.Severity, &r.Description, &enabled, &builtin, &r.UpdatedAtMs); err != nil {
			return nil, err
		}
		r.IsolateSession = iso != 0
		r.Enabled = enabled != 0
		r.Builtin = builtin != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) UpsertPolicyRule(r PolicyRuleRecord) error {
	if r.ID == "" {
		return fmt.Errorf("policy rule id is required")
	}
	if r.Action == "" {
		r.Action = "tarpit"
	}
	if r.TarpitTemplate == "" {
		r.TarpitTemplate = "default_http"
	}
	if r.Severity <= 0 {
		r.Severity = 4
	}
	if r.Priority <= 0 {
		r.Priority = 100
	}
	if r.UpdatedAtMs == 0 {
		r.UpdatedAtMs = time.Now().UnixMilli()
	}
	_, err := s.db.Exec(
		`INSERT INTO policy_rules (id, name, priority, expr, action, isolate_session, tarpit_template, severity, description, enabled, builtin, updated_at_ms)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET
		   name=excluded.name,
		   priority=excluded.priority,
		   expr=excluded.expr,
		   action=excluded.action,
		   isolate_session=excluded.isolate_session,
		   tarpit_template=excluded.tarpit_template,
		   severity=excluded.severity,
		   description=excluded.description,
		   enabled=excluded.enabled,
		   updated_at_ms=excluded.updated_at_ms`,
		r.ID, r.Name, r.Priority, r.Expr, r.Action, boolToInt(r.IsolateSession),
		r.TarpitTemplate, r.Severity, r.Description, boolToInt(r.Enabled), boolToInt(r.Builtin), r.UpdatedAtMs,
	)
	return err
}

func (s *Store) DeletePolicyRule(id string) error {
	_, err := s.db.Exec(`DELETE FROM policy_rules WHERE id = ?`, id)
	return err
}

func (s *Store) CreateJoinToken(label, role string, ttlHours, maxUses int) (JoinTokenRecord, string, error) {
	rawBytes := make([]byte, 20)
	if _, err := rand.Read(rawBytes); err != nil {
		return JoinTokenRecord{}, "", err
	}
	plain := "mst_" + hex.EncodeToString(rawBytes)
	prefix := plain[:12] + "..."
	idBytes := make([]byte, 6)
	_, _ = rand.Read(idBytes)
	tokenID := "tok-" + hex.EncodeToString(idBytes)

	if strings.TrimSpace(label) == "" {
		label = "edge-enrollment"
	}
	if strings.TrimSpace(role) == "" {
		role = "edge-agent"
	}
	now := time.Now().UnixMilli()
	var expiresAt int64
	if ttlHours > 0 {
		expiresAt = now + int64(ttlHours)*3600*1000
	}
	if maxUses < 0 {
		maxUses = 0
	}
	rec := JoinTokenRecord{
		TokenID:     tokenID,
		Label:       label,
		Prefix:      prefix,
		Role:        role,
		ExpiresAtMs: expiresAt,
		MaxUses:     maxUses,
		UsedCount:   0,
		Revoked:     false,
		CreatedAtMs: now,
	}
	_, err := s.db.Exec(
		`INSERT INTO join_tokens (token_id, label, token_hash, prefix, role, expires_at_ms, max_uses, used_count, revoked, created_at_ms)
		 VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0, ?)`,
		rec.TokenID, rec.Label, hashToken(plain), rec.Prefix, rec.Role, rec.ExpiresAtMs, rec.MaxUses, rec.CreatedAtMs,
	)
	if err != nil {
		return JoinTokenRecord{}, "", err
	}
	return rec, plain, nil
}

func (s *Store) ListJoinTokens() ([]JoinTokenRecord, error) {
	rows, err := s.db.Query(`SELECT token_id, label, prefix, role, expires_at_ms, max_uses, used_count, revoked, created_at_ms FROM join_tokens ORDER BY created_at_ms DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]JoinTokenRecord, 0)
	for rows.Next() {
		var r JoinTokenRecord
		var rev int
		if err := rows.Scan(&r.TokenID, &r.Label, &r.Prefix, &r.Role, &r.ExpiresAtMs, &r.MaxUses, &r.UsedCount, &rev, &r.CreatedAtMs); err != nil {
			return nil, err
		}
		r.Revoked = rev != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) RevokeJoinToken(id string) error {
	res, err := s.db.Exec(`UPDATE join_tokens SET revoked = 1 WHERE token_id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("join token %q not found", id)
	}
	return nil
}

// VerifyAndConsumeJoinToken validates an enrollment token by SHA-256 hash and increments used_count.
func (s *Store) VerifyAndConsumeJoinToken(plain string) (bool, string) {
	h := hashToken(plain)
	var tokenID string
	var expiresAt int64
	var maxUses, usedCount, revoked int
	err := s.db.QueryRow(
		`SELECT token_id, expires_at_ms, max_uses, used_count, revoked FROM join_tokens WHERE token_hash = ?`,
		h,
	).Scan(&tokenID, &expiresAt, &maxUses, &usedCount, &revoked)
	if err != nil {
		return false, "invalid join token"
	}
	if revoked != 0 {
		return false, "join token has been revoked"
	}
	if expiresAt > 0 && time.Now().UnixMilli() > expiresAt {
		return false, "join token has expired"
	}
	if maxUses > 0 && usedCount >= maxUses {
		return false, "join token usage limit exceeded"
	}
	_, err = s.db.Exec(`UPDATE join_tokens SET used_count = used_count + 1 WHERE token_id = ?`, tokenID)
	if err != nil {
		return false, err.Error()
	}
	return true, tokenID
}

func (s *Store) RecordAdminAudit(actor, action, target, result, detail string) {
	if actor == "" {
		actor = "console-admin"
	}
	_, _ = s.db.Exec(
		`INSERT INTO admin_audit_logs (timestamp_ms, actor, action, target, result, detail) VALUES (?, ?, ?, ?, ?, ?)`,
		time.Now().UnixMilli(), actor, action, target, result, detail,
	)
}

func (s *Store) ListAdminAuditLogs(limit int) ([]AdminAuditLogRecord, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	rows, err := s.db.Query(`SELECT id, timestamp_ms, actor, action, target, result, detail FROM admin_audit_logs ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]AdminAuditLogRecord, 0)
	for rows.Next() {
		var r AdminAuditLogRecord
		if err := rows.Scan(&r.ID, &r.TimestampMs, &r.Actor, &r.Action, &r.Target, &r.Result, &r.Detail); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) DeleteAgent(agentID string) error {
	res, err := s.db.Exec(`DELETE FROM agents WHERE agent_id = ?`, agentID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("agent %q not found", agentID)
	}
	return nil
}

func (s *Store) ListAllowlistEntries() ([]AllowlistEntryRecord, error) {
	rows, err := s.db.Query(`SELECT id, kind, value, note, created_at_ms FROM allowlist_entries ORDER BY kind ASC, created_at_ms DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]AllowlistEntryRecord, 0)
	for rows.Next() {
		var r AllowlistEntryRecord
		if err := rows.Scan(&r.ID, &r.Kind, &r.Value, &r.Note, &r.CreatedAtMs); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) AddAllowlistEntry(kind, value, note string) (AllowlistEntryRecord, error) {
	kind = strings.ToLower(strings.TrimSpace(kind))
	value = strings.TrimSpace(value)
	note = strings.TrimSpace(note)
	if kind != "ip" && kind != "path_prefix" {
		return AllowlistEntryRecord{}, fmt.Errorf("kind must be 'ip' or 'path_prefix'")
	}
	if value == "" {
		return AllowlistEntryRecord{}, fmt.Errorf("value is required")
	}
	idBytes := make([]byte, 6)
	_, _ = rand.Read(idBytes)
	rec := AllowlistEntryRecord{
		ID:          "al-" + hex.EncodeToString(idBytes),
		Kind:        kind,
		Value:       value,
		Note:        note,
		CreatedAtMs: time.Now().UnixMilli(),
	}
	_, err := s.db.Exec(
		`INSERT INTO allowlist_entries (id, kind, value, note, created_at_ms)
		 VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(kind, value) DO UPDATE SET note=excluded.note`,
		rec.ID, rec.Kind, rec.Value, rec.Note, rec.CreatedAtMs,
	)
	if err != nil {
		return AllowlistEntryRecord{}, err
	}
	// Reload canonical ID if an existing (kind, value) row was updated.
	_ = s.db.QueryRow(
		`SELECT id, created_at_ms FROM allowlist_entries WHERE kind = ? AND value = ?`,
		rec.Kind, rec.Value,
	).Scan(&rec.ID, &rec.CreatedAtMs)
	return rec, nil
}

func (s *Store) DeleteAllowlistEntry(id string) error {
	res, err := s.db.Exec(`DELETE FROM allowlist_entries WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("allowlist entry %q not found", id)
	}
	return nil
}

func (s *Store) SaveBundleArchive(rec BundleArchiveRecord) error {
	if rec.ETag == "" || len(rec.ArchiveBlob) == 0 {
		return fmt.Errorf("etag and archive_blob are required")
	}
	if rec.CreatedAtMs == 0 {
		rec.CreatedAtMs = time.Now().UnixMilli()
	}
	if rec.PoliciesJSON == "" {
		rec.PoliciesJSON = "[]"
	}
	_, err := s.db.Exec(
		`INSERT OR REPLACE INTO bundle_archives (etag, bundle_id, version, sha256, rule_count, signature_hex, archive_blob, policies_json, created_at_ms)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.ETag, rec.BundleID, rec.Version, rec.SHA256, rec.RuleCount, rec.SignatureHex, rec.ArchiveBlob, rec.PoliciesJSON, rec.CreatedAtMs,
	)
	return err
}

func (s *Store) GetBundleArchive(etag string) (*BundleArchiveRecord, error) {
	var r BundleArchiveRecord
	err := s.db.QueryRow(
		`SELECT etag, bundle_id, version, sha256, rule_count, signature_hex, archive_blob, policies_json, created_at_ms
		 FROM bundle_archives WHERE etag = ?`,
		etag,
	).Scan(&r.ETag, &r.BundleID, &r.Version, &r.SHA256, &r.RuleCount, &r.SignatureHex, &r.ArchiveBlob, &r.PoliciesJSON, &r.CreatedAtMs)
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *Store) GetAlertWebhookConfig() (AlertWebhookRecord, error) {
	var rec AlertWebhookRecord
	var enabled int
	err := s.db.QueryRow(
		`SELECT url, enabled, min_severity, cooldown_secs FROM alert_webhook_config WHERE id = 1`,
	).Scan(&rec.URL, &enabled, &rec.MinSeverity, &rec.CooldownSecs)
	if err != nil {
		return AlertWebhookRecord{MinSeverity: 4, CooldownSecs: 60}, nil
	}
	rec.Enabled = enabled != 0
	if rec.MinSeverity <= 0 {
		rec.MinSeverity = 4
	}
	if rec.CooldownSecs < 0 {
		rec.CooldownSecs = 0
	}
	return rec, nil
}

func (s *Store) SaveAlertWebhookConfig(rec AlertWebhookRecord) error {
	rec.URL = strings.TrimSpace(rec.URL)
	if rec.MinSeverity <= 0 {
		rec.MinSeverity = 4
	}
	if rec.MinSeverity > 5 {
		rec.MinSeverity = 5
	}
	if rec.CooldownSecs < 0 {
		rec.CooldownSecs = 0
	}
	_, err := s.db.Exec(
		`INSERT INTO alert_webhook_config (id, url, enabled, min_severity, cooldown_secs, updated_at_ms)
		 VALUES (1, ?, ?, ?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET
		   url=excluded.url,
		   enabled=excluded.enabled,
		   min_severity=excluded.min_severity,
		   cooldown_secs=excluded.cooldown_secs,
		   updated_at_ms=excluded.updated_at_ms`,
		rec.URL, boolToInt(rec.Enabled), rec.MinSeverity, rec.CooldownSecs, time.Now().UnixMilli(),
	)
	return err
}
