package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ProviderCircuitRecord tracks per-provider failover circuit breaker state.
type ProviderCircuitRecord struct {
	ProviderID          string `json:"provider_id"`
	State               string `json:"state"` // closed | open | half_open
	ConsecutiveFailures int    `json:"consecutive_failures"`
	LastError           string `json:"last_error"`
	LastStatusCode      int    `json:"last_status_code,omitempty"`
	TrippedAtMs         int64  `json:"tripped_at_ms"`
	CooldownUntilMs     int64  `json:"cooldown_until_ms"`
}

// ActionCheckpointRecord persists an atomic reversible containment snapshot.
type ActionCheckpointRecord struct {
	CheckpointID    string `json:"checkpoint_id"`
	RunID           string `json:"run_id"`
	ActionKind      string `json:"action_kind"` // isolate_session | fleet_panic_block
	Target          string `json:"target"`
	BeforeStateJSON string `json:"before_state_json"`
	AfterStateJSON  string `json:"after_state_json"`
	Reversible      bool   `json:"reversible"`
	Reverted        bool   `json:"reverted"`
	RevertedAtMs    int64  `json:"reverted_at_ms"`
	CreatedAtMs     int64  `json:"created_at_ms"`
}

// PendingApprovalRecord holds a high-blast-radius action awaiting operator HITL decision.
type PendingApprovalRecord struct {
	ApprovalID  string `json:"approval_id"`
	RunID       string `json:"run_id"`
	ActionKind  string `json:"action_kind"`
	Target      string `json:"target"`
	RiskScore   int    `json:"risk_score"`
	Reason      string `json:"reason"`
	Status      string `json:"status"` // pending | approved | rejected
	DecidedBy   string `json:"decided_by"`
	CreatedAtMs int64  `json:"created_at_ms"`
	DecidedAtMs int64  `json:"decided_at_ms"`
}

// RunStageRecord stores one timed stage inside a dual-track execution trace.
type RunStageRecord struct {
	Stage     string `json:"stage"`
	Status    string `json:"status"` // pass | executed | paused | warn | block
	Detail    string `json:"detail"`
	LatencyUs int64  `json:"latency_us"`
}

// HarnessRunRecord captures one full Rapid-Response Harness execution.
type HarnessRunRecord struct {
	RunID            string           `json:"run_id"`
	CreatedAtMs      int64            `json:"created_at_ms"`
	ScenarioID       string           `json:"scenario_id"`
	SessionID        string           `json:"session_id"`
	RiskScore        int              `json:"risk_score"`
	ReflexAction     string           `json:"reflex_action"`
	Status           string           `json:"status"` // contained | awaiting_approval | completed | rolled_back | allowed
	TotalDurationUs  int64            `json:"total_duration_us"`
	RoutedModel      string           `json:"routed_model"`
	FailoverUsed     bool             `json:"failover_used"`
	AssignedExpertID string           `json:"assigned_expert_id"`
	Stages           []RunStageRecord `json:"stages"`
	CheckpointIDs    []string         `json:"checkpoint_ids"`
	ApprovalIDs      []string         `json:"approval_ids"`
	VendorDispatches int              `json:"vendor_dispatches"`
}

// RuntimeSummary aggregates live SLA telemetry for the Rapid-Response War Room.
type RuntimeSummary struct {
	TotalRuns           int                     `json:"total_runs"`
	AvgReflexUs         int64                   `json:"avg_reflex_us"`
	ContainedCount      int                     `json:"contained_count"`
	PendingApprovals    int                     `json:"pending_approvals"`
	ActiveCheckpoints   int                     `json:"active_checkpoints"`
	RevertedCheckpoints int                     `json:"reverted_checkpoints"`
	OpenCircuits        int                     `json:"open_circuits"`
	ActiveRoute         string                  `json:"active_route"`
	FailoverActive      bool                    `json:"failover_active"`
	Circuits            []ProviderCircuitRecord `json:"circuits"`
}

// PatrolJobRecord represents a 24x7 background defense patrol managed by the Go runtime.
type PatrolJobRecord struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Kind        string `json:"kind"` // circuit_recovery | killchain_sweep | stale_approvals | agent_heartbeat
	Description string `json:"description"`
	IntervalSec int    `json:"interval_sec"`
	Enabled     bool   `json:"enabled"`
	LastRunMs   int64  `json:"last_run_ms"`
	NextRunMs   int64  `json:"next_run_ms"`
	RunCount    int64  `json:"run_count"`
	LastStatus  string `json:"last_status"` // idle | ok | warn | error
	LastSummary string `json:"last_summary"`
	UpdatedAtMs int64  `json:"updated_at_ms"`
}

func initHarnessRuntimeSchema(db *sql.DB) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS harness_runs (
			run_id TEXT PRIMARY KEY,
			created_at_ms INTEGER NOT NULL,
			status TEXT NOT NULL,
			payload_json TEXT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_hub_hruns_time ON harness_runs(created_at_ms DESC);`,
		`CREATE TABLE IF NOT EXISTS harness_checkpoints (
			checkpoint_id TEXT PRIMARY KEY,
			run_id TEXT NOT NULL,
			reverted INTEGER NOT NULL DEFAULT 0,
			created_at_ms INTEGER NOT NULL,
			payload_json TEXT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_hub_hcp_time ON harness_checkpoints(created_at_ms DESC);`,
		`CREATE TABLE IF NOT EXISTS harness_approvals (
			approval_id TEXT PRIMARY KEY,
			run_id TEXT NOT NULL,
			status TEXT NOT NULL,
			created_at_ms INTEGER NOT NULL,
			payload_json TEXT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_hub_happr_time ON harness_approvals(created_at_ms DESC);`,
		`CREATE TABLE IF NOT EXISTS provider_circuits (
			provider_id TEXT PRIMARY KEY,
			state TEXT NOT NULL,
			payload_json TEXT NOT NULL,
			updated_at_ms INTEGER NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS harness_patrol_jobs (
			id TEXT PRIMARY KEY,
			enabled INTEGER NOT NULL DEFAULT 1,
			next_run_ms INTEGER NOT NULL,
			payload_json TEXT NOT NULL,
			updated_at_ms INTEGER NOT NULL
		);`,
	}
	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			return fmt.Errorf("init harness runtime schema: %w", err)
		}
	}
	// Seed 4 built-in 24x7 defense patrol jobs if empty.
	tmp := &Store{db: db}
	var count int
	_ = db.QueryRow(`SELECT COUNT(*) FROM harness_patrol_jobs`).Scan(&count)
	if count == 0 {
		now := time.Now().UnixMilli()
		seeds := []PatrolJobRecord{
			{
				ID:          "patrol-circuit-recovery",
				Name:        "模型熔断自愈巡检",
				Kind:        "circuit_recovery",
				Description: "Automatically restores expired open model circuits back to healthy state.",
				IntervalSec: 15,
				Enabled:     true,
				NextRunMs:   now + 15_000,
				LastStatus:  "idle",
				LastSummary: "Waiting for first sweep",
			},
			{
				ID:          "patrol-killchain-sweep",
				Name:        "跨工具杀伤链扫描",
				Kind:        "killchain_sweep",
				Description: "Scans tracked sessions for high-risk active kill-chains that are not yet isolated.",
				IntervalSec: 30,
				Enabled:     true,
				NextRunMs:   now + 30_000,
				LastStatus:  "idle",
				LastSummary: "Waiting for first sweep",
			},
			{
				ID:          "patrol-stale-approvals",
				Name:        "待审批队列超时巡检",
				Kind:        "stale_approvals",
				Description: "Checks pending HITL high-blast-radius approvals for operator SLA aging.",
				IntervalSec: 45,
				Enabled:     true,
				NextRunMs:   now + 45_000,
				LastStatus:  "idle",
				LastSummary: "Waiting for first sweep",
			},
			{
				ID:          "patrol-agent-heartbeat",
				Name:        "边缘节点心跳体检",
				Kind:        "agent_heartbeat",
				Description: "Monitors registered edge gateway nodes and reports heartbeat freshness.",
				IntervalSec: 60,
				Enabled:     true,
				NextRunMs:   now + 60_000,
				LastStatus:  "idle",
				LastSummary: "Waiting for first sweep",
			},
		}
		for _, job := range seeds {
			if err := tmp.UpsertPatrolJob(job); err != nil {
				return err
			}
		}
	}
	// Ensure patrol-storage-slim exists even on upgraded databases.
	if existing, _ := tmp.GetPatrolJob("patrol-storage-slim"); existing == nil {
		now := time.Now().UnixMilli()
		if err := tmp.UpsertPatrolJob(PatrolJobRecord{
			ID:          "patrol-storage-slim",
			Name:        "存储 WAL 瘦身与留存清理",
			Kind:        "storage_slim",
			Description: "Prunes expired audit/run/MCP rows, truncates SQLite WAL, and runs PRAGMA optimize.",
			IntervalSec: 300,
			Enabled:     true,
			NextRunMs:   now + 300_000,
			LastStatus:  "idle",
			LastSummary: "Waiting for first sweep",
		}); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) SaveHarnessRun(rec HarnessRunRecord) error {
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(
		`INSERT OR REPLACE INTO harness_runs (run_id, created_at_ms, status, payload_json) VALUES (?, ?, ?, ?)`,
		rec.RunID, rec.CreatedAtMs, rec.Status, string(raw),
	)
	return err
}

func (s *Store) ListHarnessRuns(limit int) ([]HarnessRunRecord, error) {
	if limit <= 0 {
		limit = 15
	}
	rows, err := s.db.Query(`SELECT payload_json FROM harness_runs ORDER BY created_at_ms DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]HarnessRunRecord, 0)
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			continue
		}
		var rec HarnessRunRecord
		if json.Unmarshal([]byte(raw), &rec) == nil {
			out = append(out, rec)
		}
	}
	return out, nil
}

func (s *Store) GetHarnessRun(runID string) (*HarnessRunRecord, error) {
	var raw string
	err := s.db.QueryRow(`SELECT payload_json FROM harness_runs WHERE run_id = ?`, strings.TrimSpace(runID)).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rec HarnessRunRecord
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

func (s *Store) SaveActionCheckpoint(rec ActionCheckpointRecord) error {
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	rev := 0
	if rec.Reverted {
		rev = 1
	}
	_, err = s.db.Exec(
		`INSERT OR REPLACE INTO harness_checkpoints (checkpoint_id, run_id, reverted, created_at_ms, payload_json) VALUES (?, ?, ?, ?, ?)`,
		rec.CheckpointID, rec.RunID, rev, rec.CreatedAtMs, string(raw),
	)
	return err
}

func (s *Store) ListActionCheckpoints(limit int) ([]ActionCheckpointRecord, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.db.Query(`SELECT payload_json FROM harness_checkpoints ORDER BY created_at_ms DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ActionCheckpointRecord, 0)
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			continue
		}
		var rec ActionCheckpointRecord
		if json.Unmarshal([]byte(raw), &rec) == nil {
			out = append(out, rec)
		}
	}
	return out, nil
}

func (s *Store) GetActionCheckpoint(id string) (*ActionCheckpointRecord, error) {
	var raw string
	err := s.db.QueryRow(`SELECT payload_json FROM harness_checkpoints WHERE checkpoint_id = ?`, strings.TrimSpace(id)).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rec ActionCheckpointRecord
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

func (s *Store) MarkCheckpointReverted(id string) (*ActionCheckpointRecord, error) {
	cp, err := s.GetActionCheckpoint(id)
	if err != nil || cp == nil {
		return nil, err
	}
	cp.Reverted = true
	cp.RevertedAtMs = time.Now().UnixMilli()
	if err := s.SaveActionCheckpoint(*cp); err != nil {
		return nil, err
	}
	return cp, nil
}

func (s *Store) SavePendingApproval(rec PendingApprovalRecord) error {
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(
		`INSERT OR REPLACE INTO harness_approvals (approval_id, run_id, status, created_at_ms, payload_json) VALUES (?, ?, ?, ?, ?)`,
		rec.ApprovalID, rec.RunID, rec.Status, rec.CreatedAtMs, string(raw),
	)
	return err
}

func (s *Store) ListPendingApprovals(pendingOnly bool) ([]PendingApprovalRecord, error) {
	var rows *sql.Rows
	var err error
	if pendingOnly {
		rows, err = s.db.Query(`SELECT payload_json FROM harness_approvals WHERE status = 'pending' ORDER BY created_at_ms DESC LIMIT 50`)
	} else {
		rows, err = s.db.Query(`SELECT payload_json FROM harness_approvals ORDER BY created_at_ms DESC LIMIT 50`)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]PendingApprovalRecord, 0)
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			continue
		}
		var rec PendingApprovalRecord
		if json.Unmarshal([]byte(raw), &rec) == nil {
			out = append(out, rec)
		}
	}
	return out, nil
}

func (s *Store) GetPendingApproval(id string) (*PendingApprovalRecord, error) {
	var raw string
	err := s.db.QueryRow(`SELECT payload_json FROM harness_approvals WHERE approval_id = ?`, strings.TrimSpace(id)).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rec PendingApprovalRecord
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

func (s *Store) ResolvePendingApproval(id string, approve bool, decidedBy string) (*PendingApprovalRecord, error) {
	appr, err := s.GetPendingApproval(id)
	if err != nil || appr == nil {
		return nil, err
	}
	if approve {
		appr.Status = "approved"
	} else {
		appr.Status = "rejected"
	}
	if strings.TrimSpace(decidedBy) == "" {
		appr.DecidedBy = "operator"
	} else {
		appr.DecidedBy = strings.TrimSpace(decidedBy)
	}
	appr.DecidedAtMs = time.Now().UnixMilli()
	if err := s.SavePendingApproval(*appr); err != nil {
		return nil, err
	}
	return appr, nil
}

func (s *Store) UpsertProviderCircuit(rec ProviderCircuitRecord) error {
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(
		`INSERT OR REPLACE INTO provider_circuits (provider_id, state, payload_json, updated_at_ms) VALUES (?, ?, ?, ?)`,
		rec.ProviderID, rec.State, string(raw), time.Now().UnixMilli(),
	)
	return err
}

func (s *Store) ListProviderCircuits() ([]ProviderCircuitRecord, error) {
	rows, err := s.db.Query(`SELECT payload_json FROM provider_circuits ORDER BY provider_id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ProviderCircuitRecord, 0)
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			continue
		}
		var rec ProviderCircuitRecord
		if json.Unmarshal([]byte(raw), &rec) == nil {
			out = append(out, rec)
		}
	}
	return out, nil
}

func (s *Store) ResetProviderCircuit(providerID string) error {
	_, err := s.db.Exec(`DELETE FROM provider_circuits WHERE provider_id = ?`, strings.TrimSpace(providerID))
	return err
}

func (s *Store) GetRuntimeSummary(activeRoute string, failoverActive bool) (RuntimeSummary, error) {
	runs, _ := s.ListHarnessRuns(100)
	cps, _ := s.ListActionCheckpoints(100)
	apprs, _ := s.ListPendingApprovals(true)
	circuits, _ := s.ListProviderCircuits()

	sum := RuntimeSummary{
		TotalRuns:        len(runs),
		PendingApprovals: len(apprs),
		ActiveRoute:      activeRoute,
		FailoverActive:   failoverActive,
		Circuits:         circuits,
	}
	var totalUs int64
	for _, r := range runs {
		totalUs += r.TotalDurationUs
		if r.Status == "contained" || r.Status == "awaiting_approval" || r.Status == "completed" {
			sum.ContainedCount++
		}
	}
	if len(runs) > 0 {
		sum.AvgReflexUs = totalUs / int64(len(runs))
	}
	for _, cp := range cps {
		if cp.Reverted {
			sum.RevertedCheckpoints++
		} else {
			sum.ActiveCheckpoints++
		}
	}
	for _, c := range circuits {
		if c.State == "open" {
			sum.OpenCircuits++
		}
	}
	return sum, nil
}

// --- 24x7 Autonomous Patrol Jobs ---

func (s *Store) UpsertPatrolJob(rec PatrolJobRecord) error {
	if strings.TrimSpace(rec.ID) == "" {
		return errors.New("patrol job id required")
	}
	if rec.IntervalSec < 5 {
		rec.IntervalSec = 5
	}
	if rec.LastStatus == "" {
		rec.LastStatus = "idle"
	}
	now := time.Now().UnixMilli()
	rec.UpdatedAtMs = now
	if rec.NextRunMs <= 0 {
		rec.NextRunMs = now + int64(rec.IntervalSec)*1000
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	en := 0
	if rec.Enabled {
		en = 1
	}
	_, err = s.db.Exec(
		`INSERT INTO harness_patrol_jobs (id, enabled, next_run_ms, payload_json, updated_at_ms)
		 VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET
		   enabled=excluded.enabled,
		   next_run_ms=excluded.next_run_ms,
		   payload_json=excluded.payload_json,
		   updated_at_ms=excluded.updated_at_ms`,
		rec.ID, en, rec.NextRunMs, string(raw), now,
	)
	return err
}

func (s *Store) ListPatrolJobs() ([]PatrolJobRecord, error) {
	rows, err := s.db.Query(`SELECT payload_json FROM harness_patrol_jobs ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]PatrolJobRecord, 0)
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			continue
		}
		var rec PatrolJobRecord
		if err := json.Unmarshal([]byte(raw), &rec); err == nil {
			out = append(out, rec)
		}
	}
	return out, rows.Err()
}

func (s *Store) GetPatrolJob(id string) (*PatrolJobRecord, error) {
	var raw string
	err := s.db.QueryRow(`SELECT payload_json FROM harness_patrol_jobs WHERE id = ?`, strings.TrimSpace(id)).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rec PatrolJobRecord
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

func (s *Store) UpdatePatrolJobRun(id, status, summary string, lastRunMs, nextRunMs int64) (*PatrolJobRecord, error) {
	rec, err := s.GetPatrolJob(id)
	if err != nil || rec == nil {
		return nil, err
	}
	rec.RunCount++
	rec.LastStatus = status
	rec.LastSummary = summary
	rec.LastRunMs = lastRunMs
	rec.NextRunMs = nextRunMs
	if err := s.UpsertPatrolJob(*rec); err != nil {
		return nil, err
	}
	return rec, nil
}
