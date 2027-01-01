package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// KillChainEdgeRecord persists a single ordered tool/request step inside a session kill-chain.
type KillChainEdgeRecord struct {
	SessionID   string  `json:"session_id"`
	StepIndex   int     `json:"step_index"`
	TimestampMs int64   `json:"timestamp_ms"`
	Tool        string  `json:"tool"`
	Path        string  `json:"path"`
	Phase       string  `json:"phase"`
	Tainted     bool    `json:"tainted"`
	Entropy     float64 `json:"entropy"`
	Action      string  `json:"action"`
}

// KillChainRuleMatchRecord summarizes a triggered stateful kill-chain rule.
type KillChainRuleMatchRecord struct {
	ChainID           string   `json:"chain_id"`
	Name              string   `json:"name"`
	Severity          int      `json:"severity"`
	PhasesHit         []string `json:"phases_hit"`
	MitreTactic       string   `json:"mitre_tactic"`
	MitreTechnique    string   `json:"mitre_technique"`
	OwaspLLM          string   `json:"owasp_llm"`
	RiskBoost         int      `json:"risk_boost"`
	RecommendedAction string   `json:"recommended_action"`
	IsolateSession    bool     `json:"isolate_session"`
}

// KillChainSessionRecord stores a tracked session's behavioral fingerprint and ordered steps.
type KillChainSessionRecord struct {
	SessionID            string                    `json:"session_id"`
	Classification       string                    `json:"classification"`
	BotScore             int                       `json:"bot_score"`
	CallCount            int                       `json:"call_count"`
	DistinctTools        int                       `json:"distinct_tools"`
	MeanIntervalMs       int64                     `json:"mean_interval_ms"`
	IntervalCV           float64                   `json:"interval_cv"`
	AvgEntropy           float64                   `json:"avg_entropy"`
	RetryAfterBlockCount int                       `json:"retry_after_block_count"`
	LastBlocked          bool                      `json:"last_blocked"`
	Tainted              bool                      `json:"tainted"`
	Isolated             bool                      `json:"isolated"`
	HighestPhase         string                    `json:"highest_phase"`
	ActiveChains         []string                  `json:"active_chains"`
	MatchedRule          *KillChainRuleMatchRecord `json:"matched_rule,omitempty"`
	RiskScore            int                       `json:"risk_score"`
	LastCheckpointID     string                    `json:"last_checkpoint_id,omitempty"`
	UpdatedAtMs          int64                     `json:"updated_at_ms"`
	Edges                []KillChainEdgeRecord     `json:"edges"`
}

// KillChainSummary aggregates live kill-chain and behavioral fingerprinting telemetry.
type KillChainSummary struct {
	TrackedSessions  int `json:"tracked_sessions"`
	ActiveKillChains int `json:"active_killchains"`
	AutonomousAgents int `json:"autonomous_agents"`
	IsolatedSessions int `json:"isolated_sessions"`
}

func initKillChainSchema(db *sql.DB) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS killchain_sessions (
			session_id TEXT PRIMARY KEY,
			risk_score INTEGER NOT NULL,
			bot_score INTEGER NOT NULL,
			isolated INTEGER NOT NULL DEFAULT 0,
			updated_at_ms INTEGER NOT NULL,
			payload_json TEXT NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS killchain_edges (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			session_id TEXT NOT NULL,
			step_index INTEGER NOT NULL,
			timestamp_ms INTEGER NOT NULL,
			payload_json TEXT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_kc_edges_session ON killchain_edges(session_id, step_index ASC);`,
		`CREATE INDEX IF NOT EXISTS idx_kc_sessions_rank ON killchain_sessions(risk_score DESC, bot_score DESC, updated_at_ms DESC);`,
	}
	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			return fmt.Errorf("init killchain schema: %w", err)
		}
	}
	return nil
}

func (s *Store) UpsertKillChainSession(rec KillChainSessionRecord) error {
	if rec.UpdatedAtMs == 0 {
		rec.UpdatedAtMs = time.Now().UnixMilli()
	}
	if rec.ActiveChains == nil {
		rec.ActiveChains = []string{}
	}
	if rec.Edges == nil {
		rec.Edges = []KillChainEdgeRecord{}
	}
	// Keep session JSON compact; edges are stored and fetched from killchain_edges.
	compact := rec
	compact.Edges = []KillChainEdgeRecord{}
	raw, err := json.Marshal(compact)
	if err != nil {
		return err
	}
	iso := 0
	if rec.Isolated {
		iso = 1
	}
	_, err = s.db.Exec(
		`INSERT INTO killchain_sessions (session_id, risk_score, bot_score, isolated, updated_at_ms, payload_json)
		 VALUES (?, ?, ?, ?, ?, ?)
		 ON CONFLICT(session_id) DO UPDATE SET
		   risk_score=excluded.risk_score,
		   bot_score=excluded.bot_score,
		   isolated=excluded.isolated,
		   updated_at_ms=excluded.updated_at_ms,
		   payload_json=excluded.payload_json`,
		rec.SessionID, rec.RiskScore, rec.BotScore, iso, rec.UpdatedAtMs, string(raw),
	)
	return err
}

func (s *Store) AppendKillChainEdge(edge KillChainEdgeRecord) error {
	raw, err := json.Marshal(edge)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(
		`INSERT INTO killchain_edges (session_id, step_index, timestamp_ms, payload_json)
		 VALUES (?, ?, ?, ?)`,
		edge.SessionID, edge.StepIndex, edge.TimestampMs, string(raw),
	)
	if err != nil {
		return err
	}
	// Cap stored edges per session to 32 to avoid unbounded growth.
	_, _ = s.db.Exec(
		`DELETE FROM killchain_edges WHERE session_id = ? AND id NOT IN (
			SELECT id FROM killchain_edges WHERE session_id = ? ORDER BY step_index DESC LIMIT 32
		)`,
		edge.SessionID, edge.SessionID,
	)
	return nil
}

func (s *Store) listKillChainEdges(sessionID string) ([]KillChainEdgeRecord, error) {
	rows, err := s.db.Query(
		`SELECT payload_json FROM killchain_edges WHERE session_id = ? ORDER BY step_index ASC`,
		sessionID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]KillChainEdgeRecord, 0)
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			continue
		}
		var e KillChainEdgeRecord
		if err := json.Unmarshal([]byte(raw), &e); err == nil {
			out = append(out, e)
		}
	}
	return out, rows.Err()
}

func (s *Store) GetKillChainSession(sessionID string) (*KillChainSessionRecord, error) {
	var raw string
	err := s.db.QueryRow(`SELECT payload_json FROM killchain_sessions WHERE session_id = ?`, sessionID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rec KillChainSessionRecord
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		return nil, err
	}
	edges, err := s.listKillChainEdges(sessionID)
	if err == nil {
		rec.Edges = edges
	}
	if rec.ActiveChains == nil {
		rec.ActiveChains = []string{}
	}
	if rec.Edges == nil {
		rec.Edges = []KillChainEdgeRecord{}
	}
	return &rec, nil
}

func (s *Store) ListKillChainSessions(limit int) ([]KillChainSessionRecord, error) {
	if limit <= 0 || limit > 100 {
		limit = 30
	}
	rows, err := s.db.Query(
		`SELECT payload_json FROM killchain_sessions ORDER BY risk_score DESC, bot_score DESC, updated_at_ms DESC LIMIT ?`,
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]KillChainSessionRecord, 0)
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			continue
		}
		var rec KillChainSessionRecord
		if err := json.Unmarshal([]byte(raw), &rec); err == nil {
			if rec.ActiveChains == nil {
				rec.ActiveChains = []string{}
			}
			rec.Edges = []KillChainEdgeRecord{}
			out = append(out, rec)
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	for i := range out {
		if edges, eErr := s.listKillChainEdges(out[i].SessionID); eErr == nil {
			out[i].Edges = edges
		}
	}
	return out, nil
}

func (s *Store) ResetKillChainSession(sessionID string) error {
	if _, err := s.db.Exec(`DELETE FROM killchain_edges WHERE session_id = ?`, sessionID); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM killchain_sessions WHERE session_id = ?`, sessionID)
	return err
}

func (s *Store) GetKillChainSummary() (KillChainSummary, error) {
	sessions, err := s.ListKillChainSessions(100)
	if err != nil {
		return KillChainSummary{}, err
	}
	var sum KillChainSummary
	sum.TrackedSessions = len(sessions)
	for _, sess := range sessions {
		if len(sess.ActiveChains) > 0 {
			sum.ActiveKillChains++
		}
		if sess.Classification == "autonomous_agent" || sess.Classification == "adversarial_swarm" {
			sum.AutonomousAgents++
		}
		if sess.Isolated {
			sum.IsolatedSessions++
		}
	}
	return sum, nil
}
