package store

import (
	"os"
)

// StorageHealth reports live SQLite DB/WAL footprint and row counts for 24x7 capacity monitoring.
type StorageHealth struct {
	DBBytes          int64 `json:"db_bytes"`
	WALBytes         int64 `json:"wal_bytes"`
	OCSFCount        int64 `json:"ocsf_count"`
	RunsCount        int64 `json:"runs_count"`
	CheckpointsCount int64 `json:"checkpoints_count"`
	KillChainCount   int64 `json:"killchain_count"`
	McpLogsCount     int64 `json:"mcp_logs_count"`
}

// SlimResult reports how many stale rows were removed and the resulting storage health.
type SlimResult struct {
	PrunedEvents int64         `json:"pruned_events"`
	PrunedRuns   int64         `json:"pruned_runs"`
	PrunedLogs   int64         `json:"pruned_logs"`
	TotalPruned  int64         `json:"total_pruned"`
	HealthAfter  StorageHealth `json:"health_after"`
}

func (s *Store) tableCount(table string) int64 {
	var n int64
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&n)
	return n
}

func (s *Store) fileBytes() (int64, int64) {
	if s.dbPath == "" {
		return 0, 0
	}
	var dbB, walB int64
	if st, err := os.Stat(s.dbPath); err == nil {
		dbB = st.Size()
	}
	if st, err := os.Stat(s.dbPath + "-wal"); err == nil {
		walB = st.Size()
	}
	return dbB, walB
}

// GetStorageHealth returns DB/WAL byte sizes and row counts across primary runtime tables.
func (s *Store) GetStorageHealth() StorageHealth {
	dbB, walB := s.fileBytes()
	return StorageHealth{
		DBBytes:          dbB,
		WALBytes:         walB,
		OCSFCount:        s.tableCount("ocsf_events"),
		RunsCount:        s.tableCount("harness_runs"),
		CheckpointsCount: s.tableCount("harness_checkpoints"),
		KillChainCount:   s.tableCount("killchain_sessions"),
		McpLogsCount:     s.tableCount("mcp_guard_logs"),
	}
}

// SlimAndPrune bounds retention across audit/run/MCP tables, truncates WAL, and runs PRAGMA optimize.
func (s *Store) SlimAndPrune(maxEvents, maxRuns, maxLogs int) (SlimResult, error) {
	var res SlimResult
	if maxEvents > 0 {
		if r, err := s.db.Exec(
			`DELETE FROM ocsf_events WHERE id NOT IN (SELECT id FROM ocsf_events ORDER BY time_ms DESC LIMIT ?)`,
			maxEvents,
		); err == nil {
			res.PrunedEvents, _ = r.RowsAffected()
		}
	}
	if maxRuns > 0 {
		if r, err := s.db.Exec(
			`DELETE FROM harness_runs WHERE run_id NOT IN (SELECT run_id FROM harness_runs ORDER BY created_at_ms DESC LIMIT ?)`,
			maxRuns,
		); err == nil {
			res.PrunedRuns, _ = r.RowsAffected()
		}
	}
	if maxLogs > 0 {
		if r, err := s.db.Exec(
			`DELETE FROM mcp_guard_logs WHERE trace_id NOT IN (SELECT trace_id FROM mcp_guard_logs ORDER BY created_at_ms DESC LIMIT ?)`,
			maxLogs,
		); err == nil {
			res.PrunedLogs, _ = r.RowsAffected()
		}
	}
	_, _ = s.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE);`)
	_, _ = s.db.Exec(`PRAGMA optimize;`)
	res.TotalPruned = res.PrunedEvents + res.PrunedRuns + res.PrunedLogs
	res.HealthAfter = s.GetStorageHealth()
	return res, nil
}
