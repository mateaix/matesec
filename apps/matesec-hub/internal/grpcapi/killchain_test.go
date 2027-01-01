package grpcapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/matesec/matesec-hub/internal/store"
)

func TestKillChainSimulateIngestAndCheckpointSynergy(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "hub.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	srv := NewHubServer("hub-kc-test", st, nil, nil, nil)
	handler := srv.HTTPHandler()

	// 1. Simulate slow-exfil -> KC-001 + auto-isolation + reversible checkpoint in P0 #1 store.
	body, _ := json.Marshal(map[string]any{"scenario": "slow-exfil"})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/killchain/simulate", bytes.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("simulate slow-exfil status=%d body=%s", rec.Code, rec.Body.String())
	}
	var simRes struct {
		Session      store.KillChainSessionRecord    `json:"session"`
		MatchedRule  *store.KillChainRuleMatchRecord `json:"matched_rule"`
		CheckpointID string                          `json:"checkpoint_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &simRes); err != nil {
		t.Fatalf("decode simRes: %v", err)
	}
	if simRes.MatchedRule == nil || simRes.MatchedRule.ChainID != "KC-001" {
		t.Fatalf("expected KC-001, got %+v", simRes.MatchedRule)
	}
	if !simRes.Session.Isolated || simRes.CheckpointID == "" {
		t.Fatalf("expected auto-isolation and checkpoint, got isolated=%v cp=%q", simRes.Session.Isolated, simRes.CheckpointID)
	}

	cps, err := st.ListActionCheckpoints(10)
	if err != nil || len(cps) != 1 || cps[0].CheckpointID != simRes.CheckpointID {
		t.Fatalf("expected checkpoint %q in harness_checkpoints, got %+v err=%v", simRes.CheckpointID, cps, err)
	}

	// 2. Simulate benign-human -> human_likely, no match.
	hBody, _ := json.Marshal(map[string]any{"scenario": "benign-human"})
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, httptest.NewRequest(http.MethodPost, "/api/v1/killchain/simulate", bytes.NewReader(hBody)))
	if rec2.Code != http.StatusOK {
		t.Fatalf("simulate benign-human status=%d body=%s", rec2.Code, rec2.Body.String())
	}
	var humRes struct {
		Session     store.KillChainSessionRecord    `json:"session"`
		MatchedRule *store.KillChainRuleMatchRecord `json:"matched_rule"`
	}
	if err := json.Unmarshal(rec2.Body.Bytes(), &humRes); err != nil {
		t.Fatalf("decode humRes: %v", err)
	}
	if humRes.Session.Classification != "human_likely" || humRes.MatchedRule != nil {
		t.Fatalf("expected benign human_likely, got class=%s rule=%+v", humRes.Session.Classification, humRes.MatchedRule)
	}

	// 3. Summary reflects 2 tracked sessions, 1 active kill-chain, 1 isolated.
	rec3 := httptest.NewRecorder()
	handler.ServeHTTP(rec3, httptest.NewRequest(http.MethodGet, "/api/v1/killchain/summary", nil))
	if rec3.Code != http.StatusOK {
		t.Fatalf("summary status=%d", rec3.Code)
	}
	var sum store.KillChainSummary
	if err := json.Unmarshal(rec3.Body.Bytes(), &sum); err != nil {
		t.Fatalf("decode summary: %v", err)
	}
	if sum.TrackedSessions != 2 || sum.ActiveKillChains != 1 || sum.IsolatedSessions != 1 {
		t.Fatalf("unexpected summary: %+v", sum)
	}

	// 4. Delete resets the session.
	rec4 := httptest.NewRecorder()
	handler.ServeHTTP(rec4, httptest.NewRequest(http.MethodDelete, "/api/v1/killchain/sessions/"+simRes.Session.SessionID, nil))
	if rec4.Code != http.StatusOK {
		t.Fatalf("delete status=%d body=%s", rec4.Code, rec4.Body.String())
	}
	rec5 := httptest.NewRecorder()
	handler.ServeHTTP(rec5, httptest.NewRequest(http.MethodGet, "/api/v1/killchain/summary", nil))
	_ = json.Unmarshal(rec5.Body.Bytes(), &sum)
	if sum.TrackedSessions != 1 {
		t.Fatalf("expected 1 session after delete, got %+v", sum)
	}
}
