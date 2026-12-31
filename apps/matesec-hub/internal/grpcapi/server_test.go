package grpcapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/matesec/matesec-hub/internal/compiler"
	"github.com/matesec/matesec-hub/internal/siem"
	"github.com/matesec/matesec-hub/internal/store"
)

func TestHubLiveSynergyEndpoints(t *testing.T) {
	tmpDir := t.TempDir()
	st, err := store.Open(filepath.Join(tmpDir, "hub.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	emitter, err := siem.NewEmitter("")
	if err != nil {
		t.Fatalf("new emitter: %v", err)
	}
	comp, err := compiler.NewCompiler("")
	if err != nil {
		t.Fatalf("new compiler: %v", err)
	}
	bundleDir := filepath.Join("..", "..", "..", "..", "bundles", "default")
	compiled, err := comp.CompileAndPack(bundleDir)
	if err != nil {
		t.Fatalf("compile bundle: %v", err)
	}

	hub := NewHubServer("hub-test", st, comp, emitter, compiled)
	handler := hub.HTTPHandler()

	// 1. Register agent.
	regBody := []byte(`{"agent":{"agent_id":"a-1","hostname":"host1","active_bundle_version":"1.0.0"}}`)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/v1/agents/register", bytes.NewReader(regBody)))
	if w.Code != http.StatusOK {
		t.Fatalf("register status=%d body=%s", w.Code, w.Body.String())
	}

	// 2. Heartbeat with live metrics.
	hbBody := []byte(`{"agent_id":"a-1","agent":{"agent_id":"a-1"},"metrics":{"requests_total":12,"tarpitted_total":4,"dlp_redactions_total":2,"avg_decision_us":150,"max_decision_us":420}}`)
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/v1/agents/heartbeat", bytes.NewReader(hbBody)))
	if w.Code != http.StatusOK {
		t.Fatalf("heartbeat status=%d", w.Code)
	}

	// 3. /api/v1/status aggregates fleet metrics.
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/status", nil))
	var statusResp map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &statusResp); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	metrics := statusResp["metrics"].(map[string]any)
	if uint64(metrics["requests_total"].(float64)) != 12 {
		t.Fatalf("expected requests_total=12, got %v", metrics["requests_total"])
	}
	if uint64(metrics["dlp_redactions_total"].(float64)) != 2 {
		t.Fatalf("expected dlp_redactions_total=2, got %v", metrics["dlp_redactions_total"])
	}

	// 4. Upload OCSF event & verify /api/v1/threat-intel aggregates MITRE/OWASP.
	evBody := []byte(`{"agent_id":"a-1","events":[{"time_ms":1700000000000,"severity_id":5,"finding_info":{"uid":"u-1"},"matesec_ext":{"action":"tarpit","engine_stage":"l1_cel","matched_rules":["P006_SSRF_CLOUD_METADATA"],"honey_loot_triggered":true,"mitre_tactic":"TA0007 Discovery","mitre_technique":"T1552.005 Cloud Instance Metadata","owasp_llm":"LLM07 System Prompt / Infra Leakage"}}]}`)
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/v1/events", bytes.NewReader(evBody)))
	if w.Code != http.StatusOK {
		t.Fatalf("events post status=%d", w.Code)
	}

	w = httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/threat-intel", nil))
	var intel map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &intel); err != nil {
		t.Fatalf("decode intel: %v", err)
	}
	if int(intel["honey_loot_hits"].(float64)) != 1 {
		t.Fatalf("expected honey_loot_hits=1, got %v", intel["honey_loot_hits"])
	}

	// 5. Queue remote session isolation & poll command.
	isoBody := []byte(`{"agent_id":"a-1","session_id":"sess-evil"}`)
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/v1/control/isolate", bytes.NewReader(isoBody)))
	if w.Code != http.StatusOK {
		t.Fatalf("isolate status=%d", w.Code)
	}

	w = httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/control/commands?agent_id=a-1", nil))
	var cmdResp PollCommandsResponse
	if err := json.Unmarshal(w.Body.Bytes(), &cmdResp); err != nil {
		t.Fatalf("decode cmds: %v", err)
	}
	if len(cmdResp.Commands) != 1 || cmdResp.Commands[0].Type != "COMMAND_TYPE_ISOLATE_SESSION" {
		t.Fatalf("unexpected commands: %+v", cmdResp.Commands)
	}

	// 6. Verify bundle history and Markdown report export.
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/bundles/history", nil))
	if w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte("matesec-default")) {
		t.Fatalf("bundle history unexpected: code=%d body=%s", w.Code, w.Body.String())
	}

	w = httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/report/markdown", nil))
	if w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte("MateSec Hub Security Posture Report")) {
		t.Fatalf("markdown report unexpected: code=%d body=%s", w.Code, w.Body.String())
	}

	// 7. Verify demo attack simulator populates fleet metrics and threat-intel.
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/v1/demo/simulate", nil))
	if w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte(`"injected":8`)) {
		t.Fatalf("demo simulate unexpected: code=%d body=%s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/status", nil))
	var simStatus map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &simStatus); err != nil {
		t.Fatalf("decode sim status: %v", err)
	}
	simMetrics := simStatus["metrics"].(map[string]any)
	if uint64(simMetrics["mcp_poisoning_blocked"].(float64)) < 2 {
		t.Fatalf("expected mcp_poisoning_blocked >= 2, got %v", simMetrics["mcp_poisoning_blocked"])
	}
}
