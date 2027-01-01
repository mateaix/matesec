package grpcapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/matesec/matesec-hub/internal/compiler"
	"github.com/matesec/matesec-hub/internal/siem"
	"github.com/matesec/matesec-hub/internal/store"
)

func newTestStudioServer(t *testing.T) http.Handler {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "hub.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	emitter, err := siem.NewEmitter("")
	if err != nil {
		t.Fatalf("new emitter: %v", err)
	}
	comp, err := compiler.NewCompiler("")
	if err != nil {
		t.Fatalf("new compiler: %v", err)
	}
	bundle, err := comp.CompileAndPack(filepath.Join("..", "..", "..", "..", "bundles", "default"))
	if err != nil {
		t.Fatalf("compile bundle: %v", err)
	}
	hub := NewHubServer("hub-test", st, comp, emitter, bundle)
	return hub.HTTPHandler()
}

func doJSON(t *testing.T, handler http.Handler, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode body: %v", err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	return rr
}

func TestAgentStudioExpertsAndTeams(t *testing.T) {
	h := newTestStudioServer(t)

	// List seeded experts
	rr := doJSON(t, h, http.MethodGet, "/api/v1/experts", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET experts: %d %s", rr.Code, rr.Body.String())
	}
	var expResp struct {
		Experts []store.ExpertRecord `json:"experts"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &expResp); err != nil || len(expResp.Experts) != 4 {
		t.Fatalf("expected 4 seeded experts, got %d (err=%v)", len(expResp.Experts), err)
	}

	// Deleting built-in fails with 409
	rr = doJSON(t, h, http.MethodDelete, "/api/v1/experts/sentinel-zero-trust", nil)
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 deleting builtin expert, got %d", rr.Code)
	}

	// Clone -> toggle -> delete custom
	rr = doJSON(t, h, http.MethodPost, "/api/v1/experts/deception-hunter/clone", map[string]string{
		"new_id":   "custom-lab",
		"new_name": "Lab Hunter",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("clone expert: %d %s", rr.Code, rr.Body.String())
	}
	rr = doJSON(t, h, http.MethodPost, "/api/v1/experts/custom-lab/toggle", map[string]bool{"enabled": false})
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"enabled":false`) {
		t.Fatalf("toggle expert: %d %s", rr.Code, rr.Body.String())
	}
	rr = doJSON(t, h, http.MethodDelete, "/api/v1/experts/custom-lab", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("delete custom expert: %d", rr.Code)
	}

	// Teams run
	rr = doJSON(t, h, http.MethodPost, "/api/v1/teams/zero-trust-soc-squad/run", nil)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"Zero-Trust SOC Squad"`) {
		t.Fatalf("run team: %d %s", rr.Code, rr.Body.String())
	}
}

func TestAgentStudioModelsAndSecretMasking(t *testing.T) {
	h := newTestStudioServer(t)

	rr := doJSON(t, h, http.MethodGet, "/api/v1/models/presets", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("presets: %d", rr.Code)
	}
	var allPresets struct {
		Presets []store.ProviderPreset `json:"presets"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &allPresets); err != nil || len(allPresets.Presets) != 28 {
		t.Fatalf("expected 28 presets, got %d (err=%v)", len(allPresets.Presets), err)
	}
	for region, want := range map[string]int{"cn": 16, "global": 7, "local": 5} {
		rr = doJSON(t, h, http.MethodGet, "/api/v1/models/presets?region="+region, nil)
		var rp struct {
			Presets []store.ProviderPreset `json:"presets"`
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &rp); err != nil || len(rp.Presets) != want {
			t.Fatalf("region=%s expected %d presets, got %d (err=%v)", region, want, len(rp.Presets), err)
		}
	}

	// Model discovery endpoint against local mock OpenAI /models server
	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/models" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"id":"qwen3-max"},{"id":"deepseek-r1"}]}`))
	}))
	defer mockSrv.Close()

	rr = doJSON(t, h, http.MethodPost, "/api/v1/models/providers", map[string]any{
		"id":         "mock-cn",
		"preset_id":  "dashscope",
		"name":       "Mock CN",
		"protocol":   "openai-compatible",
		"base_url":   mockSrv.URL + "/v1",
		"api_key":    "sk-mock123456",
		"enabled":    true,
		"timeout_ms": 2000,
		"models":     []map[string]any{{"id": "qwen-plus", "display_name": "Qwen Plus"}},
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("create mock provider: %d %s", rr.Code, rr.Body.String())
	}
	rr = doJSON(t, h, http.MethodPost, "/api/v1/models/providers/mock-cn/fetch-models", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("fetch-models: %d %s", rr.Code, rr.Body.String())
	}
	var fm fetchModelsResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &fm); err != nil || !fm.OK || fm.Fetched != 2 || len(fm.Models) != 3 {
		t.Fatalf("unexpected fetch-models response: %+v (err=%v)", fm, err)
	}

	// Offline probe is healthy in 0ms
	rr = doJSON(t, h, http.MethodPost, "/api/v1/models/providers/offline-heuristic/probe", nil)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"healthy"`) {
		t.Fatalf("offline probe: %d %s", rr.Code, rr.Body.String())
	}

	// Create provider with secret -> response must mask key
	rr = doJSON(t, h, http.MethodPost, "/api/v1/models/providers", map[string]any{
		"id":         "openai-test",
		"preset_id":  "openai",
		"name":       "OpenAI Test",
		"protocol":   "openai-compatible",
		"base_url":   "https://api.openai.com/v1",
		"api_key":    "sk-supersecret123456",
		"enabled":    true,
		"timeout_ms": 2000,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("create provider: %d %s", rr.Code, rr.Body.String())
	}
	if strings.Contains(rr.Body.String(), "supersecret") || !strings.Contains(rr.Body.String(), "••••3456") {
		t.Fatalf("api key was not masked: %s", rr.Body.String())
	}

	// Built-in offline provider cannot be deleted
	rr = doJSON(t, h, http.MethodDelete, "/api/v1/models/providers/offline-heuristic", nil)
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 deleting offline provider, got %d", rr.Code)
	}
}

func TestAgentStudioHarnessDryRunAndReset(t *testing.T) {
	h := newTestStudioServer(t)

	// Block destructive command
	rr := doJSON(t, h, http.MethodPost, "/api/v1/harness/dry-run", map[string]any{
		"tool_name":              "bash",
		"command_or_args":        "rm -rf /var/log",
		"consecutive_calls":      1,
		"estimated_input_tokens": 110000,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("dry-run: %d %s", rr.Code, rr.Body.String())
	}
	var tr store.HarnessTrace
	if err := json.Unmarshal(rr.Body.Bytes(), &tr); err != nil {
		t.Fatalf("decode trace: %v", err)
	}
	if tr.Outcome != "blocked" || tr.BlockedByRule != "TG-001" || !tr.Compacted {
		t.Fatalf("unexpected trace: %+v", tr)
	}

	// Loop breaker
	rr = doJSON(t, h, http.MethodPost, "/api/v1/harness/dry-run", map[string]any{
		"tool_name":              "search",
		"command_or_args":        "logs",
		"consecutive_calls":      45,
		"estimated_input_tokens": 1000,
	})
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"loop_broken"`) {
		t.Fatalf("expected loop_broken: %s", rr.Body.String())
	}

	// Traces persisted
	rr = doJSON(t, h, http.MethodGet, "/api/v1/harness/traces?limit=5", nil)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), tr.TraceID) {
		t.Fatalf("expected persisted trace in list: %s", rr.Body.String())
	}

	// Guard reset restores 8 rules
	rr = doJSON(t, h, http.MethodPost, "/api/v1/harness/guard/reset", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("guard reset: %d %s", rr.Code, rr.Body.String())
	}
}
