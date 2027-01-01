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

func newTestHubForHost(t *testing.T) *HubServer {
	t.Helper()
	tmp := t.TempDir()
	st, err := store.Open(filepath.Join(tmp, "hub.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	comp, err := compiler.NewCompiler("")
	if err != nil {
		t.Fatalf("compiler: %v", err)
	}
	compiled, err := comp.CompileAndPack("../../../../bundles/default")
	if err != nil {
		t.Fatalf("compile bundle: %v", err)
	}
	emitter, err := siem.NewEmitter(filepath.Join(tmp, "ocsf.jsonl"))
	if err != nil {
		t.Fatalf("emitter: %v", err)
	}
	t.Cleanup(func() { _ = emitter.Close() })
	return NewHubServer("hub-test", st, comp, emitter, compiled)
}

func TestHostTelemetryIngestAndEventsClear(t *testing.T) {
	hub := newTestHubForHost(t)
	hub.SetAdminToken("secret-token")
	handler := hub.HTTPHandler()

	// 1. Agent telemetry POST must succeed without admin token (when require-agent-auth is false).
	body := `{"hostname":"mbp-test.local","os":"macos","arch":"aarch64","firewall_enabled":false,"listeners":[{"process":"taiyi-des","pid":"123","bind_addr":"*","port":27425,"exposure":"wildcard","protected":false,"system_daemon":false,"risk":"high","note":"Exposed"}]}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/host/telemetry", bytes.NewBufferString(body))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST telemetry status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 2. GET telemetry returns online=true.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/host/telemetry", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET telemetry status=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Hosts []map[string]any `json:"hosts"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(resp.Hosts) != 1 || resp.Hosts[0]["hostname"] != "mbp-test.local" || resp.Hosts[0]["online"] != true {
		t.Fatalf("unexpected hosts: %+v", resp.Hosts)
	}

	// 3. Seed noise + real events and verify /api/v1/events/clear requires admin token.
	_ = hub.store.InsertEvent("ev-noise", "watch-1", 1000, 4, "warn", json.RawMessage(`{"finding_info":{"title":"HostWatch: WATCH_NEW_SIDEDOOR_53664"}}`))
	_ = hub.store.InsertEvent("ev-real", "watch-1", 2000, 5, "warn", json.RawMessage(`{"finding_info":{"title":"HostWatch: WATCH_PERSISTENCE_CHANGED"}}`))

	req = httptest.NewRequest(http.MethodPost, "/api/v1/events/clear", bytes.NewBufferString(`{"scope":"noise"}`))
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without admin token, got %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/api/v1/events/clear", bytes.NewBufferString(`{"scope":"noise"}`))
	req.Header.Set("Authorization", "Bearer secret-token")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("clear noise status=%d body=%s", rec.Code, rec.Body.String())
	}
	remaining, err := hub.store.RecentEvents(10)
	if err != nil || len(remaining) != 1 {
		t.Fatalf("expected 1 remaining event, got %d err=%v", len(remaining), err)
	}
}

func TestRequireAgentAuthAndHostActiveResponse(t *testing.T) {
	hub := newTestHubForHost(t)
	hub.SetAdminToken("adm-123")
	hub.SetRequireAgentAuth(true)
	handler := hub.HTTPHandler()

	// 1. Unauthenticated telemetry rejected when require-agent-auth is true.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/host/telemetry", bytes.NewBufferString(`{"hostname":"node-1"}`))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without agent secret, got %d", rec.Code)
	}

	// 2. Register agent and capture per-node agent_secret.
	regBody := `{"agent":{"agent_id":"agent-node-1","hostname":"node-1","os":"darwin","arch":"arm64"}}`
	req = httptest.NewRequest(http.MethodPost, "/api/v1/agents/register", bytes.NewBufferString(regBody))
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("register status=%d body=%s", rec.Code, rec.Body.String())
	}
	var regResp RegisterResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &regResp); err != nil {
		t.Fatalf("decode reg: %v", err)
	}
	if regResp.AgentSecret == "" {
		t.Fatalf("expected non-empty agent_secret")
	}

	// 3. Authenticated telemetry succeeds.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/host/telemetry", bytes.NewBufferString(`{"hostname":"node-1","agent_id":"agent-node-1"}`))
	req.Header.Set("X-MateSec-Agent-Id", "agent-node-1")
	req.Header.Set("X-MateSec-Agent-Key", regResp.AgentSecret)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("authed telemetry status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 4. Protected kill refused (`pid=1` and `launchd`).
	req = httptest.NewRequest(http.MethodPost, "/api/v1/host/actions/kill", bytes.NewBufferString(`{"hostname":"node-1","pid":1,"process":"launchd"}`))
	req.Header.Set("Authorization", "Bearer adm-123")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for pid=1, got %d body=%s", rec.Code, rec.Body.String())
	}

	// 5. Probe action queued -> agent polls -> posts audit-result & action-result.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/host/actions/probe", bytes.NewBufferString(`{"hostname":"node-1"}`))
	req.Header.Set("Authorization", "Bearer adm-123")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("probe enqueue status=%d body=%s", rec.Code, rec.Body.String())
	}
	var probeResp struct {
		Action store.HostActionRecord `json:"action"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &probeResp)

	// Polling plane=proxy MUST NOT drain COMMAND_TYPE_HOST_AUDIT_PROBE.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/control/commands?agent_id=agent-node-1&plane=proxy", nil)
	req.Header.Set("X-MateSec-Agent-Id", "agent-node-1")
	req.Header.Set("X-MateSec-Agent-Key", regResp.AgentSecret)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	var proxyPoll PollCommandsResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &proxyPoll)
	if len(proxyPoll.Commands) != 0 {
		t.Fatalf("expected proxy plane poll to leave host commands untouched, got %+v", proxyPoll.Commands)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/control/commands?agent_id=agent-node-1&plane=host", nil)
	req.Header.Set("X-MateSec-Agent-Id", "agent-node-1")
	req.Header.Set("X-MateSec-Agent-Key", regResp.AgentSecret)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("poll commands status=%d body=%s", rec.Code, rec.Body.String())
	}
	var pollResp PollCommandsResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &pollResp)
	if len(pollResp.Commands) != 1 || pollResp.Commands[0].Type != "COMMAND_TYPE_HOST_AUDIT_PROBE" {
		t.Fatalf("unexpected commands: %+v", pollResp.Commands)
	}

	// Agent posts audit-result & action-result.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/host/audit-result", bytes.NewBufferString(`{"hostname":"node-1","score":72,"findings":[]}`))
	req.Header.Set("X-MateSec-Agent-Id", "agent-node-1")
	req.Header.Set("X-MateSec-Agent-Key", regResp.AgentSecret)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("audit-result status=%d body=%s", rec.Code, rec.Body.String())
	}
	resBody, _ := json.Marshal(map[string]any{"action_id": probeResp.Action.ID, "ok": true, "message": "score=72"})
	req = httptest.NewRequest(http.MethodPost, "/api/v1/host/action-result", bytes.NewBuffer(resBody))
	req.Header.Set("X-MateSec-Agent-Id", "agent-node-1")
	req.Header.Set("X-MateSec-Agent-Key", regResp.AgentSecret)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("action-result status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Verify audit report GET & action status ok.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/host/audit?hostname=node-1", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if !bytes.Contains(rec.Body.Bytes(), []byte(`"score":72`)) {
		t.Fatalf("expected score 72 in audit GET, got %s", rec.Body.String())
	}

	// 6. Allowlist add -> list -> delete.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/host/allowlist", bytes.NewBufferString(`{"hostname":"node-1","kind":"process","value":"wpsclouds","note":"office"}`))
	req.Header.Set("Authorization", "Bearer adm-123")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("allowlist add status=%d body=%s", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest(http.MethodGet, "/api/v1/host/allowlist?hostname=node-1", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if !bytes.Contains(rec.Body.Bytes(), []byte(`"wpsclouds"`)) {
		t.Fatalf("expected wpsclouds in allowlist, got %s", rec.Body.String())
	}
}
