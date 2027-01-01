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

	// 1. Agent telemetry POST must succeed without admin token.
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
