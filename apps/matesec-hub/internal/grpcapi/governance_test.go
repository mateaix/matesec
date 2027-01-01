package grpcapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/matesec/matesec-hub/internal/compiler"
	"github.com/matesec/matesec-hub/internal/siem"
	"github.com/matesec/matesec-hub/internal/store"
)

func newTestGovernanceHub(t *testing.T) (*HubServer, http.Handler, func()) {
	t.Helper()
	dir := t.TempDir()
	bundleDir := filepath.Join("..", "..", "..", "..", "bundles", "default")
	comp, err := compiler.NewCompiler("")
	if err != nil {
		t.Fatalf("compiler: %v", err)
	}
	compiled, err := comp.CompileAndPack(bundleDir)
	if err != nil {
		t.Fatalf("compile default bundle: %v", err)
	}
	st, err := store.Open(filepath.Join(dir, "hub.db"))
	if err != nil {
		t.Fatalf("store open: %v", err)
	}
	em, err := siem.NewEmitter(filepath.Join(dir, "ocsf.jsonl"))
	if err != nil {
		_ = st.Close()
		t.Fatalf("siem: %v", err)
	}
	hub := NewHubServer("hub-test", st, comp, em, compiled)
	hub.SetBundleDir(bundleDir)
	return hub, hub.HTTPHandler(), func() {
		_ = em.Close()
		_ = st.Close()
	}
}

func doJSONReq(t *testing.T, handler http.Handler, method, path string, body any) *httptest.ResponseRecorder {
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

func TestGovernancePolicyDryRunPublishTokensAudit(t *testing.T) {
	hub, handler, cleanup := newTestGovernanceHub(t)
	defer cleanup()

	// 1. Seeded rules listed.
	rr := doJSONReq(t, handler, http.MethodGet, "/api/v1/policies/rules", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("list rules HTTP %d: %s", rr.Code, rr.Body.String())
	}
	var listResp struct {
		Rules []store.PolicyRuleRecord `json:"rules"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode rules: %v", err)
	}
	if len(listResp.Rules) < 5 {
		t.Fatalf("expected seeded default rules, got %d", len(listResp.Rules))
	}

	// 2. CEL dry-run: valid match and syntax error.
	rr = doJSONReq(t, handler, http.MethodPost, "/api/v1/policies/dryrun", map[string]any{
		"rule": map[string]any{
			"id":     "TEST_R1",
			"expr":   `mcp_tool == "exec_sql" && req_rate_rpm > 5`,
			"action": "block",
		},
		"sample": map[string]any{
			"mcp_tool":     "exec_sql",
			"req_rate_rpm": 9,
		},
	})
	var dryOK struct {
		OK      bool `json:"ok"`
		Matched bool `json:"matched"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &dryOK)
	if !dryOK.OK || !dryOK.Matched {
		t.Fatalf("expected dryrun ok+matched, got %s", rr.Body.String())
	}

	rr = doJSONReq(t, handler, http.MethodPost, "/api/v1/policies/dryrun", map[string]any{
		"rule": map[string]any{
			"id":   "BAD_CEL",
			"expr": `unknown_var === 123`,
		},
	})
	var dryErr struct {
		OK bool `json:"ok"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &dryErr)
	if dryErr.OK {
		t.Fatalf("expected invalid CEL to fail dryrun, got %s", rr.Body.String())
	}

	// 3. Save custom rule & publish new signed bundle (ETag changes).
	initialETag := hub.ActiveBundle().ETag
	rr = doJSONReq(t, handler, http.MethodPost, "/api/v1/policies/rules", map[string]any{
		"id":              "P900_CUSTOM_BLOCK",
		"name":            "Block dangerous admin path",
		"priority":        90,
		"expr":            `req_path.contains("/internal-admin")`,
		"action":          "block",
		"isolate_session": true,
		"severity":        5,
		"enabled":         true,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("save rule HTTP %d: %s", rr.Code, rr.Body.String())
	}

	rr = doJSONReq(t, handler, http.MethodPost, "/api/v1/policies/publish", map[string]any{})
	if rr.Code != http.StatusOK {
		t.Fatalf("publish HTTP %d: %s", rr.Code, rr.Body.String())
	}
	var pubResp struct {
		OK      bool   `json:"ok"`
		ETag    string `json:"etag"`
		Version string `json:"version"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &pubResp)
	if !pubResp.OK || pubResp.ETag == initialETag || pubResp.Version != "1.0.1" {
		t.Fatalf("unexpected publish response: %+v (initial=%s)", pubResp, initialETag)
	}

	// Delete custom rule.
	rr = doJSONReq(t, handler, http.MethodDelete, "/api/v1/policies/rules/P900_CUSTOM_BLOCK", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("delete rule HTTP %d: %s", rr.Code, rr.Body.String())
	}

	// 4. Join token create -> valid register -> revoke -> denied register.
	rr = doJSONReq(t, handler, http.MethodPost, "/api/v1/tokens", map[string]any{
		"label":     "office-edge",
		"role":      "edge-agent",
		"ttl_hours": 24,
		"max_uses":  2,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("create token HTTP %d: %s", rr.Code, rr.Body.String())
	}
	var tokResp struct {
		Token struct {
			TokenID string `json:"token_id"`
		} `json:"token"`
		PlainToken string `json:"plain_token"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &tokResp)
	if !strings.HasPrefix(tokResp.PlainToken, "mst_") {
		t.Fatalf("expected mst_ prefix token, got %q", tokResp.PlainToken)
	}

	rr = doJSONReq(t, handler, http.MethodPost, "/api/v1/agents/register", map[string]any{
		"agent":      map[string]any{"agent_id": "edge-01", "hostname": "edge-01.local"},
		"join_token": tokResp.PlainToken,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("register with valid token HTTP %d: %s", rr.Code, rr.Body.String())
	}

	// Per-node command.
	rr = doJSONReq(t, handler, http.MethodPost, "/api/v1/agents/edge-01/command", map[string]any{
		"type": "RELOAD_BUNDLE",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("agent command HTTP %d: %s", rr.Code, rr.Body.String())
	}

	rr = doJSONReq(t, handler, http.MethodPost, "/api/v1/agents/edge-01/command", map[string]any{
		"type": "SET_MODE",
		"mode": "monitor",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("agent SET_MODE monitor HTTP %d: %s", rr.Code, rr.Body.String())
	}
	rr = doJSONReq(t, handler, http.MethodPost, "/api/v1/agents/edge-01/command", map[string]any{
		"type": "SET_MODE",
		"mode": "bogus",
	})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid SET_MODE, got %d", rr.Code)
	}

	// Revoke token -> subsequent register returns 403.
	rr = doJSONReq(t, handler, http.MethodDelete, "/api/v1/tokens/"+tokResp.Token.TokenID, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("revoke token HTTP %d: %s", rr.Code, rr.Body.String())
	}
	rr = doJSONReq(t, handler, http.MethodPost, "/api/v1/agents/register", map[string]any{
		"agent":      map[string]any{"agent_id": "edge-02", "hostname": "edge-02.local"},
		"join_token": tokResp.PlainToken,
	})
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for revoked token, got %d: %s", rr.Code, rr.Body.String())
	}

	// Delete agent.
	rr = doJSONReq(t, handler, http.MethodDelete, "/api/v1/agents/edge-01", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("delete agent HTTP %d: %s", rr.Code, rr.Body.String())
	}

	// 5. Admin audit logs and compliance export.
	rr = doJSONReq(t, handler, http.MethodGet, "/api/v1/audit/logs?limit=20", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("audit logs HTTP %d: %s", rr.Code, rr.Body.String())
	}
	var auditResp struct {
		Logs []store.AdminAuditLogRecord `json:"logs"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &auditResp)
	if len(auditResp.Logs) < 6 {
		t.Fatalf("expected at least 6 audit entries, got %d", len(auditResp.Logs))
	}

	rr = doJSONReq(t, handler, http.MethodGet, "/api/v1/audit/export", nil)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Header().Get("Content-Disposition"), "attachment;") {
		t.Fatalf("audit export unexpected status=%d disp=%q", rr.Code, rr.Header().Get("Content-Disposition"))
	}

	// 6. Allowlist CRUD + validation + bundle publish integration.
	rr = doJSONReq(t, handler, http.MethodPost, "/api/v1/policies/allowlist", map[string]any{
		"kind":  "ip",
		"value": "not-an-ip",
	})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid IP allowlist, got %d", rr.Code)
	}
	rr = doJSONReq(t, handler, http.MethodPost, "/api/v1/policies/allowlist", map[string]any{
		"kind":  "ip",
		"value": "10.99.0.0/16",
		"note":  "corp VPN",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("add CIDR allowlist HTTP %d: %s", rr.Code, rr.Body.String())
	}
	var alResp struct {
		OK    bool                       `json:"ok"`
		Entry store.AllowlistEntryRecord `json:"entry"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &alResp)
	if !alResp.OK || alResp.Entry.ID == "" {
		t.Fatalf("unexpected allowlist add response: %s", rr.Body.String())
	}
	rr = doJSONReq(t, handler, http.MethodPost, "/api/v1/policies/allowlist", map[string]any{
		"kind":  "path_prefix",
		"value": "/healthz",
		"note":  "k8s probe",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("add path allowlist HTTP %d: %s", rr.Code, rr.Body.String())
	}
	rr = doJSONReq(t, handler, http.MethodGet, "/api/v1/policies/allowlist", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("list allowlist HTTP %d: %s", rr.Code, rr.Body.String())
	}
	var alList struct {
		Entries []store.AllowlistEntryRecord `json:"entries"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &alList)
	if len(alList.Entries) != 2 {
		t.Fatalf("expected 2 allowlist entries, got %d", len(alList.Entries))
	}
	rr = doJSONReq(t, handler, http.MethodPost, "/api/v1/policies/publish", map[string]any{"version": "1.0.2"})
	if rr.Code != http.StatusOK {
		t.Fatalf("publish with allowlist HTTP %d: %s", rr.Code, rr.Body.String())
	}
	rr = doJSONReq(t, handler, http.MethodDelete, "/api/v1/policies/allowlist/"+alResp.Entry.ID, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("delete allowlist HTTP %d: %s", rr.Code, rr.Body.String())
	}

	// 7. Bundle archive download & 1-click rollback.
	dlReq := httptest.NewRequest(http.MethodGet, "/api/v1/bundles/download?etag="+url.QueryEscape(initialETag), nil)
	dlRec := httptest.NewRecorder()
	handler.ServeHTTP(dlRec, dlReq)
	if dlRec.Code != http.StatusOK || dlRec.Body.Len() < 32 {
		t.Fatalf("download initial bundle HTTP %d len=%d: %s", dlRec.Code, dlRec.Body.Len(), dlRec.Body.String())
	}
	if ct := dlRec.Header().Get("Content-Type"); ct != "application/zstd" {
		t.Fatalf("expected application/zstd content type, got %q", ct)
	}
	rr = doJSONReq(t, handler, http.MethodPost, "/api/v1/bundles/rollback", map[string]any{
		"etag": initialETag,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("rollback HTTP %d: %s", rr.Code, rr.Body.String())
	}
	if hub.ActiveBundle().ETag != initialETag {
		t.Fatalf("expected active ETag restored to %s, got %s", initialETag, hub.ActiveBundle().ETag)
	}

	// 8. Alert webhook config CRUD & validation.
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()
	rr = doJSONReq(t, handler, http.MethodPut, "/api/v1/alerts/webhook", map[string]any{
		"url":           "ftp://bad",
		"enabled":       true,
		"min_severity":  4,
		"cooldown_secs": 30,
	})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid webhook scheme, got %d", rr.Code)
	}
	rr = doJSONReq(t, handler, http.MethodPut, "/api/v1/alerts/webhook", map[string]any{
		"url":           whSrv.URL,
		"enabled":       true,
		"min_severity":  4,
		"cooldown_secs": 30,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("save webhook HTTP %d: %s", rr.Code, rr.Body.String())
	}
	rr = doJSONReq(t, handler, http.MethodPost, "/api/v1/alerts/webhook/test", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("test webhook HTTP %d: %s", rr.Code, rr.Body.String())
	}
	rr = doJSONReq(t, handler, http.MethodGet, "/api/v1/alerts/webhook", nil)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), whSrv.URL) {
		t.Fatalf("get webhook unexpected: %d %s", rr.Code, rr.Body.String())
	}
}
