package grpcapi

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestPolicyTemplatesListAndInstall(t *testing.T) {
	_, handler, cleanup := newTestGovernanceHub(t)
	defer cleanup()

	rr := doJSONReq(t, handler, http.MethodGet, "/api/v1/policies/templates", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("templates list HTTP %d: %s", rr.Code, rr.Body.String())
	}
	var resp struct {
		Templates []PolicyTemplate `json:"templates"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode templates: %v", err)
	}
	if len(resp.Templates) != 6 {
		t.Fatalf("expected 6 templates, got %d", len(resp.Templates))
	}

	// Ensure EVERY built-in template compiles cleanly and installs via endpoint.
	for _, tpl := range resp.Templates {
		ins := doJSONReq(t, handler, http.MethodPost, "/api/v1/policies/templates/"+tpl.ID+"/install", nil)
		if ins.Code != http.StatusOK {
			t.Fatalf("install template %s HTTP %d: %s", tpl.ID, ins.Code, ins.Body.String())
		}
	}

	nf := doJSONReq(t, handler, http.MethodPost, "/api/v1/policies/templates/NO_SUCH/install", nil)
	if nf.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown template, got %d", nf.Code)
	}
}
