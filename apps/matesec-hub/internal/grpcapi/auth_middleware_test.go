package grpcapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAdminTokenAuthMiddleware(t *testing.T) {
	hub, handler, cleanup := newTestGovernanceHub(t)
	defer cleanup()

	// Default (unset): zero-friction local mode allows admin endpoints.
	rr := doJSONReq(t, handler, http.MethodGet, "/api/v1/tokens", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 without admin token configured, got %d", rr.Code)
	}

	rrStatus := doJSONReq(t, handler, http.MethodGet, "/api/v1/auth/status", nil)
	if rrStatus.Code != http.StatusOK {
		t.Fatalf("expected 200 for /api/v1/auth/status, got %d", rrStatus.Code)
	}
	var st struct {
		AuthRequired  bool `json:"auth_required"`
		Authenticated bool `json:"authenticated"`
	}
	if err := json.Unmarshal(rrStatus.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode auth status: %v", err)
	}
	if st.AuthRequired || !st.Authenticated {
		t.Fatalf("expected auth_required=false authenticated=true, got %+v", st)
	}

	// Enable token.
	hub.SetAdminToken("super-secret-admin-key")

	// Health probe stays public.
	rr = doJSONReq(t, handler, http.MethodGet, "/healthz", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected /healthz public 200, got %d", rr.Code)
	}

	// Auth status probe stays public and reports unauthenticated without token.
	rrStatus = doJSONReq(t, handler, http.MethodGet, "/api/v1/auth/status", nil)
	if rrStatus.Code != http.StatusOK {
		t.Fatalf("expected /api/v1/auth/status public 200, got %d", rrStatus.Code)
	}
	if err := json.Unmarshal(rrStatus.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode auth status: %v", err)
	}
	if !st.AuthRequired || st.Authenticated {
		t.Fatalf("expected auth_required=true authenticated=false, got %+v", st)
	}

	// Auth status reports authenticated with valid Bearer token.
	reqSt := httptest.NewRequest(http.MethodGet, "/api/v1/auth/status", nil)
	reqSt.Header.Set("Authorization", "Bearer super-secret-admin-key")
	recSt := httptest.NewRecorder()
	handler.ServeHTTP(recSt, reqSt)
	if err := json.Unmarshal(recSt.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode auth status: %v", err)
	}
	if !st.AuthRequired || !st.Authenticated {
		t.Fatalf("expected auth_required=true authenticated=true, got %+v", st)
	}

	// Admin endpoint rejected without token.
	rr = doJSONReq(t, handler, http.MethodGet, "/api/v1/tokens", nil)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rr.Code)
	}

	// Accepted via Authorization: Bearer.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/tokens", nil)
	req.Header.Set("Authorization", "Bearer super-secret-admin-key")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with Bearer token, got %d", rec.Code)
	}

	// Accepted via X-MateSec-Token.
	req2 := httptest.NewRequest(http.MethodGet, "/api/v1/audit/logs", nil)
	req2.Header.Set("X-MateSec-Token", "super-secret-admin-key")
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 with X-MateSec-Token, got %d", rec2.Code)
	}
}
