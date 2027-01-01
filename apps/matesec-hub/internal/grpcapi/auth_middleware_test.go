package grpcapi

import (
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

	// Enable token.
	hub.SetAdminToken("super-secret-admin-key")

	// Health probe stays public.
	rr = doJSONReq(t, handler, http.MethodGet, "/healthz", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected /healthz public 200, got %d", rr.Code)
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
