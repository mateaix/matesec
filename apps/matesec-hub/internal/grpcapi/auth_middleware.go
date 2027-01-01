package grpcapi

import (
	"crypto/subtle"
	"net/http"
	"strings"
)

func isProtectedAdminRoute(method, path string) bool {
	// Never gate health/readiness probes or static Web UI.
	if !strings.HasPrefix(path, "/api/v1/") {
		return false
	}
	// Edge agent enrollment/heartbeat/event ingest are governed by Join Tokens / fleet transport.
	if path == "/api/v1/agents/register" || path == "/api/v1/agents/heartbeat" || path == "/api/v1/events" {
		return false
	}
	if strings.HasPrefix(path, "/api/v1/policies/") && path != "/api/v1/policies/templates" {
		return true
	}
	if strings.HasPrefix(path, "/api/v1/tokens") ||
		strings.HasPrefix(path, "/api/v1/audit/") ||
		strings.HasPrefix(path, "/api/v1/control/") {
		return true
	}
	if strings.HasPrefix(path, "/api/v1/agents/") && (method == http.MethodPost || method == http.MethodDelete) {
		return true
	}
	if strings.HasPrefix(path, "/api/v1/harness/manager/") && method == http.MethodPost {
		return true
	}
	return false
}

func (h *HubServer) withAdminAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.mu.RLock()
		expected := h.adminToken
		h.mu.RUnlock()

		if expected == "" || !isProtectedAdminRoute(r.Method, r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}

		provided := strings.TrimSpace(r.Header.Get("X-MateSec-Token"))
		if provided == "" {
			auth := strings.TrimSpace(r.Header.Get("Authorization"))
			if len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
				provided = strings.TrimSpace(auth[7:])
			}
		}

		if subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="matesec-hub"`)
			writeJSON(w, http.StatusUnauthorized, map[string]any{
				"error": "unauthorized: valid --admin-token / MATESEC_ADMIN_TOKEN required",
			})
			return
		}
		next.ServeHTTP(w, r)
	})
}

// SetAdminToken enables opt-in constant-time Bearer/X-MateSec-Token auth on admin endpoints.
func (h *HubServer) SetAdminToken(token string) {
	h.mu.Lock()
	h.adminToken = strings.TrimSpace(token)
	h.mu.Unlock()
}
