package grpcapi

import (
	"crypto/subtle"
	"net/http"
	"strings"
)

func isProtectedAdminRoute(method, path string) bool {
	// Never gate health/readiness probes, auth status probe, or static Web UI.
	if !strings.HasPrefix(path, "/api/v1/") {
		return false
	}
	if path == "/api/v1/auth/status" {
		return false
	}
	// Edge agent enrollment/heartbeat/event/telemetry ingest & command poll are governed by Join Tokens / Agent Credentials.
	if path == "/api/v1/agents/register" ||
		path == "/api/v1/agents/heartbeat" ||
		path == "/api/v1/events" ||
		(path == "/api/v1/control/commands" && method == http.MethodGet) ||
		(path == "/api/v1/host/telemetry" && method == http.MethodPost) ||
		(path == "/api/v1/host/action-result" && method == http.MethodPost) ||
		(path == "/api/v1/host/audit-result" && method == http.MethodPost) {
		return false
	}
	if strings.HasPrefix(path, "/api/v1/policies/") && path != "/api/v1/policies/templates" {
		return true
	}
	if strings.HasPrefix(path, "/api/v1/tokens") ||
		strings.HasPrefix(path, "/api/v1/audit/") ||
		strings.HasPrefix(path, "/api/v1/control/") ||
		strings.HasPrefix(path, "/api/v1/alerts/") ||
		strings.HasPrefix(path, "/api/v1/host/actions/") ||
		(strings.HasPrefix(path, "/api/v1/host/allowlist") && (method == http.MethodPost || method == http.MethodDelete)) ||
		path == "/api/v1/events/clear" ||
		path == "/api/v1/bundles/rollback" {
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

func extractAdminToken(r *http.Request) string {
	provided := strings.TrimSpace(r.Header.Get("X-MateSec-Token"))
	if provided == "" {
		auth := strings.TrimSpace(r.Header.Get("Authorization"))
		if len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
			provided = strings.TrimSpace(auth[7:])
		}
	}
	return provided
}

func (h *HubServer) registerAuthEndpoints(mux *http.ServeMux) {
	mux.HandleFunc("/api/v1/auth/status", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		h.mu.RLock()
		expected := h.adminToken
		h.mu.RUnlock()

		authRequired := expected != ""
		authenticated := !authRequired
		if authRequired {
			provided := extractAdminToken(r)
			authenticated = subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"auth_required": authRequired,
			"authenticated": authenticated,
		})
	})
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

		provided := extractAdminToken(r)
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

// SetRequireAgentAuth requires registered per-node credentials on agent telemetry/event/command endpoints.
func (h *HubServer) SetRequireAgentAuth(required bool) {
	h.mu.Lock()
	h.requireAgentAuth = required
	h.mu.Unlock()
}

func isAgentAuthRoute(method, path string) bool {
	return (path == "/api/v1/agents/heartbeat" && method == http.MethodPost) ||
		(path == "/api/v1/events" && method == http.MethodPost) ||
		(path == "/api/v1/host/telemetry" && method == http.MethodPost) ||
		(path == "/api/v1/host/action-result" && method == http.MethodPost) ||
		(path == "/api/v1/host/audit-result" && method == http.MethodPost) ||
		(path == "/api/v1/control/commands" && method == http.MethodGet)
}

func (h *HubServer) withAgentAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isAgentAuthRoute(r.Method, r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		h.mu.RLock()
		required := h.requireAgentAuth
		h.mu.RUnlock()

		agentID := strings.TrimSpace(r.Header.Get("X-MateSec-Agent-Id"))
		agentKey := strings.TrimSpace(r.Header.Get("X-MateSec-Agent-Key"))

		// Always reject an explicitly supplied but invalid agent secret.
		if agentKey != "" {
			if !h.store.VerifyAgentSecret(agentID, agentKey) {
				writeJSON(w, http.StatusUnauthorized, map[string]any{
					"error": "unauthorized: invalid X-MateSec-Agent-Id / X-MateSec-Agent-Key",
				})
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		if required {
			writeJSON(w, http.StatusUnauthorized, map[string]any{
				"error": "unauthorized: agent credentials required (--require-agent-auth)",
			})
			return
		}
		next.ServeHTTP(w, r)
	})
}
