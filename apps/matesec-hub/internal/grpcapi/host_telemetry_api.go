package grpcapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/matesec/matesec-hub/internal/store"
)

func isProtectedSystemProcess(name string) bool {
	p := strings.ToLower(strings.TrimSpace(name))
	switch p {
	case "launchd", "windowserver", "loginwindow", "kernel_task", "sshd", "systemd", "init", "matesec-cli", "matesec-hub", "rapportd", "controlce":
		return true
	default:
		return false
	}
}

func (h *HubServer) resolveAgentForHost(hostname string) string {
	hostname = strings.TrimSpace(hostname)
	h.mu.RLock()
	aid := h.hostAgents[hostname]
	h.mu.RUnlock()
	if aid != "" {
		return aid
	}
	if hostname == "" {
		return "*"
	}
	return "watch-" + hostname
}

func (h *HubServer) registerHostTelemetryRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/v1/host/telemetry", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			var payload map[string]any
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&payload); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			hostname, _ := payload["hostname"].(string)
			hostname = strings.TrimSpace(hostname)
			if hostname == "" {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "hostname is required"})
				return
			}
			agentID, _ := payload["agent_id"].(string)
			agentID = strings.TrimSpace(agentID)
			if agentID == "" {
				agentID = strings.TrimSpace(r.Header.Get("X-MateSec-Agent-Id"))
			}
			if agentID == "" {
				agentID = "watch-" + hostname
			}
			payload["agent_id"] = agentID
			now := time.Now().UnixMilli()
			payload["received_at_ms"] = now
			raw, err := json.Marshal(payload)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			if err := h.store.UpsertHostTelemetry(hostname, now, raw); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			h.mu.Lock()
			h.hostAgents[hostname] = agentID
			h.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "hostname": hostname, "agent_id": agentID})

		case http.MethodGet:
			rows, err := h.store.ListHostTelemetry()
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			now := time.Now().UnixMilli()
			hosts := make([]map[string]any, 0, len(rows))
			for _, raw := range rows {
				var item map[string]any
				if err := json.Unmarshal(raw, &item); err != nil {
					continue
				}
				var receivedMs int64
				if v, ok := item["received_at_ms"].(float64); ok {
					receivedMs = int64(v)
				} else if v, ok := item["updated_at_ms"].(float64); ok {
					receivedMs = int64(v)
				}
				ageMs := now - receivedMs
				if ageMs < 0 {
					ageMs = 0
				}
				item["online"] = ageMs < 15000
				item["age_secs"] = ageMs / 1000
				hosts = append(hosts, item)
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"hosts":          hosts,
				"server_time_ms": now,
			})

		default:
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		}
	})

	// Host trusted baseline allowlist CRUD
	mux.HandleFunc("/api/v1/host/allowlist", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			hostname := strings.TrimSpace(r.URL.Query().Get("hostname"))
			entries, err := h.store.ListHostAllowlist(hostname)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"entries": entries})

		case http.MethodPost:
			var req struct {
				Hostname string `json:"hostname"`
				Kind     string `json:"kind"`
				Value    string `json:"value"`
				Note     string `json:"note"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			req.Kind = strings.TrimSpace(req.Kind)
			req.Value = strings.TrimSpace(req.Value)
			req.Hostname = strings.TrimSpace(req.Hostname)
			if req.Hostname == "" {
				req.Hostname = "*"
			}
			if req.Kind != "process" && req.Kind != "port" && req.Kind != "process_port" {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "kind must be process, port, or process_port"})
				return
			}
			if req.Value == "" {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "value is required"})
				return
			}
			rec, err := h.store.AddHostAllowlist(store.HostAllowlistRecord{
				Hostname: req.Hostname,
				Kind:     req.Kind,
				Value:    req.Value,
				Note:     strings.TrimSpace(req.Note),
			})
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			h.store.RecordAdminAudit("console", "host.allowlist.add", rec.Hostname, "ok", fmt.Sprintf("%s=%s", rec.Kind, rec.Value))
			targetAgent := "*"
			if rec.Hostname != "*" {
				targetAgent = h.resolveAgentForHost(rec.Hostname)
			}
			h.enqueueCommand(targetAgent, "COMMAND_TYPE_HOST_ALLOWLIST_SYNC", map[string]any{
				"hostname": rec.Hostname,
			})
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "entry": rec})

		default:
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		}
	})

	mux.HandleFunc("/api/v1/host/allowlist/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		id := strings.TrimPrefix(r.URL.Path, "/api/v1/host/allowlist/")
		id = strings.TrimSpace(id)
		if id == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "allowlist id required"})
			return
		}
		if err := h.store.DeleteHostAllowlist(id); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		h.store.RecordAdminAudit("console", "host.allowlist.delete", id, "ok", "removed host allowlist entry")
		h.enqueueCommand("*", "COMMAND_TYPE_HOST_ALLOWLIST_SYNC", map[string]any{})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	// Remote active probe trigger
	mux.HandleFunc("/api/v1/host/actions/probe", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			Hostname string `json:"hostname"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		req.Hostname = strings.TrimSpace(req.Hostname)
		if req.Hostname == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "hostname is required"})
			return
		}
		agentID := h.resolveAgentForHost(req.Hostname)
		act, err := h.store.CreateHostAction(store.HostActionRecord{
			Hostname:   req.Hostname,
			AgentID:    agentID,
			ActionType: "HOST_AUDIT_PROBE",
			Target:     req.Hostname,
			Status:     "queued",
			Message:    "queued remote active probe",
			Actor:      "console",
		})
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		h.enqueueCommand(agentID, "COMMAND_TYPE_HOST_AUDIT_PROBE", map[string]any{
			"action_id": act.ID,
			"hostname":  req.Hostname,
		})
		h.store.RecordAdminAudit("console", "host.action.probe", req.Hostname, "ok", act.ID)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "action": act})
	})

	// Safe audited remote PID termination
	mux.HandleFunc("/api/v1/host/actions/kill", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			Hostname string `json:"hostname"`
			PID      int    `json:"pid"`
			Process  string `json:"process"`
			Reason   string `json:"reason"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		req.Hostname = strings.TrimSpace(req.Hostname)
		req.Process = strings.TrimSpace(req.Process)
		if req.Hostname == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "hostname is required"})
			return
		}
		if req.PID <= 1 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "refusing to terminate pid <= 1"})
			return
		}
		if isProtectedSystemProcess(req.Process) {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error": fmt.Sprintf("refusing to terminate protected system/self process %q", req.Process),
			})
			return
		}
		agentID := h.resolveAgentForHost(req.Hostname)
		target := fmt.Sprintf("%s (pid=%d)", req.Process, req.PID)
		act, err := h.store.CreateHostAction(store.HostActionRecord{
			Hostname:   req.Hostname,
			AgentID:    agentID,
			ActionType: "HOST_KILL_PID",
			Target:     target,
			Status:     "queued",
			Message:    strings.TrimSpace(req.Reason),
			Actor:      "console",
		})
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		h.enqueueCommand(agentID, "COMMAND_TYPE_HOST_KILL_PID", map[string]any{
			"action_id": act.ID,
			"pid":       req.PID,
			"process":   req.Process,
		})
		h.store.RecordAdminAudit("console", "host.action.kill", req.Hostname, "ok", target)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "action": act})
	})

	mux.HandleFunc("/api/v1/host/actions", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		hostname := strings.TrimSpace(r.URL.Query().Get("hostname"))
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		actions, err := h.store.ListHostActions(hostname, limit)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"actions": actions})
	})

	mux.HandleFunc("/api/v1/host/action-result", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			ActionID string `json:"action_id"`
			OK       bool   `json:"ok"`
			Message  string `json:"message"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		status := "ok"
		if !req.OK {
			status = "failed"
		}
		if err := h.store.CompleteHostAction(strings.TrimSpace(req.ActionID), status, req.Message); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("/api/v1/host/audit-result", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		var payload map[string]any
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&payload); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		hostname, _ := payload["hostname"].(string)
		hostname = strings.TrimSpace(hostname)
		if hostname == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "hostname is required"})
			return
		}
		score := 0
		if v, ok := payload["score"].(float64); ok {
			score = int(v)
		}
		now := time.Now().UnixMilli()
		payload["received_at_ms"] = now
		raw, _ := json.Marshal(payload)
		if err := h.store.UpsertHostAuditReport(hostname, score, now, raw); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "hostname": hostname, "score": score})
	})

	mux.HandleFunc("/api/v1/host/audit", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		hostname := strings.TrimSpace(r.URL.Query().Get("hostname"))
		raw, err := h.store.GetHostAuditReport(hostname)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		if len(raw) == 0 {
			writeJSON(w, http.StatusOK, map[string]any{"report": nil})
			return
		}
		var report map[string]any
		_ = json.Unmarshal(raw, &report)
		writeJSON(w, http.StatusOK, map[string]any{"report": report})
	})

	mux.HandleFunc("/api/v1/events/clear", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			Scope string `json:"scope"`
		}
		if r.Body != nil {
			_ = json.NewDecoder(r.Body).Decode(&req)
		}
		scope := strings.TrimSpace(req.Scope)
		if scope == "" {
			scope = "noise"
		}
		if scope != "noise" && scope != "sim" && scope != "all" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "scope must be noise, sim, or all"})
			return
		}
		deleted, err := h.store.DeleteEventsByFilter(scope)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"scope":   scope,
			"deleted": deleted,
		})
	})
}
