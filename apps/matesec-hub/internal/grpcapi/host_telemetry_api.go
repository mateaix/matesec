package grpcapi

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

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
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "hostname": hostname})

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
