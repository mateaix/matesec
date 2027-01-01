package grpcapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/matesec/matesec-hub/internal/harness"
	"github.com/matesec/matesec-hub/internal/store"
)

func (h *HubServer) resolveHealthyModelRoute() (string, bool, string) {
	pool, err := h.store.GetActiveModelPool()
	if err != nil {
		return store.OfflineProviderID + "/" + store.OfflineModelID, false, "offline default"
	}
	circuits, _ := h.store.ListProviderCircuits()
	now := time.Now().UnixMilli()

	isOpen := func(pid string) (bool, string) {
		for _, c := range circuits {
			if c.ProviderID == pid && c.State == "open" && (c.CooldownUntilMs == 0 || now < c.CooldownUntilMs) {
				return true, c.LastError
			}
		}
		return false, ""
	}

	if open, reason := isOpen(pool.Primary.ProviderID); !open {
		return pool.Primary.ProviderID + "/" + pool.Primary.ModelID, false, "primary healthy"
	} else {
		for _, fb := range pool.FallbackChain {
			if fbOpen, _ := isOpen(fb.ProviderID); !fbOpen {
				return fb.ProviderID + "/" + fb.ModelID, true, fmt.Sprintf("failover (%s)", reason)
			}
		}
		return store.OfflineProviderID + "/" + store.OfflineModelID, true, fmt.Sprintf("failover to offline (%s)", reason)
	}
}

func (h *HubServer) enqueueCommand(agentID, cmdType string, payload map[string]any) {
	raw, _ := json.Marshal(payload)
	cmd := ControlCommand{
		CommandID:     fmt.Sprintf("cmd-%d", time.Now().UnixNano()),
		TargetAgentID: agentID,
		Type:          cmdType,
		PayloadJSON:   string(raw),
		IssuedAtMs:    time.Now().UnixMilli(),
	}
	h.mu.Lock()
	h.commands[agentID] = append(h.commands[agentID], cmd)
	h.mu.Unlock()
}

func (h *HubServer) registerHarnessRuntimeRoutes(mux *http.ServeMux) {
	// --- Managed Runtime Supervisor Controls & Live SSE Stream ---
	mux.HandleFunc("/api/v1/harness/manager/status", func(w http.ResponseWriter, r *http.Request) {
		route, failover, _ := h.resolveHealthyModelRoute()
		sum, err := h.store.GetRuntimeSummary(route, failover)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		snap := h.runtime.Snapshot()
		writeJSON(w, http.StatusOK, map[string]any{
			"state":            snap.State,
			"uptime_sec":       snap.UptimeSec,
			"worker_count":     snap.WorkerCount,
			"active_count":     snap.ActiveCount,
			"queue_depth":      snap.QueueDepth,
			"total_dispatched": snap.TotalDispatched,
			"total_completed":  snap.TotalCompleted,
			"total_cancelled":  snap.TotalCancelled,
			"sse_subscribers":  snap.SSESubscribers,
			"active_handles":   snap.ActiveHandles,
			"recent_events":    snap.RecentEvents,
			"summary":          sum,
		})
	})

	mux.HandleFunc("/api/v1/harness/manager/pause", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		h.runtime.Pause()
		writeJSON(w, http.StatusOK, h.runtime.Snapshot())
	})

	mux.HandleFunc("/api/v1/harness/manager/resume", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		h.runtime.Resume()
		writeJSON(w, http.StatusOK, h.runtime.Snapshot())
	})

	mux.HandleFunc("/api/v1/harness/manager/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, h.runtime.HealthSnapshot())
	})

	mux.HandleFunc("/api/v1/harness/manager/slim", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		res, err := h.runtime.TriggerStorageSlim()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, res)
	})

	mux.HandleFunc("/api/v1/harness/manager/workers", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		var body struct {
			WorkerCount int `json:"worker_count"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		actual := h.runtime.ScaleWorkers(body.WorkerCount)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":           true,
			"worker_count": actual,
			"snapshot":     h.runtime.Snapshot(),
		})
	})

	mux.HandleFunc("/api/v1/harness/events", func(w http.ResponseWriter, r *http.Request) {
		flusher, ok := w.(http.Flusher)
		if !ok {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "streaming unsupported"})
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		w.Header().Set("X-Accel-Buffering", "no")

		ch, unsub := h.runtime.Subscribe()
		defer unsub()

		_, _ = fmt.Fprint(w, "retry: 2000\n\n")
		snapJSON, _ := json.Marshal(h.runtime.Snapshot())
		_, _ = fmt.Fprintf(w, "event: snapshot\ndata: %s\n\n", snapJSON)
		flusher.Flush()

		heartbeat := time.NewTicker(15 * time.Second)
		defer heartbeat.Stop()

		for {
			select {
			case <-r.Context().Done():
				return
			case <-h.runtime.Done():
				return
			case ev, open := <-ch:
				if !open {
					return
				}
				raw, err := json.Marshal(ev)
				if err != nil {
					continue
				}
				_, _ = fmt.Fprintf(w, "event: runtime\ndata: %s\n\n", raw)
				flusher.Flush()
			case <-heartbeat.C:
				_, _ = fmt.Fprint(w, ": heartbeat\n\n")
				flusher.Flush()
			}
		}
	})

	// --- 24x7 Autonomous Defense Patrol Jobs ---
	mux.HandleFunc("/api/v1/harness/patrols", func(w http.ResponseWriter, r *http.Request) {
		jobs, err := h.store.ListPatrolJobs()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"patrols": jobs})
	})

	mux.HandleFunc("/api/v1/harness/patrols/", func(w http.ResponseWriter, r *http.Request) {
		rest := strings.TrimPrefix(r.URL.Path, "/api/v1/harness/patrols/")
		parts := strings.Split(strings.Trim(rest, "/"), "/")
		if len(parts) == 0 || parts[0] == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "patrol id required"})
			return
		}
		id := parts[0]
		if len(parts) > 1 && parts[1] == "run" && r.Method == http.MethodPost {
			job, err := h.runtime.TriggerPatrolNow(id)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			if job == nil {
				writeJSON(w, http.StatusNotFound, map[string]any{"error": "patrol job not found"})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "patrol": job})
			return
		}
		if r.Method == http.MethodPut {
			existing, err := h.store.GetPatrolJob(id)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			if existing == nil {
				writeJSON(w, http.StatusNotFound, map[string]any{"error": "patrol job not found"})
				return
			}
			var body struct {
				Enabled     *bool `json:"enabled"`
				IntervalSec *int  `json:"interval_sec"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&body); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			if body.Enabled != nil {
				existing.Enabled = *body.Enabled
			}
			if body.IntervalSec != nil && *body.IntervalSec >= 5 {
				existing.IntervalSec = *body.IntervalSec
				existing.NextRunMs = time.Now().UnixMilli() + int64(*body.IntervalSec)*1000
			}
			if err := h.store.UpsertPatrolJob(*existing); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, existing)
			return
		}
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
	})

	// --- Existing Runtime Summary / Execution / Checkpoints / Approvals / Failover ---
	mux.HandleFunc("/api/v1/harness/runtime/summary", func(w http.ResponseWriter, r *http.Request) {
		route, failover, _ := h.resolveHealthyModelRoute()
		sum, err := h.store.GetRuntimeSummary(route, failover)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, sum)
	})

	mux.HandleFunc("/api/v1/harness/respond", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		var req harness.RespondInput
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		if r.URL.Query().Get("async") == "1" {
			runID, err := h.runtime.SubmitAsync(req)
			if errors.Is(err, harness.ErrRuntimePaused) {
				writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
				return
			}
			if errors.Is(err, harness.ErrQueueFull) || errors.Is(err, harness.ErrBurstShed) {
				writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": err.Error()})
				return
			}
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "run_id": runID, "status": "queued"})
			return
		}

		rec, err := h.runtime.SubmitSync(r.Context(), req)
		if errors.Is(err, harness.ErrRuntimePaused) {
			writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
			return
		}
		if errors.Is(err, harness.ErrQueueFull) || errors.Is(err, harness.ErrBurstShed) {
			writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": err.Error()})
			return
		}
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, rec)
	})

	mux.HandleFunc("/api/v1/harness/runs", func(w http.ResponseWriter, r *http.Request) {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		list, err := h.store.ListHarnessRuns(limit)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"runs": list})
	})

	mux.HandleFunc("/api/v1/harness/runs/", func(w http.ResponseWriter, r *http.Request) {
		rest := strings.TrimPrefix(r.URL.Path, "/api/v1/harness/runs/")
		parts := strings.Split(strings.Trim(rest, "/"), "/")
		if len(parts) < 2 || parts[1] != "cancel" || r.Method != http.MethodPost {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "POST /api/v1/harness/runs/{id}/cancel expected"})
			return
		}
		rec, err := h.runtime.CancelRun(parts[0])
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		if rec == nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "run not found"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "run": rec})
	})

	mux.HandleFunc("/api/v1/harness/checkpoints", func(w http.ResponseWriter, r *http.Request) {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		list, err := h.store.ListActionCheckpoints(limit)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"checkpoints": list})
	})

	mux.HandleFunc("/api/v1/harness/checkpoints/", func(w http.ResponseWriter, r *http.Request) {
		rest := strings.TrimPrefix(r.URL.Path, "/api/v1/harness/checkpoints/")
		parts := strings.Split(strings.Trim(rest, "/"), "/")
		if len(parts) < 2 || parts[1] != "rollback" || r.Method != http.MethodPost {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "POST /api/v1/harness/checkpoints/{id}/rollback expected"})
			return
		}
		cp, err := h.runtime.RollbackCheckpoint(parts[0])
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		if cp == nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "checkpoint not found"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "checkpoint": cp})
	})

	mux.HandleFunc("/api/v1/harness/approvals", func(w http.ResponseWriter, r *http.Request) {
		pendingOnly := strings.EqualFold(r.URL.Query().Get("status"), "pending")
		list, err := h.store.ListPendingApprovals(pendingOnly)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"approvals": list})
	})

	mux.HandleFunc("/api/v1/harness/approvals/", func(w http.ResponseWriter, r *http.Request) {
		rest := strings.TrimPrefix(r.URL.Path, "/api/v1/harness/approvals/")
		parts := strings.Split(strings.Trim(rest, "/"), "/")
		if len(parts) < 2 || parts[1] != "resolve" || r.Method != http.MethodPost {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "POST /api/v1/harness/approvals/{id}/resolve expected"})
			return
		}
		var body struct {
			Decision  string `json:"decision"`
			DecidedBy string `json:"decided_by"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		approve := strings.EqualFold(body.Decision, "approve") || strings.EqualFold(body.Decision, "approved")
		appr, cp, run, err := h.runtime.ResumeAfterApproval(parts[0], approve, body.DecidedBy)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		if appr == nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "approval not found"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "approval": appr, "checkpoint": cp, "run": run})
	})

	mux.HandleFunc("/api/v1/harness/failover/trip", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		var body struct {
			ProviderID string `json:"provider_id"`
			StatusCode int    `json:"status_code"`
			Reason     string `json:"reason"`
		}
		_ = json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&body)
		rec, route, failover, err := h.runtime.TripCircuit(body.ProviderID, body.StatusCode, body.Reason)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":              true,
			"circuit":         rec,
			"active_route":    route,
			"failover_active": failover,
		})
	})

	mux.HandleFunc("/api/v1/harness/failover/reset", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		var body struct {
			ProviderID string `json:"provider_id"`
		}
		_ = json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&body)
		route, failover := h.runtime.ResetCircuit(body.ProviderID)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":              true,
			"active_route":    route,
			"failover_active": failover,
		})
	})
}
