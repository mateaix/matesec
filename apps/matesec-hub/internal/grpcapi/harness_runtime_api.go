package grpcapi

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/matesec/matesec-hub/internal/store"
)

type rapidRespondRequest struct {
	ScenarioID string `json:"scenario_id"`
	SessionID  string `json:"session_id"`
	SourceIP   string `json:"source_ip"`
	ToolName   string `json:"tool_name"`
	Payload    string `json:"payload"`
	HitlMode   string `json:"hitl_mode"` // ask | smart | allow_tools | allow_all
	TargetHost string `json:"target_host"`
}

func isNonRetryableHTTPStatus(code int) bool {
	switch code {
	case 400, 401, 402, 403, 404, 422:
		return true
	default:
		return false
	}
}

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
		var req rapidRespondRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		if req.SessionID == "" {
			req.SessionID = fmt.Sprintf("sess-live-%d", time.Now().Unix()%1000)
		}
		if req.ScenarioID == "" {
			req.ScenarioID = "custom-response"
		}
		if req.ToolName == "" {
			req.ToolName = "read_file"
		}
		if req.TargetHost == "" {
			req.TargetHost = "gateway-edge-01"
		}
		if req.HitlMode == "" {
			req.HitlMode = "smart"
		}

		started := time.Now()
		now := started.UnixMilli()
		runID := fmt.Sprintf("run-%d-%d", now, len(req.Payload)%97)
		stages := make([]store.RunStageRecord, 0, 5)
		cpIDs := make([]string, 0, 2)
		apprIDs := make([]string, 0, 1)

		// Stage 1: Reflex SLM Triage
		s1 := time.Now()
		hCfg, _ := h.store.GetHarnessConfig()
		slmCfg, _ := h.store.GetSlmActiveConfig()
		vendors, _ := h.store.ListVendorConnectors()
		fusion := h.evaluateMcpFusion(mcpInspectRequest{
			ServerID:  store.LocalMcpServerID,
			Method:    "tools/call",
			ToolName:  req.ToolName,
			Payload:   req.Payload,
			SessionID: req.SessionID,
		}, slmCfg.ActiveModelID, hCfg, vendors)
		stages = append(stages, store.RunStageRecord{
			Stage:     "reflex_slm_triage",
			Status:    ternaryStr(fusion.RiskScore >= 55, "warn", "pass"),
			Detail:    fmt.Sprintf("risk=%d/100 action=%s expert=%s", fusion.RiskScore, fusion.Action, fusion.AssignedExpertName),
			LatencyUs: time.Since(s1).Microseconds(),
		})

		// Stage 2: Host Dispatch Guard & Failover Route Selection
		s2 := time.Now()
		route, failover, routeReason := h.resolveHealthyModelRoute()
		stages = append(stages, store.RunStageRecord{
			Stage:     "host_dispatch_guard",
			Status:    ternaryStr(fusion.HarnessOutcome == "blocked", "block", ternaryStr(failover, "warn", "pass")),
			Detail:    fmt.Sprintf("host=%s guard=%s route=%s (%s)", req.TargetHost, fusion.HarnessOutcome, route, routeReason),
			LatencyUs: time.Since(s2).Microseconds(),
		})

		// Stage 3: Reflex Containment (real COMMAND_TYPE_ISOLATE_SESSION + Checkpoint)
		s3 := time.Now()
		reflexAction := "allow"
		runStatus := "allowed"
		if fusion.RiskScore >= 55 || fusion.HarnessOutcome == "blocked" {
			reflexAction = ternaryStr(fusion.Action == "tarpit", "tarpit_divert", "isolate_session")
			runStatus = "contained"
			h.enqueueCommand("*", "COMMAND_TYPE_ISOLATE_SESSION", map[string]any{
				"session_id": req.SessionID,
				"reason":     fusion.Explanation,
				"run_id":     runID,
			})
			cpID := fmt.Sprintf("cp-%d-1", now)
			_ = h.store.SaveActionCheckpoint(store.ActionCheckpointRecord{
				CheckpointID:    cpID,
				RunID:           runID,
				ActionKind:      "isolate_session",
				Target:          req.SessionID,
				BeforeStateJSON: fmt.Sprintf(`{"session_id":%q,"isolated":false}`, req.SessionID),
				AfterStateJSON:  fmt.Sprintf(`{"session_id":%q,"isolated":true,"mode":%q}`, req.SessionID, reflexAction),
				Reversible:      true,
				Reverted:        false,
				CreatedAtMs:     now,
			})
			cpIDs = append(cpIDs, cpID)
			stages = append(stages, store.RunStageRecord{
				Stage:     "reflex_containment",
				Status:    "executed",
				Detail:    fmt.Sprintf("Queued %s on session '%s' (checkpoint=%s)", reflexAction, req.SessionID, cpID),
				LatencyUs: time.Since(s3).Microseconds(),
			})
		} else {
			stages = append(stages, store.RunStageRecord{
				Stage:     "reflex_containment",
				Status:    "pass",
				Detail:    "Risk below containment threshold; request allowed.",
				LatencyUs: time.Since(s3).Microseconds(),
			})
		}

		// Stage 4: HITL Escalation Gate (fleet_panic_block)
		s4 := time.Now()
		if fusion.RiskScore >= 80 {
			if strings.EqualFold(req.HitlMode, "allow_all") {
				h.mu.Lock()
				h.panicEnabled = true
				h.panicMode = "block_all"
				h.mu.Unlock()
				cpPanic := fmt.Sprintf("cp-%d-2", now)
				_ = h.store.SaveActionCheckpoint(store.ActionCheckpointRecord{
					CheckpointID:    cpPanic,
					RunID:           runID,
					ActionKind:      "fleet_panic_block",
					Target:          "fleet-global",
					BeforeStateJSON: `{"panic_enabled":false}`,
					AfterStateJSON:  `{"panic_enabled":true,"mode":"block_all"}`,
					Reversible:      true,
					CreatedAtMs:     now,
				})
				cpIDs = append(cpIDs, cpPanic)
				runStatus = "completed"
				stages = append(stages, store.RunStageRecord{
					Stage:     "hitl_escalation_gate",
					Status:    "executed",
					Detail:    fmt.Sprintf("allow_all bypassed pause -> executed fleet_panic_block (checkpoint=%s)", cpPanic),
					LatencyUs: time.Since(s4).Microseconds(),
				})
			} else {
				apprID := fmt.Sprintf("appr-%d-1", now)
				_ = h.store.SavePendingApproval(store.PendingApprovalRecord{
					ApprovalID:  apprID,
					RunID:       runID,
					ActionKind:  "fleet_panic_block",
					Target:      req.SessionID,
					RiskScore:   fusion.RiskScore,
					Reason:      fmt.Sprintf("Critical threat (%d/100) requires approval before fleet panic block.", fusion.RiskScore),
					Status:      "pending",
					CreatedAtMs: now,
				})
				apprIDs = append(apprIDs, apprID)
				runStatus = "awaiting_approval"
				stages = append(stages, store.RunStageRecord{
					Stage:     "hitl_escalation_gate",
					Status:    "paused",
					Detail:    fmt.Sprintf("Paused fleet_panic_block under hitl_mode=%s (approval=%s)", req.HitlMode, apprID),
					LatencyUs: time.Since(s4).Microseconds(),
				})
			}
		} else {
			stages = append(stages, store.RunStageRecord{
				Stage:     "hitl_escalation_gate",
				Status:    "pass",
				Detail:    fmt.Sprintf("No fleet escalation required (mode=%s)", req.HitlMode),
				LatencyUs: time.Since(s4).Microseconds(),
			})
		}

		// Stage 5: Connected Security Vendor SIEM Fan-out
		s5 := time.Now()
		dispatches := 0
		if fusion.RiskScore >= 55 {
			for _, v := range vendors {
				if v.Enabled {
					v.DispatchedCount++
					_, _ = h.store.UpsertVendorConnector(v)
					dispatches++
				}
			}
		}
		stages = append(stages, store.RunStageRecord{
			Stage:     "vendor_siem_fanout",
			Status:    ternaryStr(dispatches > 0, "executed", "pass"),
			Detail:    fmt.Sprintf("Dispatched alerts to %d connected security vendor(s).", dispatches),
			LatencyUs: time.Since(s5).Microseconds(),
		})

		rec := store.HarnessRunRecord{
			RunID:            runID,
			CreatedAtMs:      now,
			ScenarioID:       req.ScenarioID,
			SessionID:        req.SessionID,
			RiskScore:        fusion.RiskScore,
			ReflexAction:     reflexAction,
			Status:           runStatus,
			TotalDurationUs:  time.Since(started).Microseconds(),
			RoutedModel:      route,
			FailoverUsed:     failover,
			AssignedExpertID: fusion.AssignedExpertID,
			Stages:           stages,
			CheckpointIDs:    cpIDs,
			ApprovalIDs:      apprIDs,
			VendorDispatches: dispatches,
		}
		_ = h.store.SaveHarnessRun(rec)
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
		cp, err := h.store.MarkCheckpointReverted(parts[0])
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		if cp == nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "checkpoint not found"})
			return
		}
		if cp.ActionKind == "fleet_panic_block" {
			h.mu.Lock()
			h.panicEnabled = false
			h.panicMode = "active"
			h.mu.Unlock()
		} else {
			h.enqueueCommand("*", "COMMAND_TYPE_RESET_SESSION", map[string]any{
				"session_id":    cp.Target,
				"checkpoint_id": cp.CheckpointID,
			})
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
		appr, err := h.store.ResolvePendingApproval(parts[0], approve, body.DecidedBy)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		if appr == nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "approval not found"})
			return
		}
		var cp *store.ActionCheckpointRecord
		if approve {
			if appr.ActionKind == "fleet_panic_block" {
				h.mu.Lock()
				h.panicEnabled = true
				h.panicMode = "block_all"
				h.mu.Unlock()
			} else {
				h.enqueueCommand("*", "COMMAND_TYPE_ISOLATE_SESSION", map[string]any{
					"session_id":  appr.Target,
					"approval_id": appr.ApprovalID,
				})
			}
			now := time.Now().UnixMilli()
			rec := store.ActionCheckpointRecord{
				CheckpointID:    fmt.Sprintf("cp-%d-appr", now),
				RunID:           appr.RunID,
				ActionKind:      appr.ActionKind,
				Target:          appr.Target,
				BeforeStateJSON: `{"panic_enabled":false}`,
				AfterStateJSON:  `{"panic_enabled":true,"mode":"block_all"}`,
				Reversible:      true,
				CreatedAtMs:     now,
			}
			_ = h.store.SaveActionCheckpoint(rec)
			cp = &rec
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "approval": appr, "checkpoint": cp})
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
		if body.ProviderID == "" {
			pool, err := h.store.GetActiveModelPool()
			if err == nil && pool.Primary.ProviderID != "" {
				body.ProviderID = pool.Primary.ProviderID
			} else {
				body.ProviderID = "primary-cloud"
			}
		}
		if body.StatusCode == 0 {
			body.StatusCode = 401
		}
		if body.Reason == "" {
			body.Reason = fmt.Sprintf("HTTP %d upstream error", body.StatusCode)
		}
		now := time.Now().UnixMilli()
		failures := 1
		if isNonRetryableHTTPStatus(body.StatusCode) {
			failures = 1
		}
		rec := store.ProviderCircuitRecord{
			ProviderID:          body.ProviderID,
			State:               "open",
			ConsecutiveFailures: failures,
			LastError:           body.Reason,
			LastStatusCode:      body.StatusCode,
			TrippedAtMs:         now,
			CooldownUntilMs:     now + 120_000,
		}
		if err := h.store.UpsertProviderCircuit(rec); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		route, failover, _ := h.resolveHealthyModelRoute()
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
		if body.ProviderID != "" {
			_ = h.store.ResetProviderCircuit(body.ProviderID)
		} else {
			circuits, _ := h.store.ListProviderCircuits()
			for _, c := range circuits {
				_ = h.store.ResetProviderCircuit(c.ProviderID)
			}
		}
		route, failover, _ := h.resolveHealthyModelRoute()
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":              true,
			"active_route":    route,
			"failover_active": failover,
		})
	})
}

func ternaryStr(cond bool, a, b string) string {
	if cond {
		return a
	}
	return b
}
