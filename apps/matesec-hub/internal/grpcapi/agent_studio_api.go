package grpcapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/matesec/matesec-hub/internal/store"
)

type harnessDryRunRequest struct {
	ToolName             string `json:"tool_name"`
	CommandOrArgs        string `json:"command_or_args"`
	ConsecutiveCalls     int    `json:"consecutive_calls"`
	EstimatedInputTokens int    `json:"estimated_input_tokens"`
	ExpertID             string `json:"expert_id,omitempty"`
}

type probeResponse struct {
	OK        bool   `json:"ok"`
	Status    string `json:"status"`
	LatencyMs int64  `json:"latency_ms"`
	Message   string `json:"message"`
}

func (h *HubServer) registerAgentStudioRoutes(mux *http.ServeMux) {
	// Experts CRUD + Clone + Toggle
	mux.HandleFunc("/api/v1/experts", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			list, err := h.store.ListExperts()
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"experts": list})
		case http.MethodPost:
			var rec store.ExpertRecord
			if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&rec); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			saved, err := h.store.UpsertExpert(rec)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, saved)
		default:
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		}
	})

	mux.HandleFunc("/api/v1/experts/", func(w http.ResponseWriter, r *http.Request) {
		rest := strings.TrimPrefix(r.URL.Path, "/api/v1/experts/")
		parts := strings.Split(strings.Trim(rest, "/"), "/")
		if len(parts) == 0 || parts[0] == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "expert id required"})
			return
		}
		id := parts[0]
		sub := ""
		if len(parts) > 1 {
			sub = parts[1]
		}

		if sub == "clone" && r.Method == http.MethodPost {
			src, err := h.store.GetExpert(id)
			if err != nil || src == nil {
				writeJSON(w, http.StatusNotFound, map[string]any{"error": "expert not found"})
				return
			}
			var body struct {
				NewID   string `json:"new_id"`
				NewName string `json:"new_name"`
			}
			_ = json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body)
			cloned := *src
			if strings.TrimSpace(body.NewID) == "" {
				cloned.ID = fmt.Sprintf("%s-copy-%d", id, time.Now().Unix()%10000)
			} else {
				cloned.ID = strings.TrimSpace(body.NewID)
			}
			if strings.TrimSpace(body.NewName) == "" {
				cloned.Name = src.Name + " (Copy)"
			} else {
				cloned.Name = strings.TrimSpace(body.NewName)
			}
			cloned.Builtin = false
			cloned.Enabled = true
			saved, err := h.store.UpsertExpert(cloned)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, saved)
			return
		}

		if sub == "toggle" && r.Method == http.MethodPost {
			exp, err := h.store.GetExpert(id)
			if err != nil || exp == nil {
				writeJSON(w, http.StatusNotFound, map[string]any{"error": "expert not found"})
				return
			}
			var body struct {
				Enabled bool `json:"enabled"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			exp.Enabled = body.Enabled
			saved, err := h.store.UpsertExpert(*exp)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, saved)
			return
		}

		switch r.Method {
		case http.MethodPut:
			var rec store.ExpertRecord
			if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&rec); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			rec.ID = id
			saved, err := h.store.UpsertExpert(rec)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, saved)
		case http.MethodDelete:
			err := h.store.DeleteExpert(id)
			if errors.Is(err, store.ErrProtectedRecord) {
				writeJSON(w, http.StatusConflict, map[string]any{"error": "cannot delete built-in expert"})
				return
			}
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		default:
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		}
	})

	// Teams CRUD + Run
	mux.HandleFunc("/api/v1/teams", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			list, err := h.store.ListTeams()
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"teams": list})
		case http.MethodPost:
			var rec store.TeamRecord
			if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&rec); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			saved, err := h.store.UpsertTeam(rec)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, saved)
		default:
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		}
	})

	mux.HandleFunc("/api/v1/teams/", func(w http.ResponseWriter, r *http.Request) {
		rest := strings.TrimPrefix(r.URL.Path, "/api/v1/teams/")
		parts := strings.Split(strings.Trim(rest, "/"), "/")
		if len(parts) == 0 || parts[0] == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "team id required"})
			return
		}
		id := parts[0]
		sub := ""
		if len(parts) > 1 {
			sub = parts[1]
		}

		if sub == "run" && r.Method == http.MethodPost {
			team, err := h.store.GetTeam(id)
			if err != nil || team == nil {
				writeJSON(w, http.StatusNotFound, map[string]any{"error": "team not found"})
				return
			}
			intel := h.buildThreatIntel(200)
			totalAnalyzed, _ := intel["total_events_analyzed"].(int)
			honeyHits, _ := intel["honey_loot_hits"].(int)
			byMitre, _ := intel["by_mitre_technique"].(map[string]int)
			mitreCount := len(byMitre)
			level := "LOW"
			if honeyHits > 0 {
				level = "CRITICAL"
			} else if mitreCount >= 3 {
				level = "HIGH"
			} else if totalAnalyzed > 0 {
				level = "ELEVATED"
			}
			score := 100 - mitreCount*3 - honeyHits*10
			if score < 40 {
				score = 40
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":            true,
				"team_id":       team.ID,
				"team_name":     team.Name,
				"strategy":      team.RoutingStrategy,
				"members":       team.MemberExpertIDs,
				"threat_level":  level,
				"posture_score": score,
				"summary":       fmt.Sprintf("Squad %s evaluated %d events (%d MITRE techniques, %d Honey-LOOT hits). Threat level: %s.", team.Name, totalAnalyzed, mitreCount, honeyHits, level),
				"generated_at":  time.Now().UTC().Format(time.RFC3339),
			})
			return
		}

		switch r.Method {
		case http.MethodPut:
			var rec store.TeamRecord
			if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&rec); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			rec.ID = id
			saved, err := h.store.UpsertTeam(rec)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, saved)
		case http.MethodDelete:
			err := h.store.DeleteTeam(id)
			if errors.Is(err, store.ErrProtectedRecord) {
				writeJSON(w, http.StatusConflict, map[string]any{"error": "cannot delete built-in team"})
				return
			}
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		default:
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		}
	})

	// Model Presets, Providers, Probe & Active Pool
	mux.HandleFunc("/api/v1/models/presets", func(w http.ResponseWriter, r *http.Request) {
		all := store.BuiltinProviderPresets()
		region := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("region")))
		if region != "" && region != "all" {
			filtered := make([]store.ProviderPreset, 0, len(all))
			for _, p := range all {
				if strings.EqualFold(p.Region, region) {
					filtered = append(filtered, p)
				}
			}
			all = filtered
		}
		writeJSON(w, http.StatusOK, map[string]any{"presets": all})
	})

	mux.HandleFunc("/api/v1/models/providers", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			list, err := h.store.ListProviders()
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			redacted := make([]store.ModelProviderRecord, 0, len(list))
			for _, p := range list {
				redacted = append(redacted, p.Redacted())
			}
			writeJSON(w, http.StatusOK, map[string]any{"providers": redacted})
		case http.MethodPost:
			var rec store.ModelProviderRecord
			if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&rec); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			saved, err := h.store.UpsertProvider(rec)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, saved.Redacted())
		default:
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		}
	})

	mux.HandleFunc("/api/v1/models/providers/", func(w http.ResponseWriter, r *http.Request) {
		rest := strings.TrimPrefix(r.URL.Path, "/api/v1/models/providers/")
		parts := strings.Split(strings.Trim(rest, "/"), "/")
		if len(parts) == 0 || parts[0] == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "provider id required"})
			return
		}
		id := parts[0]
		sub := ""
		if len(parts) > 1 {
			sub = parts[1]
		}

		if sub == "probe" && r.Method == http.MethodPost {
			p, err := h.store.GetProvider(id)
			if err != nil || p == nil {
				writeJSON(w, http.StatusNotFound, map[string]any{"error": "provider not found"})
				return
			}
			res := probeProviderEndpoint(*p)
			p.HealthStatus = res.Status
			p.LastLatencyMs = res.LatencyMs
			p.LastCheckedMs = time.Now().UnixMilli()
			_, _ = h.store.UpsertProvider(*p)
			writeJSON(w, http.StatusOK, res)
			return
		}

		if sub == "fetch-models" && r.Method == http.MethodPost {
			p, err := h.store.GetProvider(id)
			if err != nil || p == nil {
				writeJSON(w, http.StatusNotFound, map[string]any{"error": "provider not found"})
				return
			}
			if err := validateOutboundProbeURL(p.BaseURL); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			res := fetchProviderModels(*p)
			if res.OK && len(res.Models) > 0 {
				p.Models = mergeModelSpecs(p.Models, res.Models)
				_, _ = h.store.UpsertProvider(*p)
				res.Models = p.Models
			}
			writeJSON(w, http.StatusOK, res)
			return
		}

		switch r.Method {
		case http.MethodPut:
			var rec store.ModelProviderRecord
			if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&rec); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			rec.ID = id
			saved, err := h.store.UpsertProvider(rec)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, saved.Redacted())
		case http.MethodDelete:
			err := h.store.DeleteProvider(id)
			if errors.Is(err, store.ErrProtectedRecord) {
				writeJSON(w, http.StatusConflict, map[string]any{"error": "cannot delete built-in offline provider"})
				return
			}
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		default:
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		}
	})

	mux.HandleFunc("/api/v1/models/pool", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			pool, err := h.store.GetActiveModelPool()
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, pool)
		case http.MethodPut:
			var pool store.ActiveModelPool
			if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&pool); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			if err := h.store.SaveActiveModelPool(pool); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, pool)
		default:
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		}
	})

	// Agent Harness Config, Guard Reset, Dry-Run & Traces
	mux.HandleFunc("/api/v1/harness/config", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			cfg, err := h.store.GetHarnessConfig()
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, cfg)
		case http.MethodPut:
			var cfg store.HarnessConfig
			if err := json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(&cfg); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			if err := h.store.SaveHarnessConfig(cfg); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, cfg)
		default:
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		}
	})

	mux.HandleFunc("/api/v1/harness/guard/reset", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		cfg, err := h.store.GetHarnessConfig()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		cfg.ToolGuardRules = store.BundledToolGuardRules()
		if err := h.store.SaveHarnessConfig(cfg); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, cfg)
	})

	mux.HandleFunc("/api/v1/harness/dry-run", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		var req harnessDryRunRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		cfg, err := h.store.GetHarnessConfig()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		tr := executeHarnessDryRun(cfg, req)
		_ = h.store.RecordHarnessTrace(tr)
		writeJSON(w, http.StatusOK, tr)
	})

	mux.HandleFunc("/api/v1/harness/traces", func(w http.ResponseWriter, r *http.Request) {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		traces, err := h.store.ListHarnessTraces(limit)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"traces": traces})
	})
}

func probeProviderEndpoint(p store.ModelProviderRecord) probeResponse {
	if p.Protocol == "offline" || p.ID == store.OfflineProviderID {
		return probeResponse{
			OK:        true,
			Status:    "healthy",
			LatencyMs: 0,
			Message:   "Built-in offline heuristic engine ready (no external network required).",
		}
	}
	u, err := url.Parse(strings.TrimSpace(p.BaseURL))
	if err != nil || u.Host == "" {
		return probeResponse{
			OK:      false,
			Status:  "offline",
			Message: fmt.Sprintf("Invalid base URL '%s'", p.BaseURL),
		}
	}
	if err := validateOutboundProbeURL(p.BaseURL); err != nil {
		return probeResponse{
			OK:      false,
			Status:  "offline",
			Message: err.Error(),
		}
	}
	host := u.Host
	if !strings.Contains(host, ":") {
		if u.Scheme == "https" {
			host += ":443"
		} else {
			host += ":80"
		}
	}
	timeout := 4 * time.Second
	if p.TimeoutMs > 500 && p.TimeoutMs < 4000 {
		timeout = time.Duration(p.TimeoutMs) * time.Millisecond
	}
	started := time.Now()
	conn, err := net.DialTimeout("tcp", host, timeout)
	elapsed := time.Since(started).Milliseconds()
	if err != nil {
		status := "offline"
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			status = "degraded"
		}
		return probeResponse{
			OK:        false,
			Status:    status,
			LatencyMs: elapsed,
			Message:   fmt.Sprintf("Unreachable (%s): %v", host, err),
		}
	}
	_ = conn.Close()
	return probeResponse{
		OK:        true,
		Status:    "healthy",
		LatencyMs: elapsed,
		Message:   fmt.Sprintf("Endpoint %s reachable.", host),
	}
}

func normalizePipes(s string) string {
	parts := strings.Split(s, "|")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return strings.Join(parts, " | ")
}

func toolRuleMatches(rule store.ToolGuardRule, haystack, normHaystack string) bool {
	if !rule.Enabled {
		return false
	}
	pat := strings.ToLower(strings.TrimSpace(rule.Pattern))
	if pat == "" {
		return false
	}
	if strings.Contains(haystack, pat) {
		return true
	}
	if strings.Contains(pat, "|") {
		if strings.Contains(normHaystack, normalizePipes(pat)) {
			return true
		}
		parts := strings.SplitN(pat, "|", 2)
		lhsPat := strings.TrimSpace(parts[0])
		rhsPat := strings.TrimSpace(parts[1])
		if idx := strings.Index(haystack, "|"); idx >= 0 {
			if strings.Contains(haystack[:idx], lhsPat) && strings.Contains(haystack[idx+1:], rhsPat) {
				return true
			}
		}
	}
	return false
}

func isReadonlyToolName(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "read", "read_file", "list", "list_dir", "search", "grep", "status", "get", "inspect":
		return true
	default:
		return false
	}
}

func isWriteOrExecCall(tool, args string) bool {
	t := strings.ToLower(strings.TrimSpace(tool))
	a := strings.ToLower(args)
	switch t {
	case "bash", "shell", "exec", "write", "write_file", "edit", "delete", "http_post":
		return true
	}
	return strings.Contains(a, "rm ") || strings.Contains(a, "mv ") || strings.Contains(a, "chmod ") || strings.Contains(a, "> /")
}

func executeHarnessDryRun(cfg store.HarnessConfig, req harnessDryRunRequest) store.HarnessTrace {
	started := time.Now()
	now := started.UnixMilli()
	steps := make([]store.HarnessTraceStep, 0, 5)
	outcome := "allowed"
	blockedBy := ""
	compacted := false

	// 1. ContextCompactionMiddleware
	s0 := time.Now()
	ratio := cfg.Compaction.ThresholdRatio
	if ratio < 0.1 || ratio > 0.99 {
		ratio = 0.78
	}
	threshold := int(math.Round(float64(cfg.RuntimeLimits.MaxInputTokens) * ratio))
	if cfg.Compaction.Enabled && req.EstimatedInputTokens >= threshold {
		compacted = true
		steps = append(steps, store.HarnessTraceStep{
			Middleware: "ContextCompactionMiddleware",
			Status:     "warn",
			Detail:     fmt.Sprintf("Triggered compaction: %d tokens >= %d threshold (keeping %d recent turns)", req.EstimatedInputTokens, threshold, cfg.Compaction.KeepRecentTurns),
			LatencyUs:  time.Since(s0).Microseconds(),
		})
	} else {
		steps = append(steps, store.HarnessTraceStep{
			Middleware: "ContextCompactionMiddleware",
			Status:     "pass",
			Detail:     fmt.Sprintf("Context within budget (%d/%d tokens)", req.EstimatedInputTokens, threshold),
			LatencyUs:  time.Since(s0).Microseconds(),
		})
	}

	// 2. ConsecutiveToolCallGuard
	s1 := time.Now()
	if cfg.RuntimeLimits.ToolCallLimitEnabled && req.ConsecutiveCalls >= cfg.RuntimeLimits.ToolCallRunLimit {
		outcome = "loop_broken"
		blockedBy = "LOOP_BREAKER"
		steps = append(steps, store.HarnessTraceStep{
			Middleware: "ConsecutiveToolCallGuard",
			Status:     "block",
			Detail:     fmt.Sprintf("Circuit breaker tripped: %d consecutive calls >= limit %d", req.ConsecutiveCalls, cfg.RuntimeLimits.ToolCallRunLimit),
			LatencyUs:  time.Since(s1).Microseconds(),
		})
	} else {
		steps = append(steps, store.HarnessTraceStep{
			Middleware: "ConsecutiveToolCallGuard",
			Status:     "pass",
			Detail:     fmt.Sprintf("Call count OK (%d/%d)", req.ConsecutiveCalls, cfg.RuntimeLimits.ToolCallRunLimit),
			LatencyUs:  time.Since(s1).Microseconds(),
		})
	}

	// 3. ToolSecurityGuard
	s2 := time.Now()
	if outcome == "loop_broken" {
		steps = append(steps, store.HarnessTraceStep{
			Middleware: "ToolSecurityGuard",
			Status:     "pass",
			Detail:     "Skipped after loop breaker stopped execution",
			LatencyUs:  time.Since(s2).Microseconds(),
		})
	} else {
		haystack := strings.ToLower(req.ToolName + " " + req.CommandOrArgs)
		normHaystack := normalizePipes(haystack)
		var matchedBlock, matchedConfirm *store.ToolGuardRule
		enabledCount := 0
		for i := range cfg.ToolGuardRules {
			rule := &cfg.ToolGuardRules[i]
			if !rule.Enabled {
				continue
			}
			enabledCount++
			if !toolRuleMatches(*rule, haystack, normHaystack) {
				continue
			}
			if rule.Action == "block" {
				matchedBlock = rule
				break
			}
			if rule.Action == "confirm" && matchedConfirm == nil {
				matchedConfirm = rule
			}
		}
		if matchedBlock != nil {
			outcome = "blocked"
			blockedBy = matchedBlock.ID
			steps = append(steps, store.HarnessTraceStep{
				Middleware: "ToolSecurityGuard",
				Status:     "block",
				Detail:     fmt.Sprintf("Matched %s (%s): %s", matchedBlock.ID, matchedBlock.Name, matchedBlock.Reason),
				LatencyUs:  time.Since(s2).Microseconds(),
			})
		} else if matchedConfirm != nil {
			outcome = "confirm"
			blockedBy = matchedConfirm.ID
			steps = append(steps, store.HarnessTraceStep{
				Middleware: "ToolSecurityGuard",
				Status:     "confirm",
				Detail:     fmt.Sprintf("Approval required by %s (%s): %s", matchedConfirm.ID, matchedConfirm.Name, matchedConfirm.Reason),
				LatencyUs:  time.Since(s2).Microseconds(),
			})
		} else if strings.EqualFold(cfg.HitlMode, "strict") && !isReadonlyToolName(req.ToolName) {
			outcome = "confirm"
			blockedBy = "HITL_STRICT"
			steps = append(steps, store.HarnessTraceStep{
				Middleware: "ToolSecurityGuard",
				Status:     "confirm",
				Detail:     fmt.Sprintf("Strict HITL mode requires approval for non-readonly tool '%s'", req.ToolName),
				LatencyUs:  time.Since(s2).Microseconds(),
			})
		} else {
			steps = append(steps, store.HarnessTraceStep{
				Middleware: "ToolSecurityGuard",
				Status:     "pass",
				Detail:     fmt.Sprintf("Cleared %d enabled guard rules", enabledCount),
				LatencyUs:  time.Since(s2).Microseconds(),
			})
		}
	}

	// 4. SandboxBoundaryMiddleware
	s3 := time.Now()
	sandbox := strings.ToLower(strings.TrimSpace(cfg.SandboxMode))
	if outcome == "allowed" && (sandbox == "read-only" || sandbox == "strict-isolated") && isWriteOrExecCall(req.ToolName, req.CommandOrArgs) {
		outcome = "blocked"
		blockedBy = "SANDBOX_BOUNDARY"
		steps = append(steps, store.HarnessTraceStep{
			Middleware: "SandboxBoundaryMiddleware",
			Status:     "block",
			Detail:     fmt.Sprintf("Sandbox mode '%s' forbids write/exec call '%s'", cfg.SandboxMode, req.ToolName),
			LatencyUs:  time.Since(s3).Microseconds(),
		})
	} else {
		steps = append(steps, store.HarnessTraceStep{
			Middleware: "SandboxBoundaryMiddleware",
			Status:     "pass",
			Detail:     fmt.Sprintf("Sandbox boundary '%s' satisfied", cfg.SandboxMode),
			LatencyUs:  time.Since(s3).Microseconds(),
		})
	}

	// 5. RetryBudgetMiddleware
	s4 := time.Now()
	mRetry, tRetry := 0, 0
	if cfg.RuntimeLimits.ModelRetry.Enabled {
		mRetry = cfg.RuntimeLimits.ModelRetry.MaxRetries
	}
	if cfg.RuntimeLimits.ToolRetry.Enabled {
		tRetry = cfg.RuntimeLimits.ToolRetry.MaxRetries
	}
	steps = append(steps, store.HarnessTraceStep{
		Middleware: "RetryBudgetMiddleware",
		Status:     "pass",
		Detail:     fmt.Sprintf("Retry budgets ready (model: %dx, tool: %dx)", mRetry, tRetry),
		LatencyUs:  time.Since(s4).Microseconds(),
	})

	totalUs := time.Since(started).Microseconds()
	return store.HarnessTrace{
		TraceID:         fmt.Sprintf("htrace-%d-%d", now, totalUs%10000),
		CreatedAtMs:     now,
		Outcome:         outcome,
		BlockedByRule:   blockedBy,
		Compacted:       compacted,
		TotalDurationUs: totalUs,
		Steps:           steps,
	}
}

type fetchModelsResponse struct {
	OK      bool              `json:"ok"`
	Fetched int               `json:"fetched"`
	Models  []store.ModelSpec `json:"models"`
	Message string            `json:"message"`
}

func mergeModelSpecs(existing, incoming []store.ModelSpec) []store.ModelSpec {
	out := make([]store.ModelSpec, 0, len(existing)+len(incoming))
	seen := make(map[string]struct{}, len(existing)+len(incoming))
	for _, m := range existing {
		id := strings.TrimSpace(m.ID)
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, m)
	}
	for _, m := range incoming {
		id := strings.TrimSpace(m.ID)
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, m)
	}
	return out
}

func fetchProviderModels(p store.ModelProviderRecord) fetchModelsResponse {
	if p.Protocol == "offline" || p.ID == store.OfflineProviderID {
		return fetchModelsResponse{
			OK:      true,
			Fetched: len(p.Models),
			Models:  p.Models,
			Message: "Built-in offline models ready.",
		}
	}

	root := strings.TrimRight(strings.TrimSpace(p.BaseURL), "/")
	if root == "" || strings.HasPrefix(root, "local://") {
		return fetchModelsResponse{OK: false, Message: "Invalid base URL"}
	}

	target := root + "/models"
	isOllama := strings.EqualFold(p.Protocol, "ollama")
	if isOllama {
		target = root + "/api/tags"
	}

	parsed, err := url.Parse(target)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return fetchModelsResponse{OK: false, Message: "Unsupported endpoint scheme"}
	}

	client := &http.Client{Timeout: 5 * time.Second}
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		return fetchModelsResponse{OK: false, Message: "Failed to build discovery request"}
	}
	req.Header.Set("Accept", "application/json")
	if !isOllama && strings.TrimSpace(p.APIKey) != "" {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(p.APIKey))
	}

	resp, err := client.Do(req)
	if err != nil {
		return fetchModelsResponse{OK: false, Message: "Endpoint unreachable: " + err.Error()}
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return fetchModelsResponse{OK: false, Message: "Failed reading model catalog response"}
	}
	if resp.StatusCode >= 400 {
		return fetchModelsResponse{OK: false, Message: fmt.Sprintf("HTTP %d from model catalog endpoint", resp.StatusCode)}
	}

	discovered := make([]store.ModelSpec, 0)
	if isOllama {
		var payload struct {
			Models []struct {
				Name string `json:"name"`
			} `json:"models"`
		}
		if err := json.Unmarshal(body, &payload); err != nil {
			return fetchModelsResponse{OK: false, Message: "Invalid Ollama /api/tags JSON"}
		}
		for _, m := range payload.Models {
			id := strings.TrimSpace(m.Name)
			if id == "" {
				continue
			}
			discovered = append(discovered, store.ModelSpec{
				ID:              id,
				DisplayName:     id,
				Capabilities:    []string{"chat", "tools"},
				ContextWindow:   65536,
				MaxOutputTokens: 4096,
			})
		}
	} else {
		var payload struct {
			Data []struct {
				ID          string `json:"id"`
				DisplayName string `json:"display_name"`
			} `json:"data"`
		}
		if err := json.Unmarshal(body, &payload); err != nil {
			return fetchModelsResponse{OK: false, Message: "Invalid OpenAI-compatible /models JSON"}
		}
		for _, m := range payload.Data {
			id := strings.TrimSpace(m.ID)
			if id == "" {
				continue
			}
			name := strings.TrimSpace(m.DisplayName)
			if name == "" {
				name = id
			}
			discovered = append(discovered, store.ModelSpec{
				ID:              id,
				DisplayName:     name,
				Capabilities:    []string{"chat", "tools"},
				ContextWindow:   65536,
				MaxOutputTokens: 4096,
			})
		}
	}

	return fetchModelsResponse{
		OK:      true,
		Fetched: len(discovered),
		Models:  discovered,
		Message: fmt.Sprintf("Synced %d models from endpoint.", len(discovered)),
	}
}
