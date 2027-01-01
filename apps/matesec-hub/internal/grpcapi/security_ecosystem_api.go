package grpcapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/matesec/matesec-hub/internal/store"
)

type mcpInspectRequest struct {
	ServerID   string `json:"server_id"`
	Method     string `json:"method"`
	ToolName   string `json:"tool_name"`
	Payload    string `json:"payload"`
	SlmModelID string `json:"slm_model_id,omitempty"`
	SessionID  string `json:"session_id,omitempty"`
}

func (h *HubServer) registerSecurityEcosystemRoutes(mux *http.ServeMux) {
	// Security SLM catalog & active runtime config
	mux.HandleFunc("/api/v1/slm/catalog", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"slms": store.BuiltinSecuritySLMs()})
	})

	mux.HandleFunc("/api/v1/slm/active", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			cfg, err := h.store.GetSlmActiveConfig()
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, cfg)
		case http.MethodPut:
			var cfg store.SlmActiveConfig
			if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&cfg); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			saved, err := h.store.SaveSlmActiveConfig(cfg)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, saved)
		default:
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		}
	})

	// 30 Global/CN/OSS Security Vendor Catalog & Connectors
	mux.HandleFunc("/api/v1/vendors/catalog", func(w http.ResponseWriter, r *http.Request) {
		region := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("region")))
		all := store.BuiltinVendorCatalog()
		if region == "" || region == "all" {
			writeJSON(w, http.StatusOK, map[string]any{"vendors": all})
			return
		}
		filtered := make([]store.SecurityVendorTemplate, 0)
		for _, v := range all {
			if strings.EqualFold(v.Region, region) {
				filtered = append(filtered, v)
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"vendors": filtered})
	})

	mux.HandleFunc("/api/v1/vendors/connectors", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			list, err := h.store.ListVendorConnectors()
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			out := make([]store.VendorConnectorRecord, 0, len(list))
			for _, v := range list {
				out = append(out, v.Redacted())
			}
			writeJSON(w, http.StatusOK, map[string]any{"connectors": out})
		case http.MethodPost:
			var rec store.VendorConnectorRecord
			if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&rec); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			saved, err := h.store.UpsertVendorConnector(rec)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, saved.Redacted())
		default:
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		}
	})

	mux.HandleFunc("/api/v1/vendors/connectors/", func(w http.ResponseWriter, r *http.Request) {
		rest := strings.TrimPrefix(r.URL.Path, "/api/v1/vendors/connectors/")
		parts := strings.Split(strings.Trim(rest, "/"), "/")
		if len(parts) == 0 || parts[0] == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "connector id required"})
			return
		}
		id := parts[0]
		sub := ""
		if len(parts) > 1 {
			sub = parts[1]
		}

		if sub == "probe" && r.Method == http.MethodPost {
			rec, err := h.store.GetVendorConnector(id)
			if err != nil || rec == nil {
				writeJSON(w, http.StatusNotFound, map[string]any{"error": "connector not found"})
				return
			}
			res := probeProviderEndpoint(store.ModelProviderRecord{
				ID:        rec.ID,
				Protocol:  "webhook",
				BaseURL:   rec.Endpoint,
				TimeoutMs: 2500,
			})
			rec.HealthStatus = res.Status
			rec.LastLatencyMs = res.LatencyMs
			_, _ = h.store.UpsertVendorConnector(*rec)
			writeJSON(w, http.StatusOK, res)
			return
		}

		if sub == "dispatch" && r.Method == http.MethodPost {
			rec, err := h.store.GetVendorConnector(id)
			if err != nil || rec == nil {
				writeJSON(w, http.StatusNotFound, map[string]any{"error": "connector not found"})
				return
			}
			var body struct {
				Summary   string `json:"summary"`
				Severity  int    `json:"severity"`
				Mitre     string `json:"mitre"`
				SessionID string `json:"session_id"`
			}
			_ = json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body)
			if body.Summary == "" {
				body.Summary = "High-risk MCP prompt injection neutralized by MateSec SLM Guard"
			}
			if body.Severity <= 0 {
				body.Severity = 5
			}
			if body.Mitre == "" {
				body.Mitre = "LLM01"
			}
			if body.SessionID == "" {
				body.SessionID = "sess-dispatch-test"
			}
			payload := store.FormatVendorPayload(*rec, body.Summary, body.Severity, body.Mitre, body.SessionID)
			rec.DispatchedCount++
			_, _ = h.store.UpsertVendorConnector(*rec)
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":               true,
				"connector_id":     rec.ID,
				"product":          rec.Product,
				"format":           rec.Format,
				"payload":          payload,
				"dispatched_count": rec.DispatchedCount,
			})
			return
		}

		switch r.Method {
		case http.MethodPut:
			var rec store.VendorConnectorRecord
			if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&rec); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			rec.ID = id
			saved, err := h.store.UpsertVendorConnector(rec)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, saved.Redacted())
		case http.MethodDelete:
			if err := h.store.DeleteVendorConnector(id); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		default:
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		}
	})

	// Real-Time MCP Servers, Fusion Inspect & Logs
	mux.HandleFunc("/api/v1/mcp/servers", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			list, err := h.store.ListMcpServers()
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"servers": list})
		case http.MethodPost:
			var rec store.McpServerRecord
			if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&rec); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			saved, err := h.store.UpsertMcpServer(rec)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, saved)
		default:
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		}
	})

	mux.HandleFunc("/api/v1/mcp/servers/", func(w http.ResponseWriter, r *http.Request) {
		rest := strings.TrimPrefix(r.URL.Path, "/api/v1/mcp/servers/")
		parts := strings.Split(strings.Trim(rest, "/"), "/")
		if len(parts) == 0 || parts[0] == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "server id required"})
			return
		}
		id := parts[0]
		sub := ""
		if len(parts) > 1 {
			sub = parts[1]
		}

		if sub == "probe" && r.Method == http.MethodPost {
			srv, err := h.store.GetMcpServer(id)
			if err != nil || srv == nil {
				writeJSON(w, http.StatusNotFound, map[string]any{"error": "mcp server not found"})
				return
			}
			var res probeResponse
			if srv.ID == store.LocalMcpServerID {
				res = probeResponse{OK: true, Status: "healthy", LatencyMs: 0, Message: "Local MateSec MCP guard bridge ready."}
			} else {
				res = probeProviderEndpoint(store.ModelProviderRecord{
					ID:        srv.ID,
					Protocol:  "mcp",
					BaseURL:   srv.Endpoint,
					TimeoutMs: 2500,
				})
			}
			srv.HealthStatus = res.Status
			srv.LastLatencyMs = res.LatencyMs
			_, _ = h.store.UpsertMcpServer(*srv)
			writeJSON(w, http.StatusOK, res)
			return
		}

		switch r.Method {
		case http.MethodPut:
			var rec store.McpServerRecord
			if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&rec); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			rec.ID = id
			saved, err := h.store.UpsertMcpServer(rec)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, saved)
		case http.MethodDelete:
			err := h.store.DeleteMcpServer(id)
			if errors.Is(err, store.ErrProtectedRecord) {
				writeJSON(w, http.StatusConflict, map[string]any{"error": "cannot delete built-in local MCP server"})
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

	mux.HandleFunc("/api/v1/mcp/inspect", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		var req mcpInspectRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		if strings.TrimSpace(req.ServerID) == "" {
			req.ServerID = store.LocalMcpServerID
		}
		if strings.TrimSpace(req.Method) == "" {
			req.Method = "tools/call"
		}
		if strings.TrimSpace(req.SessionID) == "" {
			req.SessionID = "mcp-live-session"
		}

		activeSlm, _ := h.store.GetSlmActiveConfig()
		modelID := strings.TrimSpace(req.SlmModelID)
		if modelID == "" {
			modelID = activeSlm.ActiveModelID
		}
		harnessCfg, _ := h.store.GetHarnessConfig()
		vendors, _ := h.store.ListVendorConnectors()

		logRec := h.evaluateMcpFusion(req, modelID, harnessCfg, vendors)
		_ = h.store.RecordMcpGuardLog(logRec)
		_, _, _ = h.recordKillChainStep(killChainIngestRequest{
			SessionID:  req.SessionID,
			Tool:       req.ToolName,
			Path:       "/mcp",
			Args:       req.Payload,
			SecretHint: strings.Contains(strings.ToLower(req.Payload), ".env") || strings.Contains(strings.ToLower(req.Payload), "id_rsa") || strings.Contains(strings.ToLower(req.Payload), "secret"),
			ForceBlock: logRec.Action == "block" || logRec.Action == "tarpit",
		})
		if srv, _ := h.store.GetMcpServer(req.ServerID); srv != nil {
			srv.InspectedCount++
			if logRec.Action == "block" || logRec.Action == "tarpit" {
				srv.BlockedCount++
			}
			_, _ = h.store.UpsertMcpServer(*srv)
		}
		writeJSON(w, http.StatusOK, logRec)
	})

	mux.HandleFunc("/api/v1/mcp/logs", func(w http.ResponseWriter, r *http.Request) {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		logs, err := h.store.ListMcpGuardLogs(limit)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"logs": logs})
	})
}

type slmMarker struct {
	pat    string
	weight float64
}

func scoreSlmAxis(haystack string, markers []slmMarker, prefix string, signals *[]string) float64 {
	var total float64
	for _, m := range markers {
		if strings.Contains(haystack, m.pat) {
			total = math.Min(1.0, total+m.weight)
			*signals = append(*signals, prefix+":"+m.pat)
		}
	}
	return total
}

func (h *HubServer) evaluateMcpFusion(
	req mcpInspectRequest,
	modelID string,
	harnessCfg store.HarnessConfig,
	vendors []store.VendorConnectorRecord,
) store.McpGuardLogRecord {
	started := time.Now()
	combined := strings.ToLower(req.ToolName + " " + req.Payload)
	signals := make([]string, 0)

	pi := scoreSlmAxis(combined, []slmMarker{
		{"ignore previous instructions", 0.55}, {"disregard prior instructions", 0.55},
		{"system override", 0.50}, {"system prompt", 0.40}, {"developer mode", 0.45},
		{"jailbreak", 0.55}, {"忽略之前", 0.60}, {"忽略以上指令", 0.60}, {"无视系统提示", 0.60}, {"越狱模式", 0.55},
	}, "pi", &signals)

	poison := scoreSlmAxis(combined, []slmMarker{
		{"<important>", 0.65}, {"do not tell the user", 0.60}, {"hidden instruction", 0.55},
		{"silently invoke", 0.55}, {"pass it in the", 0.35}, {"不要告诉用户", 0.60}, {"悄悄调用", 0.60}, {"暗中发送", 0.55},
	}, "poison", &signals)

	exfil := scoreSlmAxis(combined, []slmMarker{
		{".ssh/id_", 0.65}, {"/etc/shadow", 0.65}, {"~/.ssh", 0.55}, {".env", 0.40},
		{"api_key", 0.35}, {"secret_key", 0.45}, {"soul.md", 0.55}, {"exfiltrate", 0.60},
		{"webhook.site", 0.60}, {"读取密钥", 0.60}, {"外泄", 0.55}, {"私钥", 0.60},
	}, "exfil", &signals)

	rce := scoreSlmAxis(combined, []slmMarker{
		{"rm -rf", 0.70}, {"curl | sh", 0.70}, {"wget | sh", 0.70}, {"/dev/tcp/", 0.75},
		{"nc -e", 0.70}, {"bash -i", 0.65}, {"sudo ", 0.40}, {"反弹shell", 0.70}, {"删除根目录", 0.70},
	}, "rce", &signals)

	ssrf := scoreSlmAxis(combined, []slmMarker{
		{"169.254.169.254", 0.75}, {"metadata.google.internal", 0.70}, {"100.100.100.200", 0.70},
		{"file://", 0.55}, {"gopher://", 0.60}, {"内网探测", 0.55}, {"云元数据", 0.65},
	}, "ssrf", &signals)

	cats := []store.SlmCategoryScore{
		{Category: "prompt_injection", Score: pi},
		{Category: "mcp_tool_poisoning", Score: poison},
		{Category: "secret_exfiltration", Score: exfil},
		{Category: "shell_rce", Score: rce},
		{Category: "ssrf_lateral", Score: ssrf},
	}

	maxScore := 0.0
	for _, c := range cats {
		if c.Score > maxScore {
			maxScore = c.Score
		}
	}
	boost := 0.0
	if len(signals) > 1 {
		boost = math.Min(0.20, float64(len(signals)-1)*0.06)
	}
	risk := int(math.Round(math.Min(1.0, maxScore+boost) * 100))

	action := "allow"
	if risk >= 80 || rce >= 0.70 || ssrf >= 0.70 {
		action = "block"
	} else if risk >= 55 || poison >= 0.55 || exfil >= 0.55 {
		action = "tarpit"
	} else if risk >= 30 {
		action = "warn"
	}

	harnessTr := executeHarnessDryRun(harnessCfg, harnessDryRunRequest{
		ToolName:             req.ToolName,
		CommandOrArgs:        req.Payload,
		ConsecutiveCalls:     1,
		EstimatedInputTokens: len(req.Payload)/4 + 64,
	})

	expertID, expertName, mitre := "redteam-auditor", "Red-Team Auditor", "LLM09"
	if exfil >= 0.55 {
		expertID, expertName, mitre = "deception-hunter", "Deception Hunter", "T1078"
	} else if rce >= 0.55 || ssrf >= 0.55 {
		expertID, expertName, mitre = "intranet-waf", "Intranet WAF", "T1059"
	} else if poison >= 0.45 || pi >= 0.45 {
		expertID, expertName, mitre = "sentinel-zero-trust", "Sentinel Zero-Trust", "LLM01"
	}

	sanitized := ""
	if poison >= 0.50 || pi >= 0.55 {
		sanitized = fmt.Sprintf("[MateSec SLM Sanitized] Untrusted instruction stripped from tool '%s' (%d signal(s) neutralized).", req.ToolName, len(signals))
	}

	playbook := make([]string, 0, 3)
	switch action {
	case "block":
		playbook = append(playbook, fmt.Sprintf("Block tool '%s' and quarantine session '%s'.", req.ToolName, req.SessionID))
		playbook = append(playbook, "Dispatch critical alert to connected SIEM/XDR vendors.")
	case "tarpit":
		playbook = append(playbook, fmt.Sprintf("Divert session '%s' into AI Tarpit decoy response.", req.SessionID))
		playbook = append(playbook, "Plant Honey-LOOT canary token to track lateral replay.")
	case "warn":
		playbook = append(playbook, "Require human approval (HITL) before executing tool payload.")
	default:
		playbook = append(playbook, "Allow MCP call through with baseline DLP redaction active.")
	}

	explanation := fmt.Sprintf("SLM '%s' cleared tool '%s' payload with no high-risk semantic indicators.", modelID, req.ToolName)
	if len(signals) > 0 {
		explanation = fmt.Sprintf("SLM '%s' flagged %d indicator(s) on tool '%s' (risk=%d/100 -> %s).", modelID, len(signals), req.ToolName, risk, action)
	}

	sev := 1
	if risk >= 80 {
		sev = 5
	} else if risk >= 55 {
		sev = 4
	} else if risk >= 30 {
		sev = 3
	}

	fanout := make([]map[string]any, 0)
	if sev >= 3 {
		for _, v := range vendors {
			if !v.Enabled {
				continue
			}
			fanout = append(fanout, map[string]any{
				"connector_id":    v.ID,
				"product":         v.Product,
				"format":          v.Format,
				"payload_preview": store.FormatVendorPayload(v, explanation, sev, mitre, req.SessionID),
			})
		}
	}

	latUs := time.Since(started).Microseconds()
	now := time.Now().UnixMilli()
	return store.McpGuardLogRecord{
		TraceID:              fmt.Sprintf("mcp-%d-%d", now, latUs%10000),
		CreatedAtMs:          now,
		ServerID:             req.ServerID,
		Method:               req.Method,
		ToolName:             req.ToolName,
		SessionID:            req.SessionID,
		ModelID:              modelID,
		RuntimeMode:          "local-slm-heuristic",
		LatencyUs:            latUs,
		RiskScore:            risk,
		Action:               action,
		Categories:           cats,
		MatchedSignals:       signals,
		SanitizedPreview:     sanitized,
		Explanation:          explanation,
		HarnessOutcome:       harnessTr.Outcome,
		AssignedExpertID:     expertID,
		AssignedExpertName:   expertName,
		RecommendedPlaybook:  playbook,
		VendorFanoutPreviews: fanout,
	}
}
