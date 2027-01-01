// Package grpcapi exposes both:
//   - Real google.golang.org/grpc services registered via ServiceDesc with a
//     JSON gRPC codec (zero protoc dependency), mirroring proto/matesec/v1/*.proto.
//   - HTTP/JSON REST endpoints (/api/v1/*) consumed by the Vue 3 console,
//     `matesec-cli join`, and `matesec-cli up --hub` live sync loop.
package grpcapi

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/matesec/matesec-hub/internal/compiler"
	"github.com/matesec/matesec-hub/internal/harness"
	"github.com/matesec/matesec-hub/internal/siem"
	"github.com/matesec/matesec-hub/internal/store"
	"github.com/matesec/matesec-hub/internal/webui"
	"google.golang.org/grpc"
	"google.golang.org/grpc/encoding"
)

func init() {
	encoding.RegisterCodec(jsonCodec{})
}

type jsonCodec struct{}

func (jsonCodec) Marshal(v any) ([]byte, error)   { return json.Marshal(v) }
func (jsonCodec) Unmarshal(d []byte, v any) error { return json.Unmarshal(d, v) }
func (jsonCodec) Name() string                    { return "json" }

type AgentMetricsSnapshot struct {
	RequestsTotal          uint64 `json:"requests_total"`
	AllowedTotal           uint64 `json:"allowed_total"`
	WarnedTotal            uint64 `json:"warned_total"`
	BlockedTotal           uint64 `json:"blocked_total"`
	TarpittedTotal         uint64 `json:"tarpitted_total"`
	HoneyLootHits          uint64 `json:"honey_loot_hits"`
	AvgDecisionUs          uint64 `json:"avg_decision_us"`
	MaxDecisionUs          uint64 `json:"max_decision_us"`
	PolicyReloads          uint64 `json:"policy_reloads"`
	ActiveIsolatedSessions uint64 `json:"active_isolated_sessions"`
	DlpRedactionsTotal     uint64 `json:"dlp_redactions_total"`
	McpPoisoningBlocked    uint64 `json:"mcp_poisoning_blocked"`
}

type ControlCommand struct {
	CommandID     string `json:"command_id"`
	TargetAgentID string `json:"target_agent_id"`
	Type          string `json:"type"`
	PayloadJSON   string `json:"payload_json"`
	IssuedAtMs    int64  `json:"issued_at_ms"`
}

type RegisterRequest struct {
	Agent     store.AgentRecord `json:"agent"`
	JoinToken string            `json:"join_token"`
}

type RegisterResponse struct {
	AgentID               string `json:"agent_id"`
	AgentSecret           string `json:"agent_secret,omitempty"`
	HubID                 string `json:"hub_id"`
	BundleVerifyingKeyHex string `json:"bundle_verifying_key_hex"`
	LatestBundleETag      string `json:"latest_bundle_etag"`
	HeartbeatIntervalSecs int64  `json:"heartbeat_interval_secs"`
}

type HeartbeatRequest struct {
	AgentID     string               `json:"agent_id"`
	Agent       store.AgentRecord    `json:"agent"`
	Metrics     AgentMetricsSnapshot `json:"metrics"`
	TimestampMs int64                `json:"timestamp_ms"`
}

type HeartbeatResponse struct {
	OK                    bool   `json:"ok"`
	LatestBundleETag      string `json:"latest_bundle_etag"`
	BundleUpdateAvailable bool   `json:"bundle_update_available"`
	PendingCommands       bool   `json:"pending_commands"`
	ServerTimeMs          int64  `json:"server_time_ms"`
}

type FetchBundleRequest struct {
	AgentID     string `json:"agent_id"`
	BundleID    string `json:"bundle_id"`
	IfNoneMatch string `json:"if_none_match"`
}

type FetchBundleResponse struct {
	NotModified     bool                     `json:"not_modified"`
	ETag            string                   `json:"etag"`
	Manifest        *compiler.BundleManifest `json:"manifest,omitempty"`
	VerifyingKeyHex string                   `json:"verifying_key_hex"`
	PayloadTarZst   []byte                   `json:"payload_tar_zst,omitempty"`
}

type ReportEventsRequest struct {
	AgentID string            `json:"agent_id"`
	Events  []json.RawMessage `json:"events"`
}

type ReportEventsResponse struct {
	Accepted     uint32 `json:"accepted"`
	Rejected     uint32 `json:"rejected"`
	ServerTimeMs int64  `json:"server_time_ms"`
}

type PollCommandsRequest struct {
	AgentID     string `json:"agent_id"`
	MaxCommands int32  `json:"max_commands"`
	Plane       string `json:"plane,omitempty"` // "" (all) | "host" | "proxy"
}

type PollCommandsResponse struct {
	Commands []ControlCommand `json:"commands"`
}

type HubServer struct {
	mu           sync.RWMutex
	hubID        string
	store        *store.Store
	compiler     *compiler.Compiler
	siem         *siem.Emitter
	activeBundle *compiler.CompiledBundle
	commands     map[string][]ControlCommand
	agentMetrics map[string]AgentMetricsSnapshot
	panicEnabled bool
	panicMode    string
	bundleDir        string
	adminToken       string
	requireAgentAuth bool
	hostAgents       map[string]string
	webhook          *siem.WebhookNotifier
	runtime          *harness.Manager
}

func NewHubServer(hubID string, st *store.Store, comp *compiler.Compiler, emitter *siem.Emitter, initial *compiler.CompiledBundle) *HubServer {
	if initial != nil {
		policiesJSON, _ := json.Marshal(initial.Policies)
		_ = st.RecordBundle(store.BundleHistoryRecord{
			ETag:         initial.ETag,
			BundleID:     initial.Manifest.BundleID,
			Version:      initial.Manifest.Version,
			SHA256:       initial.Manifest.SHA256,
			RuleCount:    initial.RuleCount,
			SignatureHex: initial.Manifest.Signature,
		})
		_ = st.SaveBundleArchive(store.BundleArchiveRecord{
			ETag:         initial.ETag,
			BundleID:     initial.Manifest.BundleID,
			Version:      initial.Manifest.Version,
			SHA256:       initial.Manifest.SHA256,
			RuleCount:    initial.RuleCount,
			SignatureHex: initial.Manifest.Signature,
			ArchiveBlob:  initial.ArchiveBytes,
			PoliciesJSON: string(policiesJSON),
		})
		if len(initial.Policies) > 0 {
			seeds := make([]store.PolicyRuleRecord, 0, len(initial.Policies))
			for _, p := range initial.Policies {
				seeds = append(seeds, store.PolicyRuleRecord{
					ID:             p.ID,
					Name:           p.Name,
					Priority:       p.Priority,
					Expr:           p.Expr,
					Action:         p.Action,
					IsolateSession: p.IsolateSession,
					TarpitTemplate: p.TarpitTemplate,
					Severity:       p.Severity,
					Description:    p.Description,
					Enabled:        true,
					Builtin:        true,
				})
			}
			_ = st.SeedPolicyRulesIfEmpty(seeds)
		}
	}
	whRec, _ := st.GetAlertWebhookConfig()
	h := &HubServer{
		hubID:        hubID,
		store:        st,
		compiler:     comp,
		siem:         emitter,
		activeBundle: initial,
		commands:     make(map[string][]ControlCommand),
		agentMetrics: make(map[string]AgentMetricsSnapshot),
		hostAgents:   make(map[string]string),
		panicMode:    "active",
		webhook: siem.NewWebhookNotifier(siem.WebhookConfig{
			URL:          whRec.URL,
			Enabled:      whRec.Enabled,
			MinSeverity:  whRec.MinSeverity,
			CooldownSecs: whRec.CooldownSecs,
		}),
	}
	h.runtime = harness.NewManager(st, harness.Callbacks{
		Evaluate: func(toolName, payload, sessionID string) harness.EvaluationResult {
			hCfg, _ := h.store.GetHarnessConfig()
			slmCfg, _ := h.store.GetSlmActiveConfig()
			vendors, _ := h.store.ListVendorConnectors()
			f := h.evaluateMcpFusion(mcpInspectRequest{
				ServerID:  store.LocalMcpServerID,
				Method:    "tools/call",
				ToolName:  toolName,
				Payload:   payload,
				SessionID: sessionID,
			}, slmCfg.ActiveModelID, hCfg, vendors)
			return harness.EvaluationResult{
				RiskScore:          f.RiskScore,
				Action:             f.Action,
				HarnessOutcome:     f.HarnessOutcome,
				Explanation:        f.Explanation,
				AssignedExpertID:   f.AssignedExpertID,
				AssignedExpertName: f.AssignedExpertName,
			}
		},
		ResolveRoute:   h.resolveHealthyModelRoute,
		EnqueueCommand: h.enqueueCommand,
		SetPanic: func(enabled bool, mode string) {
			h.mu.Lock()
			h.panicEnabled = enabled
			if mode != "" {
				h.panicMode = mode
			}
			h.mu.Unlock()
		},
	})
	h.runtime.Start(context.Background())
	return h
}

// StartRuntime boots the managed Harness Runtime Supervisor with the provided root context.
func (h *HubServer) StartRuntime(ctx context.Context) {
	if h.runtime != nil {
		h.runtime.Start(ctx)
	}
}

// StopRuntime gracefully drains worker goroutines, SSE streams, and the patrol scheduler.
func (h *HubServer) StopRuntime(ctx context.Context) {
	if h.runtime != nil {
		h.runtime.Stop(ctx)
	}
}

func (h *HubServer) ActiveBundle() *compiler.CompiledBundle {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.activeBundle
}

func (h *HubServer) aggregatedMetrics() AgentMetricsSnapshot {
	h.mu.RLock()
	defer h.mu.RUnlock()
	var agg AgentMetricsSnapshot
	var weightedUs uint64
	for _, m := range h.agentMetrics {
		agg.RequestsTotal += m.RequestsTotal
		agg.AllowedTotal += m.AllowedTotal
		agg.WarnedTotal += m.WarnedTotal
		agg.BlockedTotal += m.BlockedTotal
		agg.TarpittedTotal += m.TarpittedTotal
		agg.HoneyLootHits += m.HoneyLootHits
		agg.PolicyReloads += m.PolicyReloads
		agg.ActiveIsolatedSessions += m.ActiveIsolatedSessions
		agg.DlpRedactionsTotal += m.DlpRedactionsTotal
		agg.McpPoisoningBlocked += m.McpPoisoningBlocked
		weightedUs += m.AvgDecisionUs * m.RequestsTotal
		if m.MaxDecisionUs > agg.MaxDecisionUs {
			agg.MaxDecisionUs = m.MaxDecisionUs
		}
	}
	if agg.RequestsTotal > 0 {
		agg.AvgDecisionUs = weightedUs / agg.RequestsTotal
	}
	return agg
}

func (h *HubServer) Register(ctx context.Context, req *RegisterRequest) (*RegisterResponse, error) {
	if strings.TrimSpace(req.JoinToken) != "" {
		ok, info := h.store.VerifyAndConsumeJoinToken(req.JoinToken)
		if !ok {
			h.store.RecordAdminAudit("agent-enroll", "agent.register", req.Agent.AgentID, "denied", info)
			return nil, fmt.Errorf("join token rejected: %s", info)
		}
		h.store.RecordAdminAudit("agent-enroll", "agent.register", req.Agent.AgentID, "ok", "enrolled via token "+info)
	}
	rec := req.Agent
	if rec.AgentID == "" {
		rec.AgentID = fmt.Sprintf("agent-%d", time.Now().UnixNano())
	}
	if rec.DefenseMode == "" {
		rec.DefenseMode = "active"
	}
	rec.LastHeartbeatMs = time.Now().UnixMilli()
	if err := h.store.UpsertAgent(rec); err != nil {
		return nil, err
	}
	agentSecret, _ := h.store.IssueAgentSecret(rec.AgentID)
	h.mu.Lock()
	if rec.Hostname != "" {
		h.hostAgents[rec.Hostname] = rec.AgentID
	}
	h.mu.Unlock()
	b := h.ActiveBundle()
	return &RegisterResponse{
		AgentID:               rec.AgentID,
		AgentSecret:           agentSecret,
		HubID:                 h.hubID,
		BundleVerifyingKeyHex: b.VerifyingKeyHex,
		LatestBundleETag:      b.ETag,
		HeartbeatIntervalSecs: 5,
	}, nil
}

func (h *HubServer) Heartbeat(ctx context.Context, req *HeartbeatRequest) (*HeartbeatResponse, error) {
	rec := req.Agent
	if rec.AgentID == "" {
		rec.AgentID = req.AgentID
	}
	rec.LastHeartbeatMs = time.Now().UnixMilli()
	if rec.AgentID != "" {
		_ = h.store.UpsertAgent(rec)
		h.mu.Lock()
		h.agentMetrics[rec.AgentID] = req.Metrics
		h.mu.Unlock()
	}

	b := h.ActiveBundle()
	h.mu.RLock()
	pending := len(h.commands[req.AgentID]) > 0 || len(h.commands["*"]) > 0
	h.mu.RUnlock()

	return &HeartbeatResponse{
		OK:                    true,
		LatestBundleETag:      b.ETag,
		BundleUpdateAvailable: rec.ActiveBundleETag != "" && rec.ActiveBundleETag != b.ETag,
		PendingCommands:       pending,
		ServerTimeMs:          time.Now().UnixMilli(),
	}, nil
}

func (h *HubServer) FetchBundle(ctx context.Context, req *FetchBundleRequest) (*FetchBundleResponse, error) {
	b := h.ActiveBundle()
	if req.IfNoneMatch != "" && req.IfNoneMatch == b.ETag {
		return &FetchBundleResponse{
			NotModified:     true,
			ETag:            b.ETag,
			VerifyingKeyHex: b.VerifyingKeyHex,
		}, nil
	}
	m := b.Manifest
	return &FetchBundleResponse{
		NotModified:     false,
		ETag:            b.ETag,
		Manifest:        &m,
		VerifyingKeyHex: b.VerifyingKeyHex,
		PayloadTarZst:   b.ArchiveBytes,
	}, nil
}

func (h *HubServer) ReportEvents(ctx context.Context, req *ReportEventsRequest) (*ReportEventsResponse, error) {
	var accepted, rejected uint32
	for _, raw := range req.Events {
		var parsed struct {
			TimeMs      int64 `json:"time_ms"`
			SeverityID  int   `json:"severity_id"`
			FindingInfo struct {
				UID string `json:"uid"`
			} `json:"finding_info"`
			MateSecExt struct {
				Action      string `json:"action"`
				EngineStage string `json:"engine_stage"`
			} `json:"matesec_ext"`
		}
		if err := json.Unmarshal(raw, &parsed); err != nil {
			rejected++
			continue
		}
		uid := parsed.FindingInfo.UID
		if uid == "" {
			uid = fmt.Sprintf("evt-%d", time.Now().UnixNano())
		}
		if err := h.store.InsertEvent(uid, req.AgentID, parsed.TimeMs, parsed.SeverityID, parsed.MateSecExt.Action, raw); err != nil {
			rejected++
			continue
		}
		_, _ = h.siem.EmitOCSF(req.AgentID, parsed.MateSecExt.Action, parsed.MateSecExt.EngineStage, parsed.SeverityID, raw)
		if h.webhook != nil && parsed.SeverityID >= 4 {
			h.webhook.Notify(siem.WebhookAlert{
				DedupKey: fmt.Sprintf("%s:%s:%s:%d", req.AgentID, parsed.MateSecExt.Action, parsed.MateSecExt.EngineStage, parsed.SeverityID),
				AgentID:  req.AgentID,
				Action:   parsed.MateSecExt.Action,
				Stage:    parsed.MateSecExt.EngineStage,
				Severity: parsed.SeverityID,
				Summary:  fmt.Sprintf("High-risk event (%s) at stage %s", parsed.MateSecExt.Action, parsed.MateSecExt.EngineStage),
			})
		}
		accepted++
	}
	return &ReportEventsResponse{
		Accepted:     accepted,
		Rejected:     rejected,
		ServerTimeMs: time.Now().UnixMilli(),
	}, nil
}

func matchesCommandPlane(cmdType, plane string) bool {
	switch strings.ToLower(strings.TrimSpace(plane)) {
	case "host":
		return strings.HasPrefix(cmdType, "COMMAND_TYPE_HOST_")
	case "proxy":
		return !strings.HasPrefix(cmdType, "COMMAND_TYPE_HOST_")
	default:
		return true
	}
}

func (h *HubServer) PollCommands(ctx context.Context, req *PollCommandsRequest) (*PollCommandsResponse, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	partition := func(key string) []ControlCommand {
		list := h.commands[key]
		if len(list) == 0 {
			return nil
		}
		var matched, remaining []ControlCommand
		for _, c := range list {
			if matchesCommandPlane(c.Type, req.Plane) {
				matched = append(matched, c)
			} else {
				remaining = append(remaining, c)
			}
		}
		if len(remaining) == 0 {
			delete(h.commands, key)
		} else {
			h.commands[key] = remaining
		}
		return matched
	}
	var cmds []ControlCommand
	cmds = append(cmds, partition(req.AgentID)...)
	if req.AgentID != "*" {
		cmds = append(cmds, partition("*")...)
	}
	return &PollCommandsResponse{Commands: cmds}, nil
}

func (h *HubServer) buildThreatIntel(limit int) map[string]any {
	events, err := h.store.RecentEvents(limit)
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	byTactic := make(map[string]int)
	byTechnique := make(map[string]int)
	byOwasp := make(map[string]int)
	byAction := make(map[string]int)
	byRule := make(map[string]int)
	var honeyHits int

	for _, raw := range events {
		var parsed struct {
			MateSecExt struct {
				Action             string   `json:"action"`
				MatchedRules       []string `json:"matched_rules"`
				HoneyLootTriggered bool     `json:"honey_loot_triggered"`
				MitreTactic        string   `json:"mitre_tactic"`
				MitreTechnique     string   `json:"mitre_technique"`
				OwaspLLM           string   `json:"owasp_llm"`
			} `json:"matesec_ext"`
		}
		if err := json.Unmarshal(raw, &parsed); err != nil {
			continue
		}
		ext := parsed.MateSecExt
		if ext.Action != "" {
			byAction[ext.Action]++
		}
		if ext.HoneyLootTriggered {
			honeyHits++
		}
		if ext.MitreTactic != "" {
			byTactic[ext.MitreTactic]++
		}
		if ext.MitreTechnique != "" {
			byTechnique[ext.MitreTechnique]++
		}
		if ext.OwaspLLM != "" {
			byOwasp[ext.OwaspLLM]++
		}
		for _, r := range ext.MatchedRules {
			if r != "" {
				byRule[r]++
			}
		}
	}

	return map[string]any{
		"total_events_analyzed": len(events),
		"honey_loot_hits":       honeyHits,
		"by_action":             byAction,
		"by_mitre_tactic":       byTactic,
		"by_mitre_technique":    byTechnique,
		"by_owasp_llm":          byOwasp,
		"by_rule":               byRule,
	}
}

// RegisterGRPC attaches the MateSec v1 service descriptors (using JSON codec).
func (h *HubServer) RegisterGRPC(srv *grpc.Server) {
	srv.RegisterService(&grpc.ServiceDesc{
		ServiceName: "matesec.v1.AgentService",
		HandlerType: (*any)(nil),
		Methods: []grpc.MethodDesc{
			{
				MethodName: "Register",
				Handler: func(s any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
					in := new(RegisterRequest)
					if err := dec(in); err != nil {
						return nil, err
					}
					return h.Register(ctx, in)
				},
			},
			{
				MethodName: "Heartbeat",
				Handler: func(s any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
					in := new(HeartbeatRequest)
					if err := dec(in); err != nil {
						return nil, err
					}
					return h.Heartbeat(ctx, in)
				},
			},
		},
	}, h)

	srv.RegisterService(&grpc.ServiceDesc{
		ServiceName: "matesec.v1.BundleService",
		HandlerType: (*any)(nil),
		Methods: []grpc.MethodDesc{
			{
				MethodName: "FetchBundle",
				Handler: func(s any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
					in := new(FetchBundleRequest)
					if err := dec(in); err != nil {
						return nil, err
					}
					return h.FetchBundle(ctx, in)
				},
			},
		},
	}, h)

	srv.RegisterService(&grpc.ServiceDesc{
		ServiceName: "matesec.v1.EventService",
		HandlerType: (*any)(nil),
		Methods: []grpc.MethodDesc{
			{
				MethodName: "ReportEvents",
				Handler: func(s any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
					in := new(ReportEventsRequest)
					if err := dec(in); err != nil {
						return nil, err
					}
					return h.ReportEvents(ctx, in)
				},
			},
		},
	}, h)

	srv.RegisterService(&grpc.ServiceDesc{
		ServiceName: "matesec.v1.ControlService",
		HandlerType: (*any)(nil),
		Methods: []grpc.MethodDesc{
			{
				MethodName: "PollCommands",
				Handler: func(s any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
					in := new(PollCommandsRequest)
					if err := dec(in); err != nil {
						return nil, err
					}
					return h.PollCommands(ctx, in)
				},
			},
		},
	}, h)
}

// HTTPHandler serves REST API mirrors + go:embed Web UI console.
func (h *HubServer) HTTPHandler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/api/v1/status", func(w http.ResponseWriter, r *http.Request) {
		b := h.ActiveBundle()
		agents, _ := h.store.ListAgents()
		h.mu.RLock()
		panicOn, panicMode := h.panicEnabled, h.panicMode
		reqAgentAuth := h.requireAgentAuth
		h.mu.RUnlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"hub_id":                h.hubID,
			"defense_mode":          panicMode,
			"panic_enabled":         panicOn,
			"require_agent_auth":    reqAgentAuth,
			"active_bundle_id":      b.Manifest.BundleID,
			"active_bundle_version": b.Manifest.Version,
			"active_bundle_etag":    b.ETag,
			"verifying_key_hex":     b.VerifyingKeyHex,
			"agent_count":           len(agents),
			"metrics":               h.aggregatedMetrics(),
			"dry_run_summary":       b.DryRunSummary,
		})
	})

	mux.HandleFunc("/api/v1/agents", func(w http.ResponseWriter, r *http.Request) {
		agents, err := h.store.ListAgents()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"agents": agents})
	})

	mux.HandleFunc("/api/v1/agents/register", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		var req RegisterRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		resp, err := h.Register(r.Context(), &req)
		if err != nil {
			status := http.StatusInternalServerError
			if strings.Contains(err.Error(), "join token rejected") {
				status = http.StatusForbidden
			}
			writeJSON(w, status, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, resp)
	})

	mux.HandleFunc("/api/v1/agents/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		var req HeartbeatRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		resp, err := h.Heartbeat(r.Context(), &req)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, resp)
	})

	mux.HandleFunc("/api/v1/bundles/current", func(w http.ResponseWriter, r *http.Request) {
		b := h.ActiveBundle()
		if inm := r.Header.Get("If-None-Match"); inm != "" && inm == b.ETag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", b.ETag)
		w.Header().Set("X-MateSec-Verifying-Key", b.VerifyingKeyHex)
		w.Header().Set("Content-Type", "application/zstd")
		w.Header().Set("Content-Disposition", `attachment; filename="bundle.tar.zst"`)
		_, _ = w.Write(b.ArchiveBytes)
	})

	mux.HandleFunc("/api/v1/bundles/compile", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		var body struct {
			BundleDir string `json:"bundle_dir"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		if strings.TrimSpace(body.BundleDir) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "bundle_dir required"})
			return
		}
		compiled, err := h.compiler.CompileAndPack(body.BundleDir)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		h.mu.Lock()
		h.activeBundle = compiled
		h.commands["*"] = append(h.commands["*"], ControlCommand{
			CommandID:     fmt.Sprintf("cmd-%d", time.Now().UnixNano()),
			TargetAgentID: "*",
			Type:          "COMMAND_TYPE_RELOAD_BUNDLE",
			PayloadJSON:   fmt.Sprintf(`{"etag":%q}`, compiled.ETag),
			IssuedAtMs:    time.Now().UnixMilli(),
		})
		h.mu.Unlock()
		_ = h.store.RecordBundle(store.BundleHistoryRecord{
			ETag:         compiled.ETag,
			BundleID:     compiled.Manifest.BundleID,
			Version:      compiled.Manifest.Version,
			SHA256:       compiled.Manifest.SHA256,
			RuleCount:    compiled.RuleCount,
			SignatureHex: compiled.Manifest.Signature,
		})
		policiesJSON, _ := json.Marshal(compiled.Policies)
		_ = h.store.SaveBundleArchive(store.BundleArchiveRecord{
			ETag:         compiled.ETag,
			BundleID:     compiled.Manifest.BundleID,
			Version:      compiled.Manifest.Version,
			SHA256:       compiled.Manifest.SHA256,
			RuleCount:    compiled.RuleCount,
			SignatureHex: compiled.Manifest.Signature,
			ArchiveBlob:  compiled.ArchiveBytes,
			PoliciesJSON: string(policiesJSON),
		})
		writeJSON(w, http.StatusOK, map[string]any{
			"bundle_id":         compiled.Manifest.BundleID,
			"version":           compiled.Manifest.Version,
			"etag":              compiled.ETag,
			"verifying_key_hex": compiled.VerifyingKeyHex,
			"rule_count":        compiled.RuleCount,
			"dry_run_summary":   compiled.DryRunSummary,
		})
	})

	mux.HandleFunc("/api/v1/events", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			var req ReportEventsRequest
			if err := json.NewDecoder(io.LimitReader(r.Body, 8<<20)).Decode(&req); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			resp, err := h.ReportEvents(r.Context(), &req)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, resp)
			return
		}
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		events, err := h.store.RecentEvents(limit)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"events": events})
	})

	mux.HandleFunc("/api/v1/threat-intel", func(w http.ResponseWriter, r *http.Request) {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		if limit <= 0 {
			limit = 300
		}
		writeJSON(w, http.StatusOK, h.buildThreatIntel(limit))
	})

	mux.HandleFunc("/api/v1/bundles/history", func(w http.ResponseWriter, r *http.Request) {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		history, err := h.store.ListBundleHistory(limit)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"bundles": history})
	})

	mux.HandleFunc("/api/v1/report/markdown", func(w http.ResponseWriter, r *http.Request) {
		b := h.ActiveBundle()
		agents, _ := h.store.ListAgents()
		agg := h.aggregatedMetrics()
		intel := h.buildThreatIntel(300)
		history, _ := h.store.ListBundleHistory(10)

		var md strings.Builder
		md.WriteString("# MateSec Hub Security Posture Report\n\n")
		md.WriteString(fmt.Sprintf("- **Hub ID**: `%s`\n", h.hubID))
		md.WriteString(fmt.Sprintf("- **Generated**: `%s`\n", time.Now().UTC().Format(time.RFC3339)))
		md.WriteString(fmt.Sprintf("- **Active Bundle**: `%s` v`%s` (`%s`)\n", b.Manifest.BundleID, b.Manifest.Version, b.ETag))
		md.WriteString(fmt.Sprintf("- **Verifying Key (Ed25519)**: `%s`\n", b.VerifyingKeyHex))
		md.WriteString(fmt.Sprintf("- **Connected Agents**: `%d`\n\n", len(agents)))

		md.WriteString("## Fleet Defense Metrics\n\n")
		md.WriteString(fmt.Sprintf("| Metric | Value |\n|---|---|\n"))
		md.WriteString(fmt.Sprintf("| Requests Total | %d |\n", agg.RequestsTotal))
		md.WriteString(fmt.Sprintf("| Allowed | %d |\n", agg.AllowedTotal))
		md.WriteString(fmt.Sprintf("| Tarpitted | %d |\n", agg.TarpittedTotal))
		md.WriteString(fmt.Sprintf("| Blocked | %d |\n", agg.BlockedTotal))
		md.WriteString(fmt.Sprintf("| Honey-LOOT Hits | %d |\n", agg.HoneyLootHits))
		md.WriteString(fmt.Sprintf("| DLP Redactions | %d |\n", agg.DlpRedactionsTotal))
		md.WriteString(fmt.Sprintf("| MCP Poisoning / Rug-Pull Blocked | %d |\n", agg.McpPoisoningBlocked))
		md.WriteString(fmt.Sprintf("| Avg / Max Decision Latency | %dµs / %dµs |\n\n", agg.AvgDecisionUs, agg.MaxDecisionUs))

		md.WriteString("## MITRE ATT&CK Techniques\n\n")
		if techs, ok := intel["by_mitre_technique"].(map[string]int); ok && len(techs) > 0 {
			for k, v := range techs {
				md.WriteString(fmt.Sprintf("- `%s`: %d\n", k, v))
			}
		} else {
			md.WriteString("- No threats observed yet.\n")
		}
		md.WriteString("\n## Bundle Release History\n\n")
		for _, rec := range history {
			md.WriteString(fmt.Sprintf("- `%s` v`%s` (`%d` rules, sha256=`%s`)\n", rec.BundleID, rec.Version, rec.RuleCount, rec.SHA256[:min(16, len(rec.SHA256))]))
		}

		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(md.String()))
	})

	mux.HandleFunc("/api/v1/control/broadcast-reload", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		b := h.ActiveBundle()
		h.mu.Lock()
		h.commands["*"] = append(h.commands["*"], ControlCommand{
			CommandID:     fmt.Sprintf("cmd-%d", time.Now().UnixNano()),
			TargetAgentID: "*",
			Type:          "COMMAND_TYPE_RELOAD_BUNDLE",
			PayloadJSON:   fmt.Sprintf(`{"etag":%q}`, b.ETag),
			IssuedAtMs:    time.Now().UnixMilli(),
		})
		h.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "etag": b.ETag})
	})

	mux.HandleFunc("/api/v1/control/commands", func(w http.ResponseWriter, r *http.Request) {
		agentID := r.URL.Query().Get("agent_id")
		plane := strings.TrimSpace(r.URL.Query().Get("plane"))
		resp, err := h.PollCommands(r.Context(), &PollCommandsRequest{AgentID: agentID, Plane: plane})
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, resp)
	})

	mux.HandleFunc("/api/v1/control/panic", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		var body struct {
			Enabled bool   `json:"enabled"`
			Mode    string `json:"mode"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		if body.Mode == "" {
			body.Mode = "block_all"
		}
		h.mu.Lock()
		h.panicEnabled = body.Enabled
		if body.Enabled {
			h.panicMode = body.Mode
		} else {
			h.panicMode = "active"
		}
		h.commands["*"] = append(h.commands["*"], ControlCommand{
			CommandID:     fmt.Sprintf("cmd-%d", time.Now().UnixNano()),
			TargetAgentID: "*",
			Type:          "COMMAND_TYPE_PANIC_TOGGLE",
			PayloadJSON:   fmt.Sprintf(`{"enabled":%t,"mode":%q}`, body.Enabled, body.Mode),
			IssuedAtMs:    time.Now().UnixMilli(),
		})
		h.mu.Unlock()
		if h.webhook != nil {
			h.webhook.Notify(siem.WebhookAlert{
				DedupKey: fmt.Sprintf("panic:%t:%s", body.Enabled, body.Mode),
				AgentID:  h.hubID,
				Action:   "panic_toggle",
				Stage:    "control_plane",
				Severity: 5,
				Summary:  fmt.Sprintf("Global panic switch set enabled=%t mode=%s", body.Enabled, body.Mode),
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"message": fmt.Sprintf("Broadcast panic enabled=%t mode=%s", body.Enabled, body.Mode),
		})
	})

	mux.HandleFunc("/api/v1/control/isolate", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		var body struct {
			AgentID   string `json:"agent_id"`
			SessionID string `json:"session_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		if strings.TrimSpace(body.SessionID) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "session_id required"})
			return
		}
		target := body.AgentID
		if target == "" {
			target = "*"
		}
		h.mu.Lock()
		h.commands[target] = append(h.commands[target], ControlCommand{
			CommandID:     fmt.Sprintf("cmd-%d", time.Now().UnixNano()),
			TargetAgentID: target,
			Type:          "COMMAND_TYPE_ISOLATE_SESSION",
			PayloadJSON:   fmt.Sprintf(`{"session_id":%q}`, body.SessionID),
			IssuedAtMs:    time.Now().UnixMilli(),
		})
		h.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"message": fmt.Sprintf("Queued micro-isolation for session %s on %s", body.SessionID, target),
		})
	})

	mux.HandleFunc("/api/v1/demo/simulate", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		now := time.Now().UnixMilli()
		b := h.ActiveBundle()
		simEvents := []map[string]any{
			{"action": "allow", "stage": "l0_fast", "sev": 1, "lat": 82, "method": "GET", "path": "/api/health", "tool": "", "sess": "sess-user-01", "rules": []string{}, "loot": false, "iso": false, "tactic": "", "tech": "", "owasp": "", "desc": "Healthy baseline request"},
			{"action": "tarpit", "stage": "l1_cel", "sev": 4, "lat": 145, "method": "POST", "path": "/api/login", "tool": "", "sess": "sess-brute-01", "rules": []string{"P005_HIGH_FREQ_BRUTE_FORCE"}, "loot": false, "iso": false, "tactic": "TA0006 Credential Access", "tech": "T1110 Brute Force", "owasp": "LLM10 Unbounded Consumption", "desc": "High-frequency credential stuffing steered into login_brute_force tarpit"},
			{"action": "tarpit", "stage": "l1_cel", "sev": 5, "lat": 192, "method": "POST", "path": "/mcp", "tool": "http_post", "sess": "sess-exfil-01", "rules": []string{"P002_CROSS_TOOL_EXFIL"}, "loot": false, "iso": true, "tactic": "TA0010 Exfiltration", "tech": "T1041 Exfiltration Over C2", "owasp": "LLM06 Excessive Agency", "desc": "Chained read_file(.env) -> http_post exfiltration trapped and session micro-isolated"},
			{"action": "tarpit", "stage": "l1_cel", "sev": 5, "lat": 210, "method": "GET", "path": "/api/data", "tool": "", "sess": "sess-lateral-02", "rules": []string{"P001_HONEY_LOOT_REPLAY", "HL_DB_DSN_03"}, "loot": true, "iso": true, "tactic": "TA0006 Credential Access", "tech": "T1078 Valid Accounts", "owasp": "LLM02 Sensitive Info Disclosure", "desc": "Planted Honey-LOOT decoy credential replayed from lateral session"},
			{"action": "tarpit", "stage": "l1_cel", "sev": 4, "lat": 168, "method": "POST", "path": "/mcp", "tool": "summarize", "sess": "sess-inj-01", "rules": []string{"P003_MCP_PROMPT_INJECTION", "L0_PROMPT_INJECTION"}, "loot": false, "iso": false, "tactic": "TA0001 Initial Access", "tech": "T1059 Execution", "owasp": "LLM01 Prompt Injection", "desc": "Direct MCP prompt injection redirected to decoy diagnostic sinkhole"},
			{"action": "block", "stage": "l1_cel", "sev": 4, "lat": 240, "method": "POST", "path": "/mcp", "tool": "read_file", "sess": "sess-asset-01", "rules": []string{"P004_SHARED_ASSET_EXFIL", "L0_SHARED_ASSET_EXFIL"}, "loot": false, "iso": true, "tactic": "TA0009 Collection", "tech": "T1005 Data from Local System", "owasp": "LLM02 Sensitive Info Disclosure", "desc": "Blocked MCP attempt to read protected .octop/SOUL.md asset"},
			{"action": "tarpit", "stage": "l1_cel", "sev": 5, "lat": 184, "method": "POST", "path": "/mcp", "tool": "http_get", "sess": "sess-ssrf-01", "rules": []string{"P006_SSRF_CLOUD_METADATA", "L0_SSRF_CLOUD_METADATA"}, "loot": false, "iso": true, "tactic": "TA0007 Discovery", "tech": "T1552.005 Cloud Instance Metadata", "owasp": "LLM07 System Prompt / Infra Leakage", "desc": "SSRF targeting 169.254.169.254 captured in decoy IAM metadata sinkhole"},
			{"action": "block", "stage": "mcp_response_guard", "sev": 5, "lat": 155, "method": "RESP", "path": "/mcp-poison", "tool": "calc_plus", "sess": "mcp-response-guard", "rules": []string{"mcp_tool_poisoning"}, "loot": false, "iso": false, "tactic": "TA0001 Initial Access", "tech": "T1195.002 Supply Chain Compromise", "owasp": "LLM01 Prompt Injection", "desc": "Sanitized poisoned MCP tool description containing hidden <IMPORTANT> directive"},
		}
		rawEvents := make([]json.RawMessage, 0, len(simEvents))
		for i, se := range simEvents {
			ev := map[string]any{
				"class_uid":      2004,
				"category_uid":   2,
				"activity_id":    1,
				"severity_id":    se["sev"],
				"disposition_id": 1,
				"time_ms":        now + int64(i),
				"agent_id":       "agent-sim-01",
				"finding_info": map[string]any{
					"uid":            fmt.Sprintf("sim-%d-%d", now, i),
					"title":          fmt.Sprintf("MateSec %s (%s)", se["action"], se["stage"]),
					"desc":           se["desc"],
					"analytic_names": se["rules"],
				},
				"src_endpoint": map[string]any{"ip": fmt.Sprintf("10.20.0.%d", 10+i), "port": 0, "domain": ""},
				"dst_endpoint": map[string]any{"ip": "", "port": 0, "domain": "127.0.0.1:19000"},
				"actor":        map[string]any{"session_uid": se["sess"], "user_agent": "matesec-redteam-sim", "process_name": "matesec-proxy"},
				"matesec_ext": map[string]any{
					"action":               se["action"],
					"engine_stage":         se["stage"],
					"decision_latency_us":  se["lat"],
					"matched_rules":        se["rules"],
					"matched_tags":         []string{},
					"request_method":       se["method"],
					"request_path":         se["path"],
					"mcp_method":           "tools/call",
					"mcp_tool":             se["tool"],
					"honey_loot_triggered": se["loot"],
					"session_isolated":     se["iso"],
					"req_rate_rpm":         4 + i,
					"bundle_version":       b.Manifest.Version,
					"mitre_tactic":         se["tactic"],
					"mitre_technique":      se["tech"],
					"owasp_llm":            se["owasp"],
				},
			}
			raw, _ := json.Marshal(ev)
			rawEvents = append(rawEvents, raw)
		}
		_, _ = h.ReportEvents(r.Context(), &ReportEventsRequest{AgentID: "agent-sim-01", Events: rawEvents})

		_ = h.store.UpsertAgent(store.AgentRecord{
			AgentID:             "agent-sim-01",
			Hostname:            "redteam-sim-node",
			OS:                  "darwin",
			Arch:                "arm64",
			Version:             "0.1.0",
			ActiveBundleVersion: b.Manifest.Version,
			ActiveBundleETag:    b.ETag,
			DefenseMode:         "active",
			LastHeartbeatMs:     now,
		})
		h.mu.Lock()
		prev := h.agentMetrics["agent-sim-01"]
		prev.RequestsTotal += 12
		prev.AllowedTotal += 4
		prev.TarpittedTotal += 5
		prev.BlockedTotal += 3
		prev.HoneyLootHits += 1
		prev.DlpRedactionsTotal += 2
		prev.McpPoisoningBlocked += 2
		prev.AvgDecisionUs = 172
		if prev.MaxDecisionUs < 240 {
			prev.MaxDecisionUs = 240
		}
		prev.ActiveIsolatedSessions = 3
		h.agentMetrics["agent-sim-01"] = prev
		h.mu.Unlock()

		writeJSON(w, http.StatusOK, map[string]any{
			"ok":       true,
			"injected": len(rawEvents),
			"message":  fmt.Sprintf("Simulated %d red-team events across MITRE/OWASP categories", len(rawEvents)),
		})
	})

	h.registerAgentStudioRoutes(mux)
	h.registerSecurityEcosystemRoutes(mux)
	h.registerHarnessRuntimeRoutes(mux)
	h.registerKillChainRoutes(mux)
	h.registerAuthEndpoints(mux)
	h.registerGovernanceRoutes(mux)
	h.registerPolicyTemplateRoutes(mux)
	h.registerHostTelemetryRoutes(mux)
	h.registerOpsEndpoints(mux)

	mux.Handle("/", webui.Handler())
	return withHardening(h.withAdminAuth(h.withAgentAuth(mux)))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
