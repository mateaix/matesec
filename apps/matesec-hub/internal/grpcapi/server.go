// Package grpcapi exposes both:
//   - Real google.golang.org/grpc services registered via ServiceDesc with a
//     JSON gRPC codec (zero protoc dependency), mirroring proto/matesec/v1/*.proto.
//   - HTTP/JSON REST endpoints (/api/v1/*) consumed by the Vue 3 console and
//     `matesec-cli join`.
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
	HubID                 string `json:"hub_id"`
	BundleVerifyingKeyHex string `json:"bundle_verifying_key_hex"`
	LatestBundleETag      string `json:"latest_bundle_etag"`
	HeartbeatIntervalSecs int64  `json:"heartbeat_interval_secs"`
}

type HeartbeatRequest struct {
	AgentID     string            `json:"agent_id"`
	Agent       store.AgentRecord `json:"agent"`
	Metrics     map[string]any    `json:"metrics"`
	TimestampMs int64             `json:"timestamp_ms"`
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
	NotModified     bool                    `json:"not_modified"`
	ETag            string                  `json:"etag"`
	Manifest        *compiler.BundleManifest `json:"manifest,omitempty"`
	VerifyingKeyHex string                  `json:"verifying_key_hex"`
	PayloadTarZst   []byte                  `json:"payload_tar_zst,omitempty"`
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
	panicEnabled bool
	panicMode    string
}

func NewHubServer(hubID string, st *store.Store, comp *compiler.Compiler, emitter *siem.Emitter, initial *compiler.CompiledBundle) *HubServer {
	return &HubServer{
		hubID:        hubID,
		store:        st,
		compiler:     comp,
		siem:         emitter,
		activeBundle: initial,
		commands:     make(map[string][]ControlCommand),
		panicMode:    "block_all",
	}
}

func (h *HubServer) ActiveBundle() *compiler.CompiledBundle {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.activeBundle
}

func (h *HubServer) Register(ctx context.Context, req *RegisterRequest) (*RegisterResponse, error) {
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
	b := h.ActiveBundle()
	return &RegisterResponse{
		AgentID:               rec.AgentID,
		HubID:                 h.hubID,
		BundleVerifyingKeyHex: b.VerifyingKeyHex,
		LatestBundleETag:      b.ETag,
		HeartbeatIntervalSecs: 15,
	}, nil
}

func (h *HubServer) Heartbeat(ctx context.Context, req *HeartbeatRequest) (*HeartbeatResponse, error) {
	rec := req.Agent
	if rec.AgentID == "" {
		rec.AgentID = req.AgentID
	}
	rec.LastHeartbeatMs = time.Now().UnixMilli()
	_ = h.store.UpsertAgent(rec)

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
		accepted++
	}
	return &ReportEventsResponse{
		Accepted:     accepted,
		Rejected:     rejected,
		ServerTimeMs: time.Now().UnixMilli(),
	}, nil
}

func (h *HubServer) PollCommands(ctx context.Context, req *PollCommandsRequest) (*PollCommandsResponse, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	cmds := append([]ControlCommand{}, h.commands[req.AgentID]...)
	cmds = append(cmds, h.commands["*"]...)
	delete(h.commands, req.AgentID)
	delete(h.commands, "*")
	return &PollCommandsResponse{Commands: cmds}, nil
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
		h.mu.RUnlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"hub_id":                h.hubID,
			"defense_mode":          panicMode,
			"panic_enabled":         panicOn,
			"active_bundle_id":      b.Manifest.BundleID,
			"active_bundle_version": b.Manifest.Version,
			"active_bundle_etag":    b.ETag,
			"verifying_key_hex":     b.VerifyingKeyHex,
			"agent_count":           len(agents),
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
		h.panicMode = body.Mode
		h.commands["*"] = append(h.commands["*"], ControlCommand{
			CommandID:     fmt.Sprintf("cmd-%d", time.Now().UnixNano()),
			TargetAgentID: "*",
			Type:          "COMMAND_TYPE_PANIC_TOGGLE",
			PayloadJSON:   fmt.Sprintf(`{"enabled":%t,"mode":%q}`, body.Enabled, body.Mode),
			IssuedAtMs:    time.Now().UnixMilli(),
		})
		h.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"message": fmt.Sprintf("Broadcast panic enabled=%t mode=%s", body.Enabled, body.Mode),
		})
	})

	mux.Handle("/", webui.Handler())
	return mux
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
