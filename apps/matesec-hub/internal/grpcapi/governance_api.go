package grpcapi

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/matesec/matesec-hub/internal/compiler"
	"github.com/matesec/matesec-hub/internal/siem"
	"github.com/matesec/matesec-hub/internal/store"
)

// SetAlertWebhook updates and persists the single-channel real-time alert webhook.
func (h *HubServer) SetAlertWebhook(cfg siem.WebhookConfig) error {
	if h.webhook != nil {
		h.webhook.SetConfig(cfg)
	}
	return h.store.SaveAlertWebhookConfig(store.AlertWebhookRecord{
		URL:          cfg.URL,
		Enabled:      cfg.Enabled,
		MinSeverity:  cfg.MinSeverity,
		CooldownSecs: cfg.CooldownSecs,
	})
}

func (h *HubServer) SetBundleDir(dir string) {
	h.mu.Lock()
	h.bundleDir = strings.TrimSpace(dir)
	h.mu.Unlock()
}

func (h *HubServer) resolvedBundleDir() string {
	h.mu.RLock()
	dir := h.bundleDir
	h.mu.RUnlock()
	if dir != "" {
		return dir
	}
	return "../../bundles/default"
}

func bumpPatchVersion(version string) string {
	parts := strings.Split(strings.TrimSpace(version), ".")
	if len(parts) == 3 {
		if patch, err := strconv.Atoi(parts[2]); err == nil {
			return fmt.Sprintf("%s.%s.%d", parts[0], parts[1], patch+1)
		}
	}
	if version == "" {
		return "1.0.1"
	}
	return version + ".1"
}

func (h *HubServer) registerGovernanceRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/v1/policies/rules", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			rules, err := h.store.ListPolicyRules()
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"rules": rules})
		case http.MethodPost:
			var rec store.PolicyRuleRecord
			if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&rec); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			rec.ID = strings.TrimSpace(rec.ID)
			rec.Expr = strings.TrimSpace(rec.Expr)
			if rec.ID == "" || rec.Expr == "" {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "id and expr are required"})
				return
			}
			if _, _, err := h.compiler.ValidateAndDryRunRule(compiler.CelPolicyRule{
				ID:             rec.ID,
				Name:           rec.Name,
				Priority:       rec.Priority,
				Expr:           rec.Expr,
				Action:         rec.Action,
				IsolateSession: rec.IsolateSession,
				TarpitTemplate: rec.TarpitTemplate,
				Severity:       rec.Severity,
				Description:    rec.Description,
			}, nil); err != nil {
				h.store.RecordAdminAudit("console-admin", "policy.save", rec.ID, "rejected", err.Error())
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			rec.UpdatedAtMs = time.Now().UnixMilli()
			if err := h.store.UpsertPolicyRule(rec); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			h.store.RecordAdminAudit("console-admin", "policy.save", rec.ID, "ok", fmt.Sprintf("action=%s priority=%d enabled=%v", rec.Action, rec.Priority, rec.Enabled))
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "rule": rec})
		default:
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		}
	})

	mux.HandleFunc("/api/v1/policies/rules/", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/api/v1/policies/rules/")
		id = strings.Trim(id, "/")
		if id == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "rule id required"})
			return
		}
		if r.Method != http.MethodDelete {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		if err := h.store.DeletePolicyRule(id); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		h.store.RecordAdminAudit("console-admin", "policy.delete", id, "ok", "rule deleted")
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": id})
	})

	mux.HandleFunc("/api/v1/policies/dryrun", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			Rule   compiler.CelPolicyRule `json:"rule"`
			Sample map[string]any         `json:"sample"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		matched, us, err := h.compiler.ValidateAndDryRunRule(req.Rule, req.Sample)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":          false,
				"matched":     false,
				"duration_us": us,
				"error":       err.Error(),
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":          true,
			"matched":     matched,
			"duration_us": us,
		})
	})

	mux.HandleFunc("/api/v1/policies/publish", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		var body struct {
			Version string `json:"version"`
		}
		_ = json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&body)

		rules, err := h.store.ListPolicyRules()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		active := make([]compiler.CelPolicyRule, 0, len(rules))
		for _, rec := range rules {
			if !rec.Enabled {
				continue
			}
			active = append(active, compiler.CelPolicyRule{
				ID:             rec.ID,
				Name:           rec.Name,
				Priority:       rec.Priority,
				Expr:           rec.Expr,
				Action:         rec.Action,
				IsolateSession: rec.IsolateSession,
				TarpitTemplate: rec.TarpitTemplate,
				Severity:       rec.Severity,
				Description:    rec.Description,
			})
		}
		nextVer := strings.TrimSpace(body.Version)
		if nextVer == "" {
			nextVer = bumpPatchVersion(h.ActiveBundle().Manifest.Version)
		}
		allowEntries, _ := h.store.ListAllowlistEntries()
		allowCfg := compiler.AllowlistConfig{
			IPs:          make([]string, 0),
			PathPrefixes: make([]string, 0),
		}
		for _, ae := range allowEntries {
			switch ae.Kind {
			case "ip":
				allowCfg.IPs = append(allowCfg.IPs, ae.Value)
			case "path_prefix":
				allowCfg.PathPrefixes = append(allowCfg.PathPrefixes, ae.Value)
			}
		}
		compiled, err := h.compiler.CompileWithRulesAndAllowlist(h.resolvedBundleDir(), active, allowCfg, nextVer)
		if err != nil {
			h.store.RecordAdminAudit("console-admin", "bundle.publish", nextVer, "error", err.Error())
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		h.mu.Lock()
		h.activeBundle = compiled
		h.commands["*"] = append(h.commands["*"], ControlCommand{
			CommandID:     fmt.Sprintf("cmd-%d", time.Now().UnixNano()),
			TargetAgentID: "*",
			Type:          "COMMAND_TYPE_RELOAD_BUNDLE",
			PayloadJSON:   fmt.Sprintf(`{"etag":%q,"version":%q}`, compiled.ETag, compiled.Manifest.Version),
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
		h.store.RecordAdminAudit("console-admin", "bundle.publish", compiled.ETag, "ok", fmt.Sprintf("version=%s rules=%d", compiled.Manifest.Version, compiled.RuleCount))
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":              true,
			"version":         compiled.Manifest.Version,
			"etag":            compiled.ETag,
			"rule_count":      compiled.RuleCount,
			"dry_run_summary": compiled.DryRunSummary,
		})
	})

	mux.HandleFunc("/api/v1/policies/allowlist", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			entries, err := h.store.ListAllowlistEntries()
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"entries": entries})
		case http.MethodPost:
			var req struct {
				Kind  string `json:"kind"`
				Value string `json:"value"`
				Note  string `json:"note"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			req.Kind = strings.ToLower(strings.TrimSpace(req.Kind))
			req.Value = strings.TrimSpace(req.Value)
			switch req.Kind {
			case "ip":
				if strings.Contains(req.Value, "/") {
					if _, _, err := net.ParseCIDR(req.Value); err != nil {
						writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid CIDR notation"})
						return
					}
				} else if net.ParseIP(req.Value) == nil {
					writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid IP address"})
					return
				}
			case "path_prefix":
				if !strings.HasPrefix(req.Value, "/") {
					writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "path prefix must start with '/'"})
					return
				}
			default:
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "kind must be 'ip' or 'path_prefix'"})
				return
			}
			rec, err := h.store.AddAllowlistEntry(req.Kind, req.Value, req.Note)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			h.store.RecordAdminAudit("console-admin", "allowlist.add", rec.Value, "ok", fmt.Sprintf("kind=%s note=%s", rec.Kind, rec.Note))
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "entry": rec})
		default:
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		}
	})

	mux.HandleFunc("/api/v1/policies/allowlist/", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/api/v1/policies/allowlist/")
		id = strings.Trim(id, "/")
		if id == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "allowlist id required"})
			return
		}
		if r.Method != http.MethodDelete {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		if err := h.store.DeleteAllowlistEntry(id); err != nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
			return
		}
		h.store.RecordAdminAudit("console-admin", "allowlist.delete", id, "ok", "allowlist entry removed")
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": id})
	})

	mux.HandleFunc("/api/v1/tokens", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			tokens, err := h.store.ListJoinTokens()
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"tokens": tokens})
		case http.MethodPost:
			var req struct {
				Label    string `json:"label"`
				Role     string `json:"role"`
				TTLHours int    `json:"ttl_hours"`
				MaxUses  int    `json:"max_uses"`
			}
			_ = json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req)
			rec, plain, err := h.store.CreateJoinToken(req.Label, req.Role, req.TTLHours, req.MaxUses)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			h.store.RecordAdminAudit("console-admin", "token.create", rec.TokenID, "ok", fmt.Sprintf("label=%s role=%s ttl_h=%d max_uses=%d", rec.Label, rec.Role, req.TTLHours, req.MaxUses))
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":          true,
				"token":       rec,
				"plain_token": plain,
			})
		default:
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		}
	})

	mux.HandleFunc("/api/v1/tokens/", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/api/v1/tokens/")
		id = strings.Trim(id, "/")
		if id == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "token id required"})
			return
		}
		if r.Method != http.MethodDelete {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		if err := h.store.RevokeJoinToken(id); err != nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
			return
		}
		h.store.RecordAdminAudit("console-admin", "token.revoke", id, "ok", "token revoked")
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "revoked": id})
	})

	mux.HandleFunc("/api/v1/agents/", func(w http.ResponseWriter, r *http.Request) {
		rest := strings.TrimPrefix(r.URL.Path, "/api/v1/agents/")
		if rest == "register" || rest == "heartbeat" || rest == "" {
			http.NotFound(w, r)
			return
		}
		if strings.HasSuffix(rest, "/command") {
			if r.Method != http.MethodPost {
				writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
				return
			}
			agentID := strings.TrimSuffix(rest, "/command")
			agentID = strings.Trim(agentID, "/")
			var body struct {
				Type      string `json:"type"`
				SessionID string `json:"session_id"`
				Enabled   *bool  `json:"enabled"`
				Mode      string `json:"mode"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&body); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			cmdType := strings.ToUpper(strings.TrimSpace(body.Type))
			payload := map[string]any{}
			switch cmdType {
			case "RELOAD_BUNDLE", "COMMAND_TYPE_RELOAD_BUNDLE":
				cmdType = "COMMAND_TYPE_RELOAD_BUNDLE"
				payload["etag"] = h.ActiveBundle().ETag
			case "PANIC_TOGGLE", "COMMAND_TYPE_PANIC_TOGGLE":
				cmdType = "COMMAND_TYPE_PANIC_TOGGLE"
				enabled := true
				if body.Enabled != nil {
					enabled = *body.Enabled
				}
				mode := body.Mode
				if mode == "" {
					mode = "block_all"
				}
				payload["enabled"] = enabled
				payload["mode"] = mode
			case "SET_MODE", "COMMAND_TYPE_SET_MODE":
				cmdType = "COMMAND_TYPE_SET_MODE"
				mode := strings.ToLower(strings.TrimSpace(body.Mode))
				if mode == "" {
					mode = "monitor"
				}
				if mode != "active" && mode != "monitor" {
					writeJSON(w, http.StatusBadRequest, map[string]any{"error": "mode must be 'active' or 'monitor'"})
					return
				}
				payload["mode"] = mode
			case "ISOLATE_SESSION", "COMMAND_TYPE_ISOLATE_SESSION":
				cmdType = "COMMAND_TYPE_ISOLATE_SESSION"
				if strings.TrimSpace(body.SessionID) == "" {
					writeJSON(w, http.StatusBadRequest, map[string]any{"error": "session_id required"})
					return
				}
				payload["session_id"] = body.SessionID
			default:
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "unsupported command type"})
				return
			}
			h.enqueueCommand(agentID, cmdType, payload)
			payloadRaw, _ := json.Marshal(payload)
			h.store.RecordAdminAudit("console-admin", "agent.command", agentID, "ok", fmt.Sprintf("%s %s", cmdType, string(payloadRaw)))
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "agent_id": agentID, "type": cmdType, "payload": string(payloadRaw)})
			return
		}

		agentID := strings.Trim(rest, "/")
		if r.Method == http.MethodDelete {
			if err := h.store.DeleteAgent(agentID); err != nil {
				writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
				return
			}
			h.mu.Lock()
			delete(h.agentMetrics, agentID)
			delete(h.commands, agentID)
			h.mu.Unlock()
			h.store.RecordAdminAudit("console-admin", "agent.delete", agentID, "ok", "agent removed")
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": agentID})
			return
		}
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
	})

	mux.HandleFunc("/api/v1/audit/logs", func(w http.ResponseWriter, r *http.Request) {
		limit := 50
		if q := r.URL.Query().Get("limit"); q != "" {
			if v, err := strconv.Atoi(q); err == nil && v > 0 && v <= 500 {
				limit = v
			}
		}
		logs, err := h.store.ListAdminAuditLogs(limit)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"logs": logs})
	})

	mux.HandleFunc("/api/v1/bundles/download", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		etag := strings.TrimSpace(r.URL.Query().Get("etag"))
		if etag == "" {
			etag = h.ActiveBundle().ETag
		}
		arch, err := h.store.GetBundleArchive(etag)
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "bundle archive not found"})
			return
		}
		safeVer := strings.Map(func(c rune) rune {
			if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' {
				return c
			}
			return '_'
		}, arch.Version)
		if safeVer == "" {
			safeVer = "bundle"
		}
		w.Header().Set("Content-Type", "application/zstd")
		w.Header().Set("ETag", arch.ETag)
		w.Header().Set("X-MateSec-SHA256", arch.SHA256)
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="matesec-bundle-%s.tar.zst"`, safeVer))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(arch.ArchiveBlob)
	})

	mux.HandleFunc("/api/v1/bundles/rollback", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
			return
		}
		var req struct {
			ETag string `json:"etag"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		targetETag := strings.TrimSpace(req.ETag)
		if targetETag == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "etag is required"})
			return
		}
		arch, err := h.store.GetBundleArchive(targetETag)
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "bundle archive not found"})
			return
		}
		var policies []compiler.CelPolicyRule
		_ = json.Unmarshal([]byte(arch.PoliciesJSON), &policies)
		restored := &compiler.CompiledBundle{
			Manifest: compiler.BundleManifest{
				BundleID:  arch.BundleID,
				Version:   arch.Version,
				SHA256:    arch.SHA256,
				Signature: arch.SignatureHex,
			},
			ETag:            arch.ETag,
			VerifyingKeyHex: h.compiler.VerifyingKeyHex(),
			ArchiveBytes:    arch.ArchiveBlob,
			RuleCount:       arch.RuleCount,
			Policies:        policies,
		}
		h.mu.Lock()
		h.activeBundle = restored
		h.commands["*"] = append(h.commands["*"], ControlCommand{
			CommandID:     fmt.Sprintf("cmd-%d", time.Now().UnixNano()),
			TargetAgentID: "*",
			Type:          "COMMAND_TYPE_RELOAD_BUNDLE",
			PayloadJSON:   fmt.Sprintf(`{"etag":%q,"version":%q,"rollback":true}`, restored.ETag, restored.Manifest.Version),
			IssuedAtMs:    time.Now().UnixMilli(),
		})
		h.mu.Unlock()
		h.store.RecordAdminAudit("console-admin", "bundle.rollback", restored.ETag, "ok", fmt.Sprintf("version=%s rules=%d", restored.Manifest.Version, restored.RuleCount))
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":         true,
			"etag":       restored.ETag,
			"version":    restored.Manifest.Version,
			"rule_count": restored.RuleCount,
		})
	})

	mux.HandleFunc("/api/v1/alerts/webhook", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			cfg := siem.WebhookConfig{MinSeverity: 4, CooldownSecs: 60}
			if h.webhook != nil {
				cfg = h.webhook.Config()
			}
			writeJSON(w, http.StatusOK, map[string]any{"config": cfg})
		case http.MethodPut, http.MethodPost:
			var cfg siem.WebhookConfig
			if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&cfg); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			cfg.URL = strings.TrimSpace(cfg.URL)
			if cfg.URL != "" && !strings.HasPrefix(cfg.URL, "http://") && !strings.HasPrefix(cfg.URL, "https://") {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "webhook url must start with http:// or https://"})
				return
			}
			if err := h.SetAlertWebhook(cfg); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			h.store.RecordAdminAudit("console-admin", "webhook.update", cfg.URL, "ok", fmt.Sprintf("enabled=%v min_sev=%d cooldown=%ds", cfg.Enabled, cfg.MinSeverity, cfg.CooldownSecs))
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "config": h.webhook.Config()})
		default:
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		}
	})

	mux.HandleFunc("/api/v1/alerts/webhook/test", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
			return
		}
		if h.webhook == nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "webhook notifier unavailable"})
			return
		}
		if err := h.webhook.SendTest(r.Context()); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		h.store.RecordAdminAudit("console-admin", "webhook.test", h.webhook.Config().URL, "ok", "test alert delivered")
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("/api/v1/audit/export", func(w http.ResponseWriter, r *http.Request) {
		logs, err := h.store.ListAdminAuditLogs(500)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		events, _ := h.store.RecentEvents(500)
		bundle := h.ActiveBundle()
		payload := map[string]any{
			"exported_at":    time.Now().UTC().Format(time.RFC3339),
			"hub_id":         h.hubID,
			"bundle_version": bundle.Manifest.Version,
			"bundle_etag":    bundle.ETag,
			"admin_audit":    logs,
			"ocsf_events":    events,
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="matesec-audit-%d.json"`, time.Now().Unix()))
		w.WriteHeader(http.StatusOK)
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(payload)
	})
}
