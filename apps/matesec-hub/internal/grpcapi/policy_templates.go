package grpcapi

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/matesec/matesec-hub/internal/compiler"
	"github.com/matesec/matesec-hub/internal/store"
)

// PolicyTemplate describes a battle-tested CEL rule ready for 1-click installation.
type PolicyTemplate struct {
	ID             string `json:"id"`
	Category       string `json:"category"`
	Name           string `json:"name"`
	NameZH         string `json:"name_zh"`
	Priority       int    `json:"priority"`
	Expr           string `json:"expr"`
	Action         string `json:"action"`
	IsolateSession bool   `json:"isolate_session"`
	TarpitTemplate string `json:"tarpit_template"`
	Severity       int    `json:"severity"`
	Description    string `json:"description"`
	DescriptionZH  string `json:"description_zh"`
}

func builtinPolicyTemplates() []PolicyTemplate {
	return []PolicyTemplate{
		{
			ID:             "TPL_SQLI_TRAP",
			Category:       "web",
			Name:           "SQL Injection Tarpit Trap",
			NameZH:         "SQL 注入焦油坑诱捕",
			Priority:       25,
			Expr:           `req_body.contains("union select") || req_body.contains("UNION SELECT") || req_body.contains("or 1=1") || req_body.contains("OR 1=1") || req_path.contains("union%20select")`,
			Action:         "tarpit",
			IsolateSession: true,
			TarpitTemplate: "default_http",
			Severity:       5,
			Description:    "Steers common SQLi probe payloads into a delayed tarpit and isolates the probing session.",
			DescriptionZH:  "将常见 SQL 注入探测请求牵引至延迟焦油坑，并立即隔离攻击会话。",
		},
		{
			ID:             "TPL_PATH_TRAVERSAL",
			Category:       "web",
			Name:           "Path Traversal & Dotenv Block",
			NameZH:         "路径穿越与敏感文件拦截",
			Priority:       18,
			Expr:           `req_path.contains("../") || req_path.contains("..%2f") || req_path.contains("/.env") || req_path.contains("/.git/") || req_path.contains("/etc/passwd")`,
			Action:         "block",
			IsolateSession: true,
			TarpitTemplate: "default_http",
			Severity:       5,
			Description:    "Hard-blocks directory traversal attempts and direct reads of .env, .git, or /etc/passwd.",
			DescriptionZH:  "硬拦截目录穿越请求及对 .env、.git、/etc/passwd 的直接读取。",
		},
		{
			ID:             "TPL_ADMIN_BRUTE",
			Category:       "auth",
			Name:           "Admin Endpoint Brute-Force Slowdown",
			NameZH:         "管理后台爆破拖延",
			Priority:       48,
			Expr:           `req_rate_rpm >= 8 && (req_path.contains("/admin") || req_path.contains("/login") || req_path.contains("/signin"))`,
			Action:         "tarpit",
			IsolateSession: false,
			TarpitTemplate: "login_brute_force",
			Severity:       4,
			Description:    "Redirects rapid credential stuffing on /admin and /login endpoints into a decoy slowdown.",
			DescriptionZH:  "针对 /admin 与 /login 的高频口令爆破，自动牵引至伪造响应拖延。",
		},
		{
			ID:             "TPL_SSRF_INTERNAL",
			Category:       "cloud",
			Name:           "Cloud Metadata & Intranet SSRF Trap",
			NameZH:         "云元数据与内网 SSRF 诱捕",
			Priority:       22,
			Expr:           `req_body.contains("169.254.169.254") || req_body.contains("metadata.google.internal") || mcp_args.contains("169.254.169.254") || mcp_args.contains("100.100.100.200")`,
			Action:         "tarpit",
			IsolateSession: true,
			TarpitTemplate: "ssrf_decoy",
			Severity:       5,
			Description:    "Catches SSRF targeting AWS/GCP/Alibaba Cloud metadata endpoints with fake IAM sinkholes.",
			DescriptionZH:  "捕获指向 AWS/GCP/阿里云元数据地址的 SSRF 攻击，并返回虚假凭据诱饵。",
		},
		{
			ID:             "TPL_DATA_EXFIL",
			Category:       "dlp",
			Name:           "Post-Secret-Read Outbound Block",
			NameZH:         "读取敏感凭据后外发阻断",
			Priority:       15,
			Expr:           `session_read_secret && (mcp_tool == "http_post" || mcp_tool == "curl" || req_body.contains("webhook.site") || req_body.contains("requestbin"))`,
			Action:         "block",
			IsolateSession: true,
			TarpitTemplate: "mcp_exfil_decoy",
			Severity:       5,
			Description:    "Blocks outbound exfiltration requests after a session has touched secrets or credential files.",
			DescriptionZH:  "同一会话读取过敏感凭据后，立即阻断任何向外部 Webhook/接口的数据外发。",
		},
		{
			ID:             "TPL_SHELL_EXEC",
			Category:       "rce",
			Name:           "Dangerous Shell & Reverse Shell Block",
			NameZH:         "高危命令与反弹 Shell 拦截",
			Priority:       12,
			Expr:           `mcp_args.contains("rm -rf") || mcp_args.contains("/dev/tcp/") || req_body.contains("/dev/tcp/") || mcp_args.contains("cat /etc/shadow") || mcp_args.contains("nc -e")`,
			Action:         "block",
			IsolateSession: true,
			TarpitTemplate: "default_http",
			Severity:       5,
			Description:    "Immediately blocks destructive shell commands and reverse shell payload signatures.",
			DescriptionZH:  "即时拦截破坏性 Shell 命令与反弹 Shell 载荷特征并隔离会话。",
		},
	}
}

func (h *HubServer) registerPolicyTemplateRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/v1/policies/templates", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"templates": builtinPolicyTemplates()})
	})

	mux.HandleFunc("/api/v1/policies/templates/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		rest := strings.TrimPrefix(r.URL.Path, "/api/v1/policies/templates/")
		if !strings.HasSuffix(rest, "/install") {
			http.NotFound(w, r)
			return
		}
		tplID := strings.Trim(strings.TrimSuffix(rest, "/install"), "/")
		var found *PolicyTemplate
		for _, tpl := range builtinPolicyTemplates() {
			if tpl.ID == tplID {
				cp := tpl
				found = &cp
				break
			}
		}
		if found == nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "template not found"})
			return
		}
		if _, _, err := h.compiler.ValidateAndDryRunRule(compiler.CelPolicyRule{
			ID:             found.ID,
			Name:           found.Name,
			Priority:       found.Priority,
			Expr:           found.Expr,
			Action:         found.Action,
			IsolateSession: found.IsolateSession,
			TarpitTemplate: found.TarpitTemplate,
			Severity:       found.Severity,
			Description:    found.Description,
		}, nil); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		rec := store.PolicyRuleRecord{
			ID:             found.ID,
			Name:           found.Name,
			Priority:       found.Priority,
			Expr:           found.Expr,
			Action:         found.Action,
			IsolateSession: found.IsolateSession,
			TarpitTemplate: found.TarpitTemplate,
			Severity:       found.Severity,
			Description:    found.Description,
			Enabled:        true,
			Builtin:        false,
			UpdatedAtMs:    time.Now().UnixMilli(),
		}
		if err := h.store.UpsertPolicyRule(rec); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		h.store.RecordAdminAudit("console-admin", "policy.template_install", found.ID, "ok", fmt.Sprintf("category=%s action=%s", found.Category, found.Action))
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "rule": rec})
	})
}
