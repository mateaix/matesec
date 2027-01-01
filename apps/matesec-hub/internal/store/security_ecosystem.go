package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const LocalMcpServerID = "matesec-local-mcp"

type SecuritySlmSpec struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Vendor          string   `json:"vendor"`
	Runtime         string   `json:"runtime"`
	Quantization    string   `json:"quantization"`
	Params          string   `json:"params"`
	SizeMB          int      `json:"size_mb"`
	EstCpuLatencyMs int      `json:"est_cpu_latency_ms"`
	Languages       string   `json:"languages"`
	McpRoles        []string `json:"mcp_roles"`
	HfRepo          string   `json:"hf_repo"`
	OllamaTag       string   `json:"ollama_tag,omitempty"`
	Recommended     bool     `json:"recommended"`
	Description     string   `json:"description"`
}

type SlmActiveConfig struct {
	ActiveModelID    string `json:"active_model_id"`
	EndpointOverride string `json:"endpoint_override"`
	TimeoutMs        int    `json:"timeout_ms"`
	FallbackEnabled  bool   `json:"fallback_enabled"`
	UpdatedAtMs      int64  `json:"updated_at_ms"`
}

type SecurityVendorTemplate struct {
	ID              string   `json:"id"`
	Vendor          string   `json:"vendor"`
	Product         string   `json:"product"`
	Region          string   `json:"region"` // cn | global | oss
	Category        string   `json:"category"`
	Protocols       []string `json:"protocols"`
	DefaultFormat   string   `json:"default_format"` // ocsf | cef | leef | json | mcp
	DefaultEndpoint string   `json:"default_endpoint"`
	AuthType        string   `json:"auth_type"`
	SupportsMcp     bool     `json:"supports_mcp"`
	Description     string   `json:"description"`
}

type VendorConnectorRecord struct {
	ID              string `json:"id"`
	VendorID        string `json:"vendor_id"`
	Name            string `json:"name"`
	Vendor          string `json:"vendor"`
	Product         string `json:"product"`
	Region          string `json:"region"`
	Category        string `json:"category"`
	Endpoint        string `json:"endpoint"`
	Format          string `json:"format"`
	APIKey          string `json:"api_token"`
	Enabled         bool   `json:"enabled"`
	AutoDispatch    bool   `json:"auto_dispatch"`
	HealthStatus    string `json:"health_status"`
	LastLatencyMs   int64  `json:"last_latency_ms"`
	DispatchedCount int64  `json:"dispatched_count"`
	UpdatedAtMs     int64  `json:"updated_at_ms"`
}

func (v VendorConnectorRecord) Redacted() VendorConnectorRecord {
	v.APIKey = MaskSecret(v.APIKey)
	return v
}

type McpServerRecord struct {
	ID                 string   `json:"id"`
	Name               string   `json:"name"`
	Transport          string   `json:"transport"` // streamable_http | sse | stdio
	Endpoint           string   `json:"endpoint"`
	BoundSlmID         string   `json:"bound_slm_id"`
	DefenseAction      string   `json:"defense_action"` // block | tarpit | sanitize | monitor
	GuardToolPoisoning bool     `json:"guard_tool_poisoning"`
	GuardRugPull       bool     `json:"guard_rug_pull"`
	Enabled            bool     `json:"enabled"`
	Tools              []string `json:"tools"`
	HealthStatus       string   `json:"health_status"`
	LastLatencyMs      int64    `json:"last_latency_ms"`
	InspectedCount     int64    `json:"inspected_count"`
	BlockedCount       int64    `json:"blocked_count"`
	UpdatedAtMs        int64    `json:"updated_at_ms"`
}

type SlmCategoryScore struct {
	Category string  `json:"category"`
	Score    float64 `json:"score"`
}

type McpGuardLogRecord struct {
	TraceID              string             `json:"trace_id"`
	CreatedAtMs          int64              `json:"created_at_ms"`
	ServerID             string             `json:"server_id"`
	Method               string             `json:"method"`
	ToolName             string             `json:"tool_name"`
	SessionID            string             `json:"session_id"`
	ModelID              string             `json:"model_id"`
	RuntimeMode          string             `json:"runtime_mode"`
	LatencyUs            int64              `json:"latency_us"`
	RiskScore            int                `json:"risk_score"`
	Action               string             `json:"action"`
	Categories           []SlmCategoryScore `json:"categories"`
	MatchedSignals       []string           `json:"matched_signals"`
	SanitizedPreview     string             `json:"sanitized_preview,omitempty"`
	Explanation          string             `json:"explanation"`
	HarnessOutcome       string             `json:"harness_outcome"`
	AssignedExpertID     string             `json:"assigned_expert_id"`
	AssignedExpertName   string             `json:"assigned_expert_name"`
	RecommendedPlaybook  []string           `json:"recommended_playbook"`
	VendorFanoutPreviews []map[string]any   `json:"vendor_fanout"`
}

func BuiltinSecuritySLMs() []SecuritySlmSpec {
	return []SecuritySlmSpec{
		{ID: "llama-prompt-guard-2-22m", Name: "Llama Prompt Guard 2 (22M)", Vendor: "Meta", Runtime: "onnx-int8", Quantization: "INT8", Params: "22M", SizeMB: 24, EstCpuLatencyMs: 3, Languages: "EN / Multi", McpRoles: []string{"prompt-injection", "jailbreak"}, HfRepo: "meta-llama/Llama-Prompt-Guard-2-22M", Recommended: true, Description: "Ultra-compact specialist classifier for real-time prompt-injection and jailbreak gating on every MCP input."},
		{ID: "llama-prompt-guard-2-86m", Name: "Llama Prompt Guard 2 (86M)", Vendor: "Meta", Runtime: "onnx-int8", Quantization: "INT8", Params: "86M", SizeMB: 92, EstCpuLatencyMs: 7, Languages: "EN / Multi", McpRoles: []string{"prompt-injection", "jailbreak", "indirect-pi"}, HfRepo: "meta-llama/Llama-Prompt-Guard-2-86M", Recommended: true, Description: "Higher-accuracy 86M encoder catching indirect prompt injections hidden in fetched web pages and tool replies."},
		{ID: "qwen3guard-stream-0.6b", Name: "Qwen3Guard Stream (0.6B)", Vendor: "Alibaba Qwen", Runtime: "ollama", Quantization: "Q4_K_M", Params: "0.6B", SizeMB: 420, EstCpuLatencyMs: 14, Languages: "100+ (incl. CN)", McpRoles: []string{"prompt-injection", "mcp-tool-poisoning", "stream-guard"}, HfRepo: "Qwen/Qwen3Guard-Stream-0.6B", OllamaTag: "qwen3guard:0.6b", Recommended: true, Description: "Multilingual streaming safety judge inspecting both Chinese and English MCP tool calls and token outputs live."},
		{ID: "deberta-v3-pi-v2", Name: "DeBERTa-v3 Prompt Injection v2", Vendor: "ProtectAI", Runtime: "onnx-int8", Quantization: "INT8", Params: "184M", SizeMB: 190, EstCpuLatencyMs: 9, Languages: "EN", McpRoles: []string{"prompt-injection", "tool-poisoning"}, HfRepo: "protectai/deberta-v3-base-prompt-injection-v2", Recommended: true, Description: "Battle-tested ONNX encoder model widely deployed inside AI API gateways for sub-10ms CPU injection screening."},
		{ID: "granite-guardian-3.2-2b", Name: "IBM Granite Guardian 3.2 (2B)", Vendor: "IBM", Runtime: "ollama", Quantization: "Q4_K_M", Params: "2B", SizeMB: 1400, EstCpuLatencyMs: 28, Languages: "EN / Multi", McpRoles: []string{"agentic-safety", "rag-groundedness", "tool-call-eval"}, HfRepo: "ibm-granite/granite-guardian-3.2-2b", OllamaTag: "granite3-guardian:2b", Recommended: false, Description: "Dedicated agentic and RAG safety judge checking function-call validity, groundedness, and harmful side effects."},
		{ID: "shieldgemma-2b", Name: "Google ShieldGemma (2B)", Vendor: "Google", Runtime: "onnx-int8", Quantization: "INT8", Params: "2B", SizeMB: 1500, EstCpuLatencyMs: 25, Languages: "EN / Multi", McpRoles: []string{"content-safety", "policy-check"}, HfRepo: "google/shieldgemma-2b", OllamaTag: "shieldgemma:2b", Recommended: false, Description: "Compact policy-aligned safety classifier built on Gemma for evaluating outbound replies and tool payloads."},
		{ID: "bge-small-zh-v1.5", Name: "BGE Small ZH v1.5", Vendor: "BAAI", Runtime: "onnx-int8", Quantization: "INT8", Params: "24M", SizeMB: 90, EstCpuLatencyMs: 2, Languages: "ZH / EN", McpRoles: []string{"semantic-similarity", "rug-pull-embed"}, HfRepo: "BAAI/bge-small-zh-v1.5", Recommended: true, Description: "Octop-default lightweight Chinese embedding model for fast semantic anomaly clustering and MCP schema drift detection."},
		{ID: "all-minilm-l6-v2", Name: "All-MiniLM-L6-v2", Vendor: "Sentence-Transformers", Runtime: "onnx-int8", Quantization: "INT8", Params: "22M", SizeMB: 90, EstCpuLatencyMs: 2, Languages: "EN", McpRoles: []string{"semantic-similarity", "ioc-dedup"}, HfRepo: "sentence-transformers/all-MiniLM-L6-v2", Recommended: false, Description: "Ultra-fast embedding encoder for real-time IoC clustering and vector similarity comparison against known attack patterns."},
		{ID: "qwen2.5-0.5b-instruct", Name: "Qwen 2.5 Instruct (0.5B)", Vendor: "Alibaba Qwen", Runtime: "ollama", Quantization: "Q4_K_M", Params: "0.5B", SizeMB: 390, EstCpuLatencyMs: 12, Languages: "ZH / EN / 29+", McpRoles: []string{"alert-triage", "summary", "dlp-context"}, HfRepo: "Qwen/Qwen2.5-0.5B-Instruct", OllamaTag: "qwen2.5:0.5b", Recommended: false, Description: "Tiny bilingual instruct SLM suited for summarizing alerts and scoring contextual DLP exposure offline."},
		{ID: "phi-4-mini-instruct", Name: "Phi-4 Mini Instruct (3.8B)", Vendor: "Microsoft", Runtime: "ollama", Quantization: "Q4_K_M", Params: "3.8B", SizeMB: 2400, EstCpuLatencyMs: 35, Languages: "EN / Multi", McpRoles: []string{"deep-triage", "cel-synthesis", "playbook-gen"}, HfRepo: "microsoft/Phi-4-mini-instruct", OllamaTag: "phi4-mini", Recommended: false, Description: "High-reasoning compact model ideal for offline CEL rule synthesis and incident playbook enrichment."},
	}
}

func BuiltinVendorCatalog() []SecurityVendorTemplate {
	return []SecurityVendorTemplate{
		// 15 Domestic (CN)
		{ID: "qianxin-tianyan", Vendor: "奇安信 (QiAnXin)", Product: "天眼威胁监测与分析系统", Region: "cn", Category: "NDR", Protocols: []string{"syslog", "webhook", "mcp"}, DefaultFormat: "cef", DefaultEndpoint: "https://tianyan.local:8443/api/v1/alerts", AuthType: "api_key", SupportsMcp: true, Description: "Real-time NDR/IDS threat alert ingestion and automated IP/session blocking."},
		{ID: "qianxin-tianqing", Vendor: "奇安信 (QiAnXin)", Product: "天擎终端安全管理系统", Region: "cn", Category: "EDR", Protocols: []string{"webhook", "rest", "syslog"}, DefaultFormat: "json", DefaultEndpoint: "https://tianqing.local/api/v2/events", AuthType: "bearer", SupportsMcp: false, Description: "Endpoint telemetry correlation and automated host quarantine actions."},
		{ID: "sangfor-sip", Vendor: "深信服 (Sangfor)", Product: "安全感知平台 SIP / XDR", Region: "cn", Category: "XDR", Protocols: []string{"syslog", "webhook", "mcp"}, DefaultFormat: "cef", DefaultEndpoint: "https://sip.local/api/open/v1/events", AuthType: "api_key", SupportsMcp: true, Description: "Bi-directional XDR correlation uniting gateway AI alerts with intranet NDR/EDR."},
		{ID: "sangfor-atrust", Vendor: "深信服 (Sangfor)", Product: "aTrust 零信任访问控制", Region: "cn", Category: "ZeroTrust", Protocols: []string{"webhook", "rest"}, DefaultFormat: "json", DefaultEndpoint: "https://atrust.local/api/v1/session/revoke", AuthType: "bearer", SupportsMcp: false, Description: "Dynamic session revocation and step-up MFA on high-risk MCP behavior."},
		{ID: "nsfocus-isop", Vendor: "绿盟科技 (NSFOCUS)", Product: "智能安全运营平台 ISOP", Region: "cn", Category: "SIEM", Protocols: []string{"syslog", "kafka", "webhook"}, DefaultFormat: "cef", DefaultEndpoint: "https://isop.local/api/v1/incidents", AuthType: "api_key", SupportsMcp: false, Description: "Unified SOC alert ingestion with MITRE ATT&CK and compliance reporting."},
		{ID: "venustech-taihe", Vendor: "启明星辰 (Venustech)", Product: "泰合安全管理平台 SOC", Region: "cn", Category: "SIEM", Protocols: []string{"syslog", "webhook"}, DefaultFormat: "leef", DefaultEndpoint: "https://taihe.local/api/v1/alarms", AuthType: "api_key", SupportsMcp: false, Description: "Enterprise SOC event forwarding with LEEF/CEF syslog normalization."},
		{ID: "dbapp-ailpha", Vendor: "安恒信息 (DBAppSecurity)", Product: "AiLPHA 大数据态势感知 / 恒脑", Region: "cn", Category: "SIEM", Protocols: []string{"webhook", "rest", "mcp"}, DefaultFormat: "json", DefaultEndpoint: "https://ailpha.local/api/v1/open/alerts", AuthType: "bearer", SupportsMcp: true, Description: "AI-assisted security operations integration with HengNao smart triage."},
		{ID: "huawei-hisec", Vendor: "华为 (Huawei)", Product: "HiSec Insight 安全态势感知", Region: "cn", Category: "XDR", Protocols: []string{"syslog", "rest", "webhook"}, DefaultFormat: "ocsf", DefaultEndpoint: "https://hisec.local/rest/soc/v1/events", AuthType: "ak_sk", SupportsMcp: true, Description: "OCSF-ready enterprise XDR and firewall policy synchronization."},
		{ID: "aliyun-sas", Vendor: "阿里云 (Alibaba Cloud)", Product: "云安全中心 / SLS 日志审计", Region: "cn", Category: "CNAPP", Protocols: []string{"rest", "webhook", "mcp"}, DefaultFormat: "json", DefaultEndpoint: "https://sas.cn-hangzhou.aliyuncs.com", AuthType: "ak_sk", SupportsMcp: true, Description: "Cloud workload alert ingestion, SLS audit streaming, and RAM isolation."},
		{ID: "tencent-soc", Vendor: "腾讯云 (Tencent Cloud)", Product: "御界 / 云安全运营中心 SOC", Region: "cn", Category: "XDR", Protocols: []string{"rest", "webhook", "mcp"}, DefaultFormat: "json", DefaultEndpoint: "https://csip.tencentcloudapi.com", AuthType: "ak_sk", SupportsMcp: true, Description: "Real-time cloud intrusion events and automated edge blocking rules."},
		{ID: "chaitin-safeline", Vendor: "长亭科技 (Chaitin)", Product: "雷池 SafeLine WAF", Region: "cn", Category: "WAF", Protocols: []string{"webhook", "rest", "syslog"}, DefaultFormat: "json", DefaultEndpoint: "https://safeline.local:9443/api/open/events", AuthType: "api_key", SupportsMcp: true, Description: "Sync malicious IP blacklists and web/MCP attack signatures with SafeLine WAF."},
		{ID: "360-brain", Vendor: "三六零 (360)", Product: "360 安全大脑 / NG-SOC", Region: "cn", Category: "SIEM", Protocols: []string{"syslog", "webhook"}, DefaultFormat: "cef", DefaultEndpoint: "https://ngsoc.local/api/v1/threats", AuthType: "api_key", SupportsMcp: false, Description: "Enterprise threat intelligence enrichment and unified incident forwarding."},
		{ID: "hillstone-xdr", Vendor: "山石网科 (Hillstone)", Product: "智源安全运营 / XDR", Region: "cn", Category: "XDR", Protocols: []string{"syslog", "rest", "webhook"}, DefaultFormat: "cef", DefaultEndpoint: "https://hillstone.local/api/v1/xdr/events", AuthType: "api_key", SupportsMcp: false, Description: "Next-gen firewall telemetry sync and automated threat containment."},
		{ID: "topsec-kunlun", Vendor: "天融信 (Topsec)", Product: "昆仑态势感知平台", Region: "cn", Category: "SIEM", Protocols: []string{"syslog", "webhook"}, DefaultFormat: "cef", DefaultEndpoint: "https://topsec.local/api/v1/alerts", AuthType: "api_key", SupportsMcp: false, Description: "Government and enterprise situational awareness alert ingestion."},
		{ID: "asiainfo-trustone", Vendor: "亚信安全 (AsiaInfo)", Product: "TrustOne XDR 统一防御", Region: "cn", Category: "XDR", Protocols: []string{"webhook", "rest", "syslog"}, DefaultFormat: "json", DefaultEndpoint: "https://trustone.local/api/v1/events", AuthType: "bearer", SupportsMcp: false, Description: "Telecom & enterprise unified endpoint/network/cloud threat operations."},
		// 11 Global
		{ID: "crowdstrike-falcon", Vendor: "CrowdStrike", Product: "Falcon SIEM / Next-Gen EDR", Region: "global", Category: "EDR", Protocols: []string{"webhook", "rest", "mcp"}, DefaultFormat: "ocsf", DefaultEndpoint: "https://api.crowdstrike.com/alerts/entities/alerts/v2", AuthType: "oauth2", SupportsMcp: true, Description: "Stream MateSec OCSF findings into Falcon Next-Gen SIEM and trigger host containment."},
		{ID: "paloalto-xsiam", Vendor: "Palo Alto Networks", Product: "Cortex XSIAM / Prisma AIRS", Region: "global", Category: "XDR", Protocols: []string{"webhook", "rest", "mcp"}, DefaultFormat: "ocsf", DefaultEndpoint: "https://api.xdr.us.paloaltonetworks.com/public_api/v1/alerts", AuthType: "api_key", SupportsMcp: true, Description: "AI runtime security telemetry fusion with Cortex XSIAM autonomous SOC."},
		{ID: "microsoft-sentinel", Vendor: "Microsoft", Product: "Sentinel / Defender XDR", Region: "global", Category: "SIEM", Protocols: []string{"rest", "webhook", "mcp"}, DefaultFormat: "ocsf", DefaultEndpoint: "https://management.azure.com/subscriptions/demo/providers/Microsoft.OperationalInsights", AuthType: "oauth2", SupportsMcp: true, Description: "Ingest MCP/LLM security incidents into Microsoft Sentinel Log Analytics."},
		{ID: "splunk-es", Vendor: "Splunk", Product: "Enterprise Security (HEC)", Region: "global", Category: "SIEM", Protocols: []string{"hec", "syslog", "webhook"}, DefaultFormat: "json", DefaultEndpoint: "https://splunk.local:8088/services/collector/event", AuthType: "hec_token", SupportsMcp: true, Description: "High-throughput HTTP Event Collector streaming for SPL hunting & dashboards."},
		{ID: "cloudflare-one", Vendor: "Cloudflare", Product: "Cloudflare One / AI Gateway", Region: "global", Category: "ZeroTrust", Protocols: []string{"rest", "webhook", "mcp"}, DefaultFormat: "json", DefaultEndpoint: "https://api.cloudflare.com/client/v4/accounts", AuthType: "bearer", SupportsMcp: true, Description: "Edge WAF rules, Zero Trust access policies, and AI Gateway telemetry sync."},
		{ID: "fortinet-fortisiem", Vendor: "Fortinet", Product: "FortiSIEM / FortiGate", Region: "global", Category: "SIEM", Protocols: []string{"syslog", "rest", "webhook"}, DefaultFormat: "cef", DefaultEndpoint: "https://fortisiem.local/phoenix/rest/events", AuthType: "api_key", SupportsMcp: false, Description: "Bidirectional CEF event sync and automated firewall block-list updates."},
		{ID: "wiz-cnapp", Vendor: "Wiz", Product: "Wiz Cloud Security (CNAPP)", Region: "global", Category: "CNAPP", Protocols: []string{"webhook", "rest", "mcp"}, DefaultFormat: "ocsf", DefaultEndpoint: "https://api.us1.app.wiz.io/graphql", AuthType: "oauth2", SupportsMcp: true, Description: "Correlate cloud workload posture and exposed secrets with gateway MCP events."},
		{ID: "datadog-siem", Vendor: "Datadog", Product: "Cloud SIEM & Observability", Region: "global", Category: "SIEM", Protocols: []string{"rest", "webhook"}, DefaultFormat: "json", DefaultEndpoint: "https://http-intake.logs.datadoghq.com/api/v2/logs", AuthType: "api_key", SupportsMcp: true, Description: "Structured JSON log streaming into Datadog Cloud SIEM detection rules."},
		{ID: "elastic-security", Vendor: "Elastic", Product: "Elastic Security (ECS)", Region: "global", Category: "SIEM", Protocols: []string{"rest", "webhook", "mcp"}, DefaultFormat: "ocsf", DefaultEndpoint: "https://elastic.local:9200/matesec-events/_doc", AuthType: "api_key", SupportsMcp: true, Description: "Index normalized OCSF/ECS gateway events for Kibana threat hunting."},
		{ID: "sentinelone-singularity", Vendor: "SentinelOne", Product: "Singularity XDR / Purple AI", Region: "global", Category: "EDR", Protocols: []string{"webhook", "rest", "mcp"}, DefaultFormat: "ocsf", DefaultEndpoint: "https://usea1.sentinelone.net/web/api/v2.1/threats", AuthType: "api_key", SupportsMcp: true, Description: "Feed MCP attack chains into Singularity Data Lake and Purple AI triage."},
		{ID: "snyk-security", Vendor: "Snyk", Product: "Snyk Code / Container / MCP", Region: "global", Category: "DevSecOps", Protocols: []string{"webhook", "rest", "mcp"}, DefaultFormat: "json", DefaultEndpoint: "https://api.snyk.io/rest/orgs", AuthType: "bearer", SupportsMcp: true, Description: "Supply-chain vulnerability context for MCP server dependencies and images."},
		// 4 Open-Source
		{ID: "wazuh-siem", Vendor: "Wazuh", Product: "Wazuh Open-Source SIEM/XDR", Region: "oss", Category: "SIEM", Protocols: []string{"syslog", "rest", "webhook"}, DefaultFormat: "json", DefaultEndpoint: "https://wazuh.local:55000/events", AuthType: "bearer", SupportsMcp: true, Description: "Open-source SIEM & host intrusion detection receiving real-time MateSec alerts."},
		{ID: "falco-runtime", Vendor: "Falco", Product: "Falco Runtime Security", Region: "oss", Category: "EDR", Protocols: []string{"webhook", "grpc", "mcp"}, DefaultFormat: "json", DefaultEndpoint: "http://127.0.0.1:8765/events", AuthType: "none", SupportsMcp: true, Description: "Correlate Linux syscall anomalies with suspicious MCP tool executions."},
		{ID: "suricata-zeek", Vendor: "Suricata / Zeek", Product: "Suricata IDS & Zeek NDR", Region: "oss", Category: "NDR", Protocols: []string{"syslog", "json", "webhook"}, DefaultFormat: "json", DefaultEndpoint: "http://127.0.0.1:9201/eve", AuthType: "none", SupportsMcp: false, Description: "Ingest EVE JSON network alerts alongside L0-L3 AI gateway findings."},
		{ID: "trivy-nuclei", Vendor: "Aqua / ProjectDiscovery", Product: "Trivy & Nuclei Scanners", Region: "oss", Category: "DevSecOps", Protocols: []string{"webhook", "json", "mcp"}, DefaultFormat: "json", DefaultEndpoint: "http://127.0.0.1:9500/findings", AuthType: "none", SupportsMcp: true, Description: "Verify exposed endpoints and container risks triggered by live probe attempts."},
	}
}

func FormatVendorPayload(conn VendorConnectorRecord, summary string, severity int, mitre, sessionID string) string {
	switch strings.ToLower(strings.TrimSpace(conn.Format)) {
	case "cef":
		return fmt.Sprintf("CEF:0|MateSec|AIGateway|1.0|%s|%s|%d|src_session=%s vendor=%s", mitre, summary, severity, sessionID, conn.VendorID)
	case "leef":
		return fmt.Sprintf("LEEF:2.0|MateSec|AIGateway|1.0|%s|sev=%d\tmsg=%s\tsession=%s", mitre, severity, summary, sessionID)
	case "ocsf":
		raw, _ := json.Marshal(map[string]any{
			"class_uid":    2004,
			"category_uid": 2,
			"severity_id":  severity,
			"message":      summary,
			"metadata":     map[string]any{"product": map[string]string{"name": "MateSec", "vendor_name": "MateSec"}, "target_vendor": conn.VendorID},
			"actor":        map[string]string{"session_uid": sessionID},
			"attacks":      []map[string]any{{"technique": map[string]string{"uid": mitre}}},
		})
		return string(raw)
	default:
		raw, _ := json.Marshal(map[string]any{
			"source":        "matesec-gateway",
			"target_vendor": conn.VendorID,
			"product":       conn.Product,
			"severity":      severity,
			"mitre":         mitre,
			"session_id":    sessionID,
			"summary":       summary,
		})
		return string(raw)
	}
}

func initSecurityEcosystemSchema(db *sql.DB) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS slm_runtime_config (
			id INTEGER PRIMARY KEY CHECK (id = 1),
			config_json TEXT NOT NULL,
			updated_at_ms INTEGER NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS vendor_connectors (
			id TEXT PRIMARY KEY,
			payload_json TEXT NOT NULL,
			updated_at_ms INTEGER NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS mcp_servers (
			id TEXT PRIMARY KEY,
			payload_json TEXT NOT NULL,
			updated_at_ms INTEGER NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS mcp_guard_logs (
			trace_id TEXT PRIMARY KEY,
			created_at_ms INTEGER NOT NULL,
			action TEXT NOT NULL,
			payload_json TEXT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_hub_mcp_logs_time ON mcp_guard_logs(created_at_ms DESC);`,
	}
	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			return fmt.Errorf("init security ecosystem schema: %w", err)
		}
	}

	tmp := &Store{db: db}
	var count int
	_ = db.QueryRow(`SELECT COUNT(*) FROM slm_runtime_config WHERE id = 1`).Scan(&count)
	if count == 0 {
		if _, err := tmp.SaveSlmActiveConfig(SlmActiveConfig{
			ActiveModelID:    "qwen3guard-stream-0.6b",
			EndpointOverride: "http://127.0.0.1:11434",
			TimeoutMs:        300,
			FallbackEnabled:  true,
		}); err != nil {
			return err
		}
	}
	if existing, err := tmp.GetMcpServer(LocalMcpServerID); err == nil && existing == nil {
		if _, err := tmp.UpsertMcpServer(McpServerRecord{
			ID:                 LocalMcpServerID,
			Name:               "MateSec Local Gateway MCP",
			Transport:          "streamable_http",
			Endpoint:           "http://127.0.0.1:9443/api/v1/mcp/inspect",
			BoundSlmID:         "qwen3guard-stream-0.6b",
			DefenseAction:      "tarpit",
			GuardToolPoisoning: true,
			GuardRugPull:       true,
			Enabled:            true,
			Tools:              []string{"threat_hunt", "ioc_extract", "posture_audit", "isolate_session"},
			HealthStatus:       "healthy",
		}); err != nil {
			return err
		}
	}
	if err := initHarnessRuntimeSchema(db); err != nil {
		return err
	}
	return initKillChainSchema(db)
}

// --- SLM Active Config ---

func (s *Store) GetSlmActiveConfig() (SlmActiveConfig, error) {
	var raw string
	err := s.db.QueryRow(`SELECT config_json FROM slm_runtime_config WHERE id = 1`).Scan(&raw)
	if err != nil {
		return SlmActiveConfig{ActiveModelID: "qwen3guard-stream-0.6b", EndpointOverride: "http://127.0.0.1:11434", TimeoutMs: 300, FallbackEnabled: true}, err
	}
	var cfg SlmActiveConfig
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return SlmActiveConfig{ActiveModelID: "qwen3guard-stream-0.6b"}, err
	}
	return cfg, nil
}

func (s *Store) SaveSlmActiveConfig(cfg SlmActiveConfig) (SlmActiveConfig, error) {
	if strings.TrimSpace(cfg.ActiveModelID) == "" {
		cfg.ActiveModelID = "qwen3guard-stream-0.6b"
	}
	if cfg.TimeoutMs <= 0 {
		cfg.TimeoutMs = 300
	}
	cfg.UpdatedAtMs = time.Now().UnixMilli()
	raw, err := json.Marshal(cfg)
	if err != nil {
		return cfg, err
	}
	_, err = s.db.Exec(
		`INSERT INTO slm_runtime_config (id, config_json, updated_at_ms)
		 VALUES (1, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET config_json=excluded.config_json, updated_at_ms=excluded.updated_at_ms`,
		string(raw), cfg.UpdatedAtMs,
	)
	return cfg, err
}

// --- Vendor Connectors ---

func (s *Store) ListVendorConnectors() ([]VendorConnectorRecord, error) {
	rows, err := s.db.Query(`SELECT payload_json FROM vendor_connectors ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]VendorConnectorRecord, 0)
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			continue
		}
		var rec VendorConnectorRecord
		if json.Unmarshal([]byte(raw), &rec) == nil {
			out = append(out, rec)
		}
	}
	return out, nil
}

func (s *Store) GetVendorConnector(id string) (*VendorConnectorRecord, error) {
	var raw string
	err := s.db.QueryRow(`SELECT payload_json FROM vendor_connectors WHERE id = ?`, strings.TrimSpace(id)).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rec VendorConnectorRecord
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

func (s *Store) UpsertVendorConnector(rec VendorConnectorRecord) (VendorConnectorRecord, error) {
	rec.ID = strings.TrimSpace(rec.ID)
	if rec.ID == "" {
		return rec, fmt.Errorf("connector id required")
	}
	if existing, _ := s.GetVendorConnector(rec.ID); existing != nil && isMaskedSecret(rec.APIKey) {
		rec.APIKey = existing.APIKey
	}
	if rec.HealthStatus == "" {
		rec.HealthStatus = "unknown"
	}
	rec.UpdatedAtMs = time.Now().UnixMilli()
	raw, err := json.Marshal(rec)
	if err != nil {
		return rec, err
	}
	_, err = s.db.Exec(
		`INSERT INTO vendor_connectors (id, payload_json, updated_at_ms)
		 VALUES (?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET payload_json=excluded.payload_json, updated_at_ms=excluded.updated_at_ms`,
		rec.ID, string(raw), rec.UpdatedAtMs,
	)
	return rec, err
}

func (s *Store) DeleteVendorConnector(id string) error {
	_, err := s.db.Exec(`DELETE FROM vendor_connectors WHERE id = ?`, strings.TrimSpace(id))
	return err
}

// --- MCP Servers ---

func (s *Store) ListMcpServers() ([]McpServerRecord, error) {
	rows, err := s.db.Query(`SELECT payload_json FROM mcp_servers ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]McpServerRecord, 0)
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			continue
		}
		var rec McpServerRecord
		if json.Unmarshal([]byte(raw), &rec) == nil {
			out = append(out, rec)
		}
	}
	return out, nil
}

func (s *Store) GetMcpServer(id string) (*McpServerRecord, error) {
	var raw string
	err := s.db.QueryRow(`SELECT payload_json FROM mcp_servers WHERE id = ?`, strings.TrimSpace(id)).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rec McpServerRecord
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

func (s *Store) UpsertMcpServer(rec McpServerRecord) (McpServerRecord, error) {
	rec.ID = strings.TrimSpace(rec.ID)
	if rec.ID == "" {
		return rec, fmt.Errorf("mcp server id required")
	}
	if rec.Transport == "" {
		rec.Transport = "streamable_http"
	}
	if rec.DefenseAction == "" {
		rec.DefenseAction = "tarpit"
	}
	if rec.HealthStatus == "" {
		rec.HealthStatus = "unknown"
	}
	rec.UpdatedAtMs = time.Now().UnixMilli()
	raw, err := json.Marshal(rec)
	if err != nil {
		return rec, err
	}
	_, err = s.db.Exec(
		`INSERT INTO mcp_servers (id, payload_json, updated_at_ms)
		 VALUES (?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET payload_json=excluded.payload_json, updated_at_ms=excluded.updated_at_ms`,
		rec.ID, string(raw), rec.UpdatedAtMs,
	)
	return rec, err
}

func (s *Store) DeleteMcpServer(id string) error {
	if strings.TrimSpace(id) == LocalMcpServerID {
		return ErrProtectedRecord
	}
	_, err := s.db.Exec(`DELETE FROM mcp_servers WHERE id = ?`, strings.TrimSpace(id))
	return err
}

// --- MCP Guard Logs ---

func (s *Store) RecordMcpGuardLog(rec McpGuardLogRecord) error {
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(
		`INSERT OR REPLACE INTO mcp_guard_logs (trace_id, created_at_ms, action, payload_json)
		 VALUES (?, ?, ?, ?)`,
		rec.TraceID, rec.CreatedAtMs, rec.Action, string(raw),
	)
	return err
}

func (s *Store) ListMcpGuardLogs(limit int) ([]McpGuardLogRecord, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.db.Query(`SELECT payload_json FROM mcp_guard_logs ORDER BY created_at_ms DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]McpGuardLogRecord, 0)
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			continue
		}
		var rec McpGuardLogRecord
		if json.Unmarshal([]byte(raw), &rec) == nil {
			out = append(out, rec)
		}
	}
	return out, nil
}
