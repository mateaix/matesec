package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	OfflineProviderID = "offline-heuristic"
	OfflineModelID    = "matesec-l3-guard"
)

// ErrProtectedRecord is returned when trying to delete a built-in expert, team, or offline provider.
var ErrProtectedRecord = errors.New("cannot delete built-in protected record")

type ExpertRecord struct {
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	Role             string   `json:"role"`
	DefenseMode      string   `json:"defense_mode"`
	HitlPolicy       string   `json:"hitl_policy"`
	DlpEnabled       bool     `json:"dlp_enabled"`
	Description      string   `json:"description"`
	EnabledSkills    []string `json:"enabled_skills"`
	Builtin          bool     `json:"builtin"`
	Enabled          bool     `json:"enabled"`
	AvatarColor      string   `json:"avatar_color"`
	SystemPrompt     string   `json:"system_prompt"`
	ModelProfile     string   `json:"model_profile"`
	ReasoningEffort  string   `json:"reasoning_effort"`
	Temperature      *float64 `json:"temperature,omitempty"`
	MaxIters         *int     `json:"max_iters,omitempty"`
	ToolCallRunLimit *int     `json:"tool_call_run_limit,omitempty"`
	AllowedTools     []string `json:"allowed_tools"`
	McpServers       []string `json:"mcp_servers"`
	Tags             []string `json:"tags"`
	UpdatedAtMs      int64    `json:"updated_at_ms"`
}

type TeamRecord struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Description     string   `json:"description"`
	LeadExpertID    string   `json:"lead_expert_id"`
	MemberExpertIDs []string `json:"member_expert_ids"`
	RoutingStrategy string   `json:"routing_strategy"`
	Builtin         bool     `json:"builtin"`
	Enabled         bool     `json:"enabled"`
	UpdatedAtMs     int64    `json:"updated_at_ms"`
}

type ModelSpec struct {
	ID                string   `json:"id"`
	DisplayName       string   `json:"display_name"`
	Capabilities      []string `json:"capabilities"`
	ContextWindow     int      `json:"context_window"`
	MaxOutputTokens   int      `json:"max_output_tokens"`
	SupportsReasoning bool     `json:"supports_reasoning"`
	ReasoningEfforts  []string `json:"reasoning_efforts"`
	DefaultEffort     string   `json:"default_effort,omitempty"`
}

type ProviderPreset struct {
	ID             string      `json:"id"`
	Name           string      `json:"name"`
	Protocol       string      `json:"protocol"`
	DefaultBaseURL string      `json:"default_base_url"`
	RequiresAPIKey bool        `json:"requires_api_key"`
	Description    string      `json:"description"`
	Category       string      `json:"category"`
	Region         string      `json:"region"`
	APIKeyPrefix   string      `json:"api_key_prefix"`
	DocsURL        string      `json:"docs_url"`
	Tags           []string    `json:"tags"`
	Models         []ModelSpec `json:"models"`
}

type ModelProviderRecord struct {
	ID            string      `json:"id"`
	PresetID      string      `json:"preset_id"`
	Name          string      `json:"name"`
	Protocol      string      `json:"protocol"`
	BaseURL       string      `json:"base_url"`
	APIKey        string      `json:"api_key"`
	Enabled       bool        `json:"enabled"`
	TimeoutMs     int         `json:"timeout_ms"`
	Models        []ModelSpec `json:"models"`
	HealthStatus  string      `json:"health_status"`
	LastLatencyMs int64       `json:"last_latency_ms"`
	LastCheckedMs int64       `json:"last_checked_ms"`
}

type ModelRef struct {
	ProviderID string `json:"provider_id"`
	ModelID    string `json:"model_id"`
}

type ActiveModelPool struct {
	Primary       ModelRef   `json:"primary"`
	Fast          ModelRef   `json:"fast"`
	Embedding     *ModelRef  `json:"embedding,omitempty"`
	FallbackChain []ModelRef `json:"fallback_chain"`
}

type RetryBudget struct {
	Enabled        bool `json:"enabled"`
	MaxRetries     int  `json:"max_retries"`
	InitialDelayMs int  `json:"initial_delay_ms"`
	MaxDelayMs     int  `json:"max_delay_ms"`
}

type RuntimeLimitsConfig struct {
	MaxIters              int         `json:"max_iters"`
	MaxInputTokens        int         `json:"max_input_tokens"`
	Temperature           float64     `json:"temperature"`
	TopP                  float64     `json:"top_p"`
	MaxTokens             int         `json:"max_tokens"`
	ToolCallLimitEnabled  bool        `json:"tool_call_limit_enabled"`
	ToolCallRunLimit      int         `json:"tool_call_run_limit"`
	TurnResumeMaxAttempts int         `json:"turn_resume_max_attempts"`
	ModelRetry            RetryBudget `json:"model_retry"`
	ToolRetry             RetryBudget `json:"tool_retry"`
}

type CompactionConfig struct {
	Enabled         bool    `json:"enabled"`
	ThresholdRatio  float64 `json:"threshold_ratio"`
	KeepRecentTurns int     `json:"keep_recent_turns"`
	AutoSummarize   bool    `json:"auto_summarize"`
}

type ToolGuardRule struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Pattern  string `json:"pattern"`
	Action   string `json:"action"` // allow | confirm | block
	Severity string `json:"severity"`
	Category string `json:"category"`
	Reason   string `json:"reason"`
	Enabled  bool   `json:"enabled"`
}

type HarnessConfig struct {
	RuntimeLimits     RuntimeLimitsConfig `json:"runtime_limits"`
	Compaction        CompactionConfig    `json:"compaction"`
	HitlMode          string              `json:"hitl_mode"`
	SandboxMode       string              `json:"sandbox_mode"`
	CheckpointEnabled bool                `json:"checkpoint_enabled"`
	TelemetryEnabled  bool                `json:"telemetry_enabled"`
	ToolGuardRules    []ToolGuardRule     `json:"tool_guard_rules"`
}

type HarnessTraceStep struct {
	Middleware string `json:"middleware"`
	Status     string `json:"status"`
	Detail     string `json:"detail"`
	LatencyUs  int64  `json:"latency_us"`
}

type HarnessTrace struct {
	TraceID         string             `json:"trace_id"`
	CreatedAtMs     int64              `json:"created_at_ms"`
	Outcome         string             `json:"outcome"`
	BlockedByRule   string             `json:"blocked_by_rule,omitempty"`
	Compacted       bool               `json:"compacted"`
	TotalDurationUs int64              `json:"total_duration_us"`
	Steps           []HarnessTraceStep `json:"steps"`
}

// MaskSecret masks API keys so raw credentials are never leaked in responses.
func MaskSecret(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	runes := []rune(trimmed)
	if len(runes) <= 8 {
		return "••••••••"
	}
	return string(runes[:4]) + "••••" + string(runes[len(runes)-4:])
}

func isMaskedSecret(v string) bool {
	t := strings.TrimSpace(v)
	return t == "" || strings.Contains(t, "••••") || strings.HasPrefix(t, "***")
}

func (p ModelProviderRecord) Redacted() ModelProviderRecord {
	p.APIKey = MaskSecret(p.APIKey)
	return p
}

func f64Ptr(v float64) *float64 { return &v }
func intPtr(v int) *int         { return &v }

func BuiltinExperts() []ExpertRecord {
	now := time.Now().UnixMilli()
	return []ExpertRecord{
		{
			ID:               "sentinel-zero-trust",
			Name:             "Sentinel Zero-Trust",
			Role:             "Zero-Trust AI Gateway Guardian",
			DefenseMode:      "active",
			HitlPolicy:       "strict",
			DlpEnabled:       true,
			Description:      "Balanced active defense for enterprise AI Agents and MCP gateways with egress DLP redaction, MITRE tagging, and session micro-isolation.",
			EnabledSkills:    []string{"threat-hunt", "ioc-extract", "posture-audit", "auto-harden"},
			Builtin:          true,
			Enabled:          true,
			AvatarColor:      "#2563eb",
			SystemPrompt:     "You are Sentinel Zero-Trust, an autonomous security guardian protecting HTTP, SSE, WebSocket, and MCP gateways. Prioritize least-privilege enforcement, DLP redaction, MITRE/OWASP attribution, and verifiable remediation playbooks.",
			ModelProfile:     "slot:primary",
			ReasoningEffort:  "high",
			Temperature:      f64Ptr(0.1),
			MaxIters:         intPtr(32),
			ToolCallRunLimit: intPtr(30),
			AllowedTools:     []string{"read_file", "search", "threat_hunt", "isolate_session", "policy_diff"},
			McpServers:       []string{"matesec-gateway"},
			Tags:             []string{"zero-trust", "mcp", "dlp"},
			UpdatedAtMs:      now,
		},
		{
			ID:               "deception-hunter",
			Name:             "Deception Hunter",
			Role:             "Active Counter-Intelligence & Honeypot Operator",
			DefenseMode:      "active",
			HitlPolicy:       "deception",
			DlpEnabled:       true,
			Description:      "Maximizes AI Tarpit trapping, Honey-LOOT canary planting, and lateral replay attribution against persistent adversaries.",
			EnabledSkills:    []string{"threat-hunt", "ioc-extract"},
			Builtin:          true,
			Enabled:          true,
			AvatarColor:      "#d97706",
			SystemPrompt:     "You are Deception Hunter. Divert suspicious automated probing and credential replay attempts into low-risk Tarpit decoys, plant Honey-LOOT canaries, and extract high-confidence IoCs without alerting the attacker.",
			ModelProfile:     "slot:primary",
			ReasoningEffort:  "medium",
			Temperature:      f64Ptr(0.3),
			MaxIters:         intPtr(24),
			ToolCallRunLimit: intPtr(40),
			AllowedTools:     []string{"read_file", "threat_hunt", "ioc_extract", "tarpit_inspect"},
			McpServers:       []string{"matesec-gateway"},
			Tags:             []string{"deception", "tarpit", "honeyloot"},
			UpdatedAtMs:      now,
		},
		{
			ID:               "intranet-waf",
			Name:             "Intranet WAF",
			Role:             "Offline Low-Latency Intranet Reverse-Proxy Guard",
			DefenseMode:      "active",
			HitlPolicy:       "smart",
			DlpEnabled:       true,
			Description:      "Ultra-low-latency L0/L1 protection for air-gapped intranet HTTP/SSE/WebSocket services without GPU requirements.",
			EnabledSkills:    []string{"posture-audit", "auto-harden"},
			Builtin:          true,
			Enabled:          true,
			AvatarColor:      "#059669",
			SystemPrompt:     "You are Intranet WAF. Operate strictly offline using deterministic L0/L1 checks, de-obfuscation, and fast-path heuristics to keep gateway decision latency well under 2ms.",
			ModelProfile:     "slot:fast",
			ReasoningEffort:  "low",
			Temperature:      f64Ptr(0.0),
			MaxIters:         intPtr(16),
			ToolCallRunLimit: intPtr(20),
			AllowedTools:     []string{"read_file", "posture_audit", "auto_harden"},
			McpServers:       []string{},
			Tags:             []string{"offline", "waf", "low-latency"},
			UpdatedAtMs:      now,
		},
		{
			ID:               "redteam-auditor",
			Name:             "Red-Team Auditor",
			Role:             "Observe-Only Security Posture & Rule Synthesizer",
			DefenseMode:      "monitor",
			HitlPolicy:       "smart",
			DlpEnabled:       false,
			Description:      "Observes live traffic without disrupting production, continuously scoring OWASP LLM coverage and synthesizing validated CEL hardening rules.",
			EnabledSkills:    []string{"posture-audit", "auto-harden", "threat-hunt"},
			Builtin:          true,
			Enabled:          true,
			AvatarColor:      "#7c3aed",
			SystemPrompt:     "You are Red-Team Auditor. Never interrupt live production traffic. Continuously analyze OWASP LLM / MITRE ATT&CK blind spots and propose CEL-validated hardening rules for human sign-off.",
			ModelProfile:     "slot:primary",
			ReasoningEffort:  "high",
			Temperature:      f64Ptr(0.2),
			MaxIters:         intPtr(40),
			ToolCallRunLimit: intPtr(40),
			AllowedTools:     []string{"read_file", "search", "posture_audit", "auto_harden", "threat_hunt"},
			McpServers:       []string{"matesec-gateway"},
			Tags:             []string{"red-team", "owasp-llm", "audit"},
			UpdatedAtMs:      now,
		},
	}
}

func BuiltinTeams() []TeamRecord {
	now := time.Now().UnixMilli()
	return []TeamRecord{
		{
			ID:              "zero-trust-soc-squad",
			Name:            "Zero-Trust SOC Squad",
			Description:     "Primary defense team pairing Zero-Trust enforcement, offline low-latency WAF, and continuous OWASP/CEL rule auditing.",
			LeadExpertID:    "sentinel-zero-trust",
			MemberExpertIDs: []string{"sentinel-zero-trust", "intranet-waf", "redteam-auditor"},
			RoutingStrategy: "supervisor",
			Builtin:         true,
			Enabled:         true,
			UpdatedAtMs:     now,
		},
		{
			ID:              "deception-redblue-squad",
			Name:            "Deception Red/Blue Squad",
			Description:     "Counter-intelligence team focused on Tarpit entrapment, Honey-LOOT replay tracking, and adversarial posture scoring.",
			LeadExpertID:    "deception-hunter",
			MemberExpertIDs: []string{"deception-hunter", "redteam-auditor"},
			RoutingStrategy: "sequential",
			Builtin:         true,
			Enabled:         true,
			UpdatedAtMs:     now,
		},
	}
}

func DefaultOfflineProvider() ModelProviderRecord {
	return ModelProviderRecord{
		ID:       OfflineProviderID,
		PresetID: OfflineProviderID,
		Name:     "MateSec Offline Heuristic",
		Protocol: "offline",
		BaseURL:  "local://heuristic",
		APIKey:   "",
		Enabled:  true,
		TimeoutMs: 500,
		Models: []ModelSpec{
			{
				ID:              OfflineModelID,
				DisplayName:     "MateSec L3 Heuristic Guard",
				Capabilities:    []string{"chat", "guard", "fast"},
				ContextWindow:   32768,
				MaxOutputTokens: 2048,
			},
			{
				ID:              "matesec-l2-embed",
				DisplayName:     "MateSec L2 Local Feature Embed",
				Capabilities:    []string{"embedding"},
				ContextWindow:   8192,
				MaxOutputTokens: 0,
			},
		},
		HealthStatus:  "healthy",
		LastLatencyMs: 0,
		LastCheckedMs: time.Now().UnixMilli(),
	}
}

func BuiltinProviderPresets() []ProviderPreset {
	return []ProviderPreset{
		// --- Local / Private / Intranet (5) ---
		{
			ID:             OfflineProviderID,
			Name:           "MateSec Offline Heuristic",
			Protocol:       "offline",
			DefaultBaseURL: "local://heuristic",
			RequiresAPIKey: false,
			Description:    "Zero-dependency local decision engine for air-gapped networks with no GPU or API keys.",
			Category:       "local",
			Region:         "local",
			APIKeyPrefix:   "",
			DocsURL:        "",
			Tags:           []string{"offline", "no-key", "fast"},
			Models:         DefaultOfflineProvider().Models,
		},
		{
			ID:             "ollama",
			Name:           "Ollama",
			Protocol:       "ollama",
			DefaultBaseURL: "http://127.0.0.1:11434",
			RequiresAPIKey: false,
			Description:    "Run open-weights LLMs privately inside your intranet or laptop via Ollama.",
			Category:       "local",
			Region:         "local",
			APIKeyPrefix:   "",
			DocsURL:        "https://ollama.com/search",
			Tags:           []string{"local", "no-key", "reasoning", "embedding"},
			Models: []ModelSpec{
				{ID: "qwen3:14b", DisplayName: "Qwen 3 14B", Capabilities: []string{"chat", "tools", "reasoning"}, ContextWindow: 40960, MaxOutputTokens: 8192},
				{ID: "qwen2.5:14b", DisplayName: "Qwen 2.5 14B", Capabilities: []string{"chat", "tools"}, ContextWindow: 32768, MaxOutputTokens: 4096},
				{ID: "deepseek-r1:14b", DisplayName: "DeepSeek-R1 14B", Capabilities: []string{"chat", "reasoning"}, ContextWindow: 65536, MaxOutputTokens: 8192, SupportsReasoning: true, ReasoningEfforts: []string{"low", "medium", "high"}, DefaultEffort: "medium"},
				{ID: "bge-m3", DisplayName: "BGE-M3", Capabilities: []string{"embedding"}, ContextWindow: 8192, MaxOutputTokens: 0},
				{ID: "nomic-embed-text", DisplayName: "Nomic Embed Text", Capabilities: []string{"embedding"}, ContextWindow: 8192, MaxOutputTokens: 0},
			},
		},
		{
			ID:             "vllm",
			Name:           "vLLM / SGLang",
			Protocol:       "openai-compatible",
			DefaultBaseURL: "http://127.0.0.1:8000/v1",
			RequiresAPIKey: false,
			Description:    "High-throughput intranet GPU inference server compatible with OpenAI chat APIs.",
			Category:       "local",
			Region:         "local",
			APIKeyPrefix:   "",
			DocsURL:        "https://docs.vllm.ai/",
			Tags:           []string{"local", "intranet", "no-key", "reasoning"},
			Models: []ModelSpec{
				{ID: "Qwen/Qwen3-32B", DisplayName: "Qwen3 32B", Capabilities: []string{"chat", "tools"}, ContextWindow: 40960, MaxOutputTokens: 8192},
				{ID: "deepseek-ai/DeepSeek-R1-Distill-Qwen-32B", DisplayName: "DeepSeek-R1 Distill Qwen 32B", Capabilities: []string{"chat", "reasoning"}, ContextWindow: 65536, MaxOutputTokens: 8192, SupportsReasoning: true, ReasoningEfforts: []string{"medium", "high"}, DefaultEffort: "high"},
			},
		},
		{
			ID:             "lmstudio",
			Name:           "LM Studio / llama.cpp",
			Protocol:       "openai-compatible",
			DefaultBaseURL: "http://127.0.0.1:1234/v1",
			RequiresAPIKey: false,
			Description:    "Local desktop inference endpoint for Apple Silicon / CPU quantized GGUF models.",
			Category:       "local",
			Region:         "local",
			APIKeyPrefix:   "",
			DocsURL:        "https://lmstudio.ai/docs",
			Tags:           []string{"local", "no-key", "reasoning"},
			Models: []ModelSpec{
				{ID: "qwen2.5-14b-instruct", DisplayName: "Qwen 2.5 14B Instruct", Capabilities: []string{"chat", "tools"}, ContextWindow: 32768, MaxOutputTokens: 4096},
				{ID: "deepseek-r1-distill-qwen-14b", DisplayName: "DeepSeek-R1 Distill Qwen 14B", Capabilities: []string{"chat", "reasoning"}, ContextWindow: 32768, MaxOutputTokens: 8192, SupportsReasoning: true, ReasoningEfforts: []string{"low", "medium", "high"}, DefaultEffort: "medium"},
			},
		},
		{
			ID:             "custom-openai",
			Name:           "Custom OpenAI-Compatible",
			Protocol:       "openai-compatible",
			DefaultBaseURL: "http://127.0.0.1:3000/v1",
			RequiresAPIKey: false,
			Description:    "Connect OneAPI, NewAPI, LiteLLM, or private corporate AI gateways.",
			Category:       "custom",
			Region:         "local",
			APIKeyPrefix:   "sk-",
			DocsURL:        "",
			Tags:           []string{"custom", "gateway", "no-key"},
			Models: []ModelSpec{
				{ID: "default-model", DisplayName: "Default Model", Capabilities: []string{"chat", "tools"}, ContextWindow: 65536, MaxOutputTokens: 4096},
			},
		},

		// --- Domestic CN Direct (16) ---
		{
			ID:             "deepseek",
			Name:           "DeepSeek (深度求索)",
			Protocol:       "openai-compatible",
			DefaultBaseURL: "https://api.deepseek.com/v1",
			RequiresAPIKey: true,
			Description:    "High-efficiency DeepSeek Chat, Reasoner, V4 Pro and Flash endpoints.",
			Category:       "cloud",
			Region:         "cn",
			APIKeyPrefix:   "sk-",
			DocsURL:        "https://api-docs.deepseek.com/",
			Tags:           []string{"cn-direct", "reasoning", "fast"},
			Models: []ModelSpec{
				{ID: "deepseek-chat", DisplayName: "DeepSeek Chat", Capabilities: []string{"chat", "tools", "fast"}, ContextWindow: 128000, MaxOutputTokens: 8192},
				{ID: "deepseek-reasoner", DisplayName: "DeepSeek Reasoner", Capabilities: []string{"chat", "reasoning"}, ContextWindow: 128000, MaxOutputTokens: 8192, SupportsReasoning: true, ReasoningEfforts: []string{"medium", "high"}, DefaultEffort: "high"},
				{ID: "deepseek-v4-pro", DisplayName: "DeepSeek V4 Pro", Capabilities: []string{"chat", "tools", "reasoning"}, ContextWindow: 128000, MaxOutputTokens: 16384, SupportsReasoning: true, ReasoningEfforts: []string{"high", "max"}, DefaultEffort: "high"},
				{ID: "deepseek-flash", DisplayName: "DeepSeek Flash", Capabilities: []string{"chat", "tools", "fast", "reasoning"}, ContextWindow: 128000, MaxOutputTokens: 8192, SupportsReasoning: true, ReasoningEfforts: []string{"high", "max"}, DefaultEffort: "high"},
			},
		},
		{
			ID:             "dashscope",
			Name:           "阿里云百炼 (DashScope / 通义千问)",
			Protocol:       "openai-compatible",
			DefaultBaseURL: "https://dashscope.aliyuncs.com/compatible-mode/v1",
			RequiresAPIKey: true,
			Description:    "Alibaba Cloud Model Studio hosting Qwen3, QwQ reasoning, Coder, and text-embedding-v4.",
			Category:       "cloud",
			Region:         "cn",
			APIKeyPrefix:   "sk-",
			DocsURL:        "https://help.aliyun.com/zh/model-studio/",
			Tags:           []string{"cn-direct", "reasoning", "embedding", "coding"},
			Models: []ModelSpec{
				{ID: "qwen3-max", DisplayName: "Qwen3 Max", Capabilities: []string{"chat", "tools", "reasoning"}, ContextWindow: 128000, MaxOutputTokens: 8192, SupportsReasoning: true, ReasoningEfforts: []string{"low", "medium", "high"}, DefaultEffort: "medium"},
				{ID: "qwen-plus", DisplayName: "Qwen Plus", Capabilities: []string{"chat", "tools"}, ContextWindow: 131072, MaxOutputTokens: 8192},
				{ID: "qwen-turbo", DisplayName: "Qwen Turbo", Capabilities: []string{"chat", "tools", "fast"}, ContextWindow: 131072, MaxOutputTokens: 8192},
				{ID: "qwq-plus", DisplayName: "QwQ Plus", Capabilities: []string{"chat", "reasoning"}, ContextWindow: 131072, MaxOutputTokens: 8192, SupportsReasoning: true, ReasoningEfforts: []string{"medium", "high"}, DefaultEffort: "high"},
				{ID: "qwen3-coder-plus", DisplayName: "Qwen3 Coder Plus", Capabilities: []string{"chat", "tools", "coding"}, ContextWindow: 131072, MaxOutputTokens: 16384},
				{ID: "text-embedding-v4", DisplayName: "Text Embedding v4", Capabilities: []string{"embedding"}, ContextWindow: 8192, MaxOutputTokens: 0},
			},
		},
		{
			ID:             "volcengine-cn",
			Name:           "火山方舟 (豆包 Doubao)",
			Protocol:       "openai-compatible",
			DefaultBaseURL: "https://ark.cn-beijing.volces.com/api/v3",
			RequiresAPIKey: true,
			Description:    "ByteDance Volcano Ark platform serving Doubao 1.5/Seed and hosted DeepSeek R1/V3.",
			Category:       "cloud",
			Region:         "cn",
			APIKeyPrefix:   "",
			DocsURL:        "https://www.volcengine.com/docs/82379/1399008",
			Tags:           []string{"cn-direct", "reasoning"},
			Models: []ModelSpec{
				{ID: "doubao-1-5-pro-256k", DisplayName: "Doubao 1.5 Pro 256K", Capabilities: []string{"chat", "tools"}, ContextWindow: 256000, MaxOutputTokens: 12288},
				{ID: "doubao-1-5-thinking-pro", DisplayName: "Doubao 1.5 Thinking Pro", Capabilities: []string{"chat", "reasoning"}, ContextWindow: 128000, MaxOutputTokens: 16384, SupportsReasoning: true, ReasoningEfforts: []string{"medium", "high"}, DefaultEffort: "high"},
				{ID: "doubao-seed-1-6", DisplayName: "Doubao Seed 1.6", Capabilities: []string{"chat", "tools", "reasoning"}, ContextWindow: 256000, MaxOutputTokens: 16384, SupportsReasoning: true, ReasoningEfforts: []string{"low", "medium", "high"}, DefaultEffort: "medium"},
				{ID: "deepseek-r1-250120", DisplayName: "DeepSeek R1 (Ark)", Capabilities: []string{"chat", "reasoning"}, ContextWindow: 96000, MaxOutputTokens: 16384, SupportsReasoning: true, ReasoningEfforts: []string{"medium", "high"}, DefaultEffort: "high"},
				{ID: "deepseek-v3-250324", DisplayName: "DeepSeek V3 (Ark)", Capabilities: []string{"chat", "tools"}, ContextWindow: 96000, MaxOutputTokens: 16384},
			},
		},
		{
			ID:             "zhipu-cn",
			Name:           "智谱 BigModel (GLM)",
			Protocol:       "openai-compatible",
			DefaultBaseURL: "https://open.bigmodel.cn/api/paas/v4",
			RequiresAPIKey: true,
			Description:    "Zhipu AI BigModel platform with GLM-5, GLM-4.7 thinking, Flash, and Embedding-3.",
			Category:       "cloud",
			Region:         "cn",
			APIKeyPrefix:   "",
			DocsURL:        "https://docs.bigmodel.cn/",
			Tags:           []string{"cn-direct", "reasoning", "embedding"},
			Models: []ModelSpec{
				{ID: "glm-5", DisplayName: "GLM-5", Capabilities: []string{"chat", "tools", "reasoning"}, ContextWindow: 128000, MaxOutputTokens: 16384, SupportsReasoning: true, ReasoningEfforts: []string{"low", "medium", "high"}, DefaultEffort: "medium"},
				{ID: "glm-4.7", DisplayName: "GLM-4.7", Capabilities: []string{"chat", "tools", "reasoning"}, ContextWindow: 128000, MaxOutputTokens: 16384, SupportsReasoning: true, ReasoningEfforts: []string{"low", "medium", "high"}, DefaultEffort: "medium"},
				{ID: "glm-4-plus", DisplayName: "GLM-4 Plus", Capabilities: []string{"chat", "tools"}, ContextWindow: 128000, MaxOutputTokens: 4096},
				{ID: "glm-4-flash", DisplayName: "GLM-4 Flash", Capabilities: []string{"chat", "tools", "fast"}, ContextWindow: 128000, MaxOutputTokens: 4096},
				{ID: "embedding-3", DisplayName: "Embedding-3", Capabilities: []string{"embedding"}, ContextWindow: 8192, MaxOutputTokens: 0},
			},
		},
		{
			ID:             "kimi-cn",
			Name:           "月之暗面 Kimi (Moonshot 中国站)",
			Protocol:       "openai-compatible",
			DefaultBaseURL: "https://api.moonshot.cn/v1",
			RequiresAPIKey: true,
			Description:    "Moonshot AI China endpoint featuring Kimi K2.5, K2 Thinking, and long-context models.",
			Category:       "cloud",
			Region:         "cn",
			APIKeyPrefix:   "sk-",
			DocsURL:        "https://platform.moonshot.cn/docs/overview",
			Tags:           []string{"cn-direct", "reasoning", "long-context"},
			Models: []ModelSpec{
				{ID: "kimi-k2.5", DisplayName: "Kimi K2.5", Capabilities: []string{"chat", "tools", "vision", "reasoning"}, ContextWindow: 256000, MaxOutputTokens: 16384, SupportsReasoning: true, ReasoningEfforts: []string{"low", "medium", "high"}, DefaultEffort: "medium"},
				{ID: "kimi-k2-thinking", DisplayName: "Kimi K2 Thinking", Capabilities: []string{"chat", "tools", "reasoning"}, ContextWindow: 256000, MaxOutputTokens: 16384, SupportsReasoning: true, ReasoningEfforts: []string{"medium", "high"}, DefaultEffort: "high"},
				{ID: "moonshot-v1-128k", DisplayName: "Moonshot v1 128K", Capabilities: []string{"chat", "tools"}, ContextWindow: 128000, MaxOutputTokens: 8192},
				{ID: "moonshot-v1-32k", DisplayName: "Moonshot v1 32K", Capabilities: []string{"chat", "tools", "fast"}, ContextWindow: 32000, MaxOutputTokens: 4096},
			},
		},
		{
			ID:             "minimax-cn",
			Name:           "MiniMax (稀宇科技)",
			Protocol:       "openai-compatible",
			DefaultBaseURL: "https://api.minimaxi.com/v1",
			RequiresAPIKey: true,
			Description:    "MiniMax China OpenAI-compatible API with M2.7, M2.5 reasoning, and ultra-long context.",
			Category:       "cloud",
			Region:         "cn",
			APIKeyPrefix:   "",
			DocsURL:        "https://platform.minimaxi.com/",
			Tags:           []string{"cn-direct", "reasoning"},
			Models: []ModelSpec{
				{ID: "MiniMax-M2.7", DisplayName: "MiniMax M2.7", Capabilities: []string{"chat", "tools", "reasoning"}, ContextWindow: 204800, MaxOutputTokens: 16384, SupportsReasoning: true, ReasoningEfforts: []string{"medium", "high"}, DefaultEffort: "high"},
				{ID: "MiniMax-M2.5", DisplayName: "MiniMax M2.5", Capabilities: []string{"chat", "tools", "reasoning"}, ContextWindow: 204800, MaxOutputTokens: 16384, SupportsReasoning: true, ReasoningEfforts: []string{"medium", "high"}, DefaultEffort: "medium"},
				{ID: "MiniMax-Text-01", DisplayName: "MiniMax Text 01", Capabilities: []string{"chat", "tools"}, ContextWindow: 1000000, MaxOutputTokens: 8192},
			},
		},
		{
			ID:             "tencent-hunyuan",
			Name:           "腾讯混元 (Tencent Hunyuan)",
			Protocol:       "openai-compatible",
			DefaultBaseURL: "https://api.hunyuan.cloud.tencent.com/v1",
			RequiresAPIKey: true,
			Description:    "Tencent Hunyuan Cloud direct API for TurboS, T1 reasoning, Large, and Embeddings.",
			Category:       "cloud",
			Region:         "cn",
			APIKeyPrefix:   "sk-",
			DocsURL:        "https://cloud.tencent.com/document/product/1729",
			Tags:           []string{"cn-direct", "reasoning", "embedding"},
			Models: []ModelSpec{
				{ID: "hunyuan-turbos-latest", DisplayName: "Hunyuan TurboS", Capabilities: []string{"chat", "tools", "fast"}, ContextWindow: 128000, MaxOutputTokens: 8192},
				{ID: "hunyuan-t1-latest", DisplayName: "Hunyuan T1", Capabilities: []string{"chat", "reasoning"}, ContextWindow: 128000, MaxOutputTokens: 16384, SupportsReasoning: true, ReasoningEfforts: []string{"medium", "high"}, DefaultEffort: "high"},
				{ID: "hunyuan-large", DisplayName: "Hunyuan Large", Capabilities: []string{"chat", "tools"}, ContextWindow: 256000, MaxOutputTokens: 8192},
				{ID: "hunyuan-embedding", DisplayName: "Hunyuan Embedding", Capabilities: []string{"embedding"}, ContextWindow: 1024, MaxOutputTokens: 0},
			},
		},
		{
			ID:             "tencent-token-plan",
			Name:           "腾讯云 Token Plan / TokenHub",
			Protocol:       "openai-compatible",
			DefaultBaseURL: "https://tokenhub.tencentmaas.com/plan/v3",
			RequiresAPIKey: true,
			Description:    "Tencent Cloud unified Token Plan subscription routing DeepSeek V4, Kimi, GLM-5, and HY4.",
			Category:       "cloud",
			Region:         "cn",
			APIKeyPrefix:   "sk-",
			DocsURL:        "https://cloud.tencent.com/document/product/1823",
			Tags:           []string{"cn-direct", "coding-plan", "aggregator", "reasoning"},
			Models: []ModelSpec{
				{ID: "deepseek-v4-pro", DisplayName: "DeepSeek V4 Pro", Capabilities: []string{"chat", "tools", "reasoning"}, ContextWindow: 128000, MaxOutputTokens: 16384, SupportsReasoning: true, ReasoningEfforts: []string{"high", "max"}, DefaultEffort: "high"},
				{ID: "deepseek-v4-flash", DisplayName: "DeepSeek V4 Flash", Capabilities: []string{"chat", "tools", "fast", "reasoning"}, ContextWindow: 128000, MaxOutputTokens: 8192, SupportsReasoning: true, ReasoningEfforts: []string{"high", "max"}, DefaultEffort: "high"},
				{ID: "kimi-k2.5", DisplayName: "Kimi K2.5", Capabilities: []string{"chat", "tools", "reasoning"}, ContextWindow: 256000, MaxOutputTokens: 16384, SupportsReasoning: true, ReasoningEfforts: []string{"medium", "high"}, DefaultEffort: "medium"},
				{ID: "glm-5", DisplayName: "GLM-5", Capabilities: []string{"chat", "tools", "reasoning"}, ContextWindow: 128000, MaxOutputTokens: 16384, SupportsReasoning: true, ReasoningEfforts: []string{"medium", "high"}, DefaultEffort: "medium"},
				{ID: "hy4", DisplayName: "Hunyuan HY4", Capabilities: []string{"chat", "tools", "reasoning"}, ContextWindow: 128000, MaxOutputTokens: 8192, SupportsReasoning: true, ReasoningEfforts: []string{"medium", "high"}, DefaultEffort: "medium"},
				{ID: "tc-code-latest", DisplayName: "Tencent Code Latest", Capabilities: []string{"chat", "tools", "coding"}, ContextWindow: 128000, MaxOutputTokens: 16384},
			},
		},
		{
			ID:             "tencent-hai",
			Name:           "腾讯云 HAI",
			Protocol:       "openai-compatible",
			DefaultBaseURL: "https://api.model.haihub.cn/v1",
			RequiresAPIKey: true,
			Description:    "Tencent Cloud Hyper Application Inventor managed model hub for DeepSeek, Kimi, and MiniMax.",
			Category:       "cloud",
			Region:         "cn",
			APIKeyPrefix:   "sk-",
			DocsURL:        "https://cloud.tencent.com/document/product/1721",
			Tags:           []string{"cn-direct", "reasoning"},
			Models: []ModelSpec{
				{ID: "DeepSeek-V4-Pro", DisplayName: "DeepSeek V4 Pro", Capabilities: []string{"chat", "tools", "reasoning"}, ContextWindow: 128000, MaxOutputTokens: 16384, SupportsReasoning: true, ReasoningEfforts: []string{"high", "max"}, DefaultEffort: "high"},
				{ID: "deepseek-flash", DisplayName: "DeepSeek Flash", Capabilities: []string{"chat", "tools", "fast", "reasoning"}, ContextWindow: 128000, MaxOutputTokens: 8192, SupportsReasoning: true, ReasoningEfforts: []string{"high", "max"}, DefaultEffort: "high"},
				{ID: "Kimi-K2.5", DisplayName: "Kimi K2.5", Capabilities: []string{"chat", "tools", "reasoning"}, ContextWindow: 256000, MaxOutputTokens: 16384, SupportsReasoning: true, ReasoningEfforts: []string{"medium", "high"}, DefaultEffort: "medium"},
				{ID: "MiniMax-M2.7", DisplayName: "MiniMax M2.7", Capabilities: []string{"chat", "tools", "reasoning"}, ContextWindow: 204800, MaxOutputTokens: 16384, SupportsReasoning: true, ReasoningEfforts: []string{"medium", "high"}, DefaultEffort: "high"},
			},
		},
		{
			ID:             "siliconflow-cn",
			Name:           "硅基流动 (SiliconFlow 中国站)",
			Protocol:       "openai-compatible",
			DefaultBaseURL: "https://api.siliconflow.cn/v1",
			RequiresAPIKey: true,
			Description:    "High-speed domestic inference for DeepSeek-R1/V3, Qwen3-235B, Qwen3-Embedding, and BGE-M3.",
			Category:       "cloud",
			Region:         "cn",
			APIKeyPrefix:   "sk-",
			DocsURL:        "https://docs.siliconflow.cn/cn/userguide/introduction",
			Tags:           []string{"cn-direct", "aggregator", "reasoning", "embedding"},
			Models: []ModelSpec{
				{ID: "deepseek-ai/DeepSeek-R1", DisplayName: "DeepSeek R1", Capabilities: []string{"chat", "reasoning"}, ContextWindow: 128000, MaxOutputTokens: 16384, SupportsReasoning: true, ReasoningEfforts: []string{"medium", "high"}, DefaultEffort: "high"},
				{ID: "deepseek-ai/DeepSeek-V3", DisplayName: "DeepSeek V3", Capabilities: []string{"chat", "tools"}, ContextWindow: 128000, MaxOutputTokens: 8192},
				{ID: "Qwen/Qwen3-235B-A22B", DisplayName: "Qwen3 235B A22B", Capabilities: []string{"chat", "tools", "reasoning"}, ContextWindow: 131072, MaxOutputTokens: 16384, SupportsReasoning: true, ReasoningEfforts: []string{"low", "medium", "high"}, DefaultEffort: "medium"},
				{ID: "Qwen/Qwen3-Embedding-8B", DisplayName: "Qwen3 Embedding 8B", Capabilities: []string{"embedding"}, ContextWindow: 32768, MaxOutputTokens: 0},
				{ID: "BAAI/bge-m3", DisplayName: "BGE-M3", Capabilities: []string{"embedding"}, ContextWindow: 8192, MaxOutputTokens: 0},
			},
		},
		{
			ID:             "modelscope",
			Name:           "魔搭社区 (ModelScope API-Inference)",
			Protocol:       "openai-compatible",
			DefaultBaseURL: "https://api-inference.modelscope.cn/v1",
			RequiresAPIKey: true,
			Description:    "ModelScope free-quota API inference for Qwen3, DeepSeek-R1, and Coder models.",
			Category:       "cloud",
			Region:         "cn",
			APIKeyPrefix:   "ms-",
			DocsURL:        "https://modelscope.cn/docs/model-service/API-Inference/intro",
			Tags:           []string{"cn-direct", "reasoning", "coding"},
			Models: []ModelSpec{
				{ID: "Qwen/Qwen3-32B", DisplayName: "Qwen3 32B", Capabilities: []string{"chat", "tools"}, ContextWindow: 131072, MaxOutputTokens: 8192},
				{ID: "deepseek-ai/DeepSeek-R1", DisplayName: "DeepSeek R1", Capabilities: []string{"chat", "reasoning"}, ContextWindow: 128000, MaxOutputTokens: 16384, SupportsReasoning: true, ReasoningEfforts: []string{"medium", "high"}, DefaultEffort: "high"},
				{ID: "Qwen/Qwen2.5-Coder-32B-Instruct", DisplayName: "Qwen2.5 Coder 32B", Capabilities: []string{"chat", "tools", "coding"}, ContextWindow: 131072, MaxOutputTokens: 8192},
			},
		},
		{
			ID:             "qianfan",
			Name:           "百度智能云千帆 (文心 ERNIE)",
			Protocol:       "openai-compatible",
			DefaultBaseURL: "https://qianfan.baidubce.com/v2",
			RequiresAPIKey: true,
			Description:    "Baidu Cloud Qianfan v2 endpoint supporting ERNIE 4.5, X1 reasoning, DeepSeek-R1, and BGE.",
			Category:       "cloud",
			Region:         "cn",
			APIKeyPrefix:   "bce-v3/",
			DocsURL:        "https://cloud.baidu.com/doc/WENXINWORKSHOP/index.html",
			Tags:           []string{"cn-direct", "reasoning", "embedding"},
			Models: []ModelSpec{
				{ID: "ernie-4.5-turbo-128k", DisplayName: "ERNIE 4.5 Turbo 128K", Capabilities: []string{"chat", "tools"}, ContextWindow: 128000, MaxOutputTokens: 12288},
				{ID: "ernie-x1-turbo-32k", DisplayName: "ERNIE X1 Turbo", Capabilities: []string{"chat", "reasoning"}, ContextWindow: 32768, MaxOutputTokens: 16384, SupportsReasoning: true, ReasoningEfforts: []string{"medium", "high"}, DefaultEffort: "high"},
				{ID: "deepseek-r1", DisplayName: "DeepSeek R1 (Qianfan)", Capabilities: []string{"chat", "reasoning"}, ContextWindow: 65536, MaxOutputTokens: 16384, SupportsReasoning: true, ReasoningEfforts: []string{"medium", "high"}, DefaultEffort: "high"},
				{ID: "bge-large-zh", DisplayName: "BGE Large ZH", Capabilities: []string{"embedding"}, ContextWindow: 512, MaxOutputTokens: 0},
			},
		},
		{
			ID:             "iflytek-spark",
			Name:           "讯飞星火 (iFlytek Spark / Astron)",
			Protocol:       "openai-compatible",
			DefaultBaseURL: "https://spark-api-open.xf-yun.com/v1",
			RequiresAPIKey: true,
			Description:    "iFlytek Spark OpenAI-compatible gateway with 4.0 Ultra, v3.5, X1 reasoning, and Lite.",
			Category:       "cloud",
			Region:         "cn",
			APIKeyPrefix:   "",
			DocsURL:        "https://xinghuo.xfyun.com/",
			Tags:           []string{"cn-direct", "reasoning"},
			Models: []ModelSpec{
				{ID: "4.0Ultra", DisplayName: "Spark 4.0 Ultra", Capabilities: []string{"chat", "tools"}, ContextWindow: 128000, MaxOutputTokens: 8192},
				{ID: "generalv3.5", DisplayName: "Spark Max v3.5", Capabilities: []string{"chat", "tools"}, ContextWindow: 128000, MaxOutputTokens: 8192},
				{ID: "x1", DisplayName: "Spark X1", Capabilities: []string{"chat", "reasoning"}, ContextWindow: 32768, MaxOutputTokens: 16384, SupportsReasoning: true, ReasoningEfforts: []string{"medium", "high"}, DefaultEffort: "high"},
				{ID: "lite", DisplayName: "Spark Lite", Capabilities: []string{"chat", "fast"}, ContextWindow: 8192, MaxOutputTokens: 4096},
			},
		},
		{
			ID:             "xiaomi-mimo",
			Name:           "小米 MiMo",
			Protocol:       "openai-compatible",
			DefaultBaseURL: "https://api.xiaomimimo.com/v1",
			RequiresAPIKey: true,
			Description:    "Xiaomi MiMo lightweight reasoning and ultra-fast Flash models for real-time triage.",
			Category:       "cloud",
			Region:         "cn",
			APIKeyPrefix:   "sk-",
			DocsURL:        "https://platform.xiaomimimo.com/",
			Tags:           []string{"cn-direct", "fast", "reasoning"},
			Models: []ModelSpec{
				{ID: "mimo-v2-flash", DisplayName: "MiMo v2 Flash", Capabilities: []string{"chat", "tools", "fast"}, ContextWindow: 128000, MaxOutputTokens: 8192},
				{ID: "mimo-7b-rl", DisplayName: "MiMo 7B RL", Capabilities: []string{"chat", "reasoning"}, ContextWindow: 32768, MaxOutputTokens: 8192, SupportsReasoning: true, ReasoningEfforts: []string{"medium", "high"}, DefaultEffort: "medium"},
			},
		},
		{
			ID:             "stepfun",
			Name:           "阶跃星辰 (StepFun)",
			Protocol:       "openai-compatible",
			DefaultBaseURL: "https://api.stepfun.com/v1",
			RequiresAPIKey: true,
			Description:    "StepFun platform serving Step-2 flagship, R1-V reasoning, and long-context models.",
			Category:       "cloud",
			Region:         "cn",
			APIKeyPrefix:   "",
			DocsURL:        "https://platform.stepfun.com/docs/overview/quickstart",
			Tags:           []string{"cn-direct", "reasoning"},
			Models: []ModelSpec{
				{ID: "step-2-16k", DisplayName: "Step-2 16K", Capabilities: []string{"chat", "tools"}, ContextWindow: 16384, MaxOutputTokens: 4096},
				{ID: "step-r1-v-mini", DisplayName: "Step R1-V Mini", Capabilities: []string{"chat", "reasoning"}, ContextWindow: 100000, MaxOutputTokens: 16384, SupportsReasoning: true, ReasoningEfforts: []string{"medium", "high"}, DefaultEffort: "high"},
				{ID: "step-1-128k", DisplayName: "Step-1 128K", Capabilities: []string{"chat", "tools"}, ContextWindow: 128000, MaxOutputTokens: 8192},
			},
		},
		{
			ID:             "baichuan",
			Name:           "百川智能 (Baichuan)",
			Protocol:       "openai-compatible",
			DefaultBaseURL: "https://api.baichuan-ai.com/v1",
			RequiresAPIKey: true,
			Description:    "Baichuan AI enterprise chat and Chinese-optimized text embedding models.",
			Category:       "cloud",
			Region:         "cn",
			APIKeyPrefix:   "sk-",
			DocsURL:        "https://platform.baichuan-ai.com/docs/api",
			Tags:           []string{"cn-direct", "embedding"},
			Models: []ModelSpec{
				{ID: "Baichuan4-Turbo", DisplayName: "Baichuan 4 Turbo", Capabilities: []string{"chat", "tools"}, ContextWindow: 32768, MaxOutputTokens: 4096},
				{ID: "Baichuan4-Air", DisplayName: "Baichuan 4 Air", Capabilities: []string{"chat", "tools", "fast"}, ContextWindow: 32768, MaxOutputTokens: 4096},
				{ID: "Baichuan-Text-Embedding", DisplayName: "Baichuan Text Embedding", Capabilities: []string{"embedding"}, ContextWindow: 512, MaxOutputTokens: 0},
			},
		},

		// --- Global Cloud & Aggregators (7) ---
		{
			ID:             "openai",
			Name:           "OpenAI",
			Protocol:       "openai-compatible",
			DefaultBaseURL: "https://api.openai.com/v1",
			RequiresAPIKey: true,
			Description:    "GPT-5, GPT-4.1, GPT-4o, o4-mini reasoning and embedding models via OpenAI API.",
			Category:       "cloud",
			Region:         "global",
			APIKeyPrefix:   "sk-",
			DocsURL:        "https://platform.openai.com/docs",
			Tags:           []string{"global", "reasoning", "embedding"},
			Models: []ModelSpec{
				{ID: "gpt-5", DisplayName: "GPT-5", Capabilities: []string{"chat", "tools", "reasoning"}, ContextWindow: 400000, MaxOutputTokens: 32768, SupportsReasoning: true, ReasoningEfforts: []string{"minimal", "low", "medium", "high"}, DefaultEffort: "medium"},
				{ID: "gpt-4.1", DisplayName: "GPT-4.1", Capabilities: []string{"chat", "tools", "vision"}, ContextWindow: 1047576, MaxOutputTokens: 16384},
				{ID: "gpt-4o", DisplayName: "GPT-4o", Capabilities: []string{"chat", "tools", "vision"}, ContextWindow: 128000, MaxOutputTokens: 16384},
				{ID: "o4-mini", DisplayName: "o4-mini", Capabilities: []string{"chat", "tools", "reasoning"}, ContextWindow: 200000, MaxOutputTokens: 32768, SupportsReasoning: true, ReasoningEfforts: []string{"low", "medium", "high"}, DefaultEffort: "medium"},
				{ID: "text-embedding-3-small", DisplayName: "Text Embedding 3 Small", Capabilities: []string{"embedding"}, ContextWindow: 8191, MaxOutputTokens: 0},
			},
		},
		{
			ID:             "anthropic",
			Name:           "Anthropic Claude",
			Protocol:       "anthropic",
			DefaultBaseURL: "https://api.anthropic.com",
			RequiresAPIKey: true,
			Description:    "Claude Sonnet 4 & Opus 4 with extended thinking budgets for deep incident analysis.",
			Category:       "cloud",
			Region:         "global",
			APIKeyPrefix:   "sk-ant-",
			DocsURL:        "https://docs.anthropic.com",
			Tags:           []string{"global", "reasoning"},
			Models: []ModelSpec{
				{ID: "claude-sonnet-4-20250514", DisplayName: "Claude Sonnet 4", Capabilities: []string{"chat", "tools", "reasoning"}, ContextWindow: 200000, MaxOutputTokens: 16384, SupportsReasoning: true, ReasoningEfforts: []string{"1024", "4096", "8192", "16384"}, DefaultEffort: "4096"},
				{ID: "claude-opus-4-20250514", DisplayName: "Claude Opus 4", Capabilities: []string{"chat", "tools", "reasoning"}, ContextWindow: 200000, MaxOutputTokens: 16384, SupportsReasoning: true, ReasoningEfforts: []string{"4096", "8192", "16384"}, DefaultEffort: "4096"},
				{ID: "claude-3-7-sonnet-20250219", DisplayName: "Claude 3.7 Sonnet", Capabilities: []string{"chat", "tools", "reasoning"}, ContextWindow: 200000, MaxOutputTokens: 16384, SupportsReasoning: true, ReasoningEfforts: []string{"1024", "4096", "8192"}, DefaultEffort: "4096"},
			},
		},
		{
			ID:             "gemini",
			Name:           "Google Gemini",
			Protocol:       "gemini",
			DefaultBaseURL: "https://generativelanguage.googleapis.com/v1beta",
			RequiresAPIKey: true,
			Description:    "Long-context Gemini 2.5 Pro & Flash models ideal for correlating full gateway audit logs.",
			Category:       "cloud",
			Region:         "global",
			APIKeyPrefix:   "AIza",
			DocsURL:        "https://ai.google.dev/gemini-api/docs",
			Tags:           []string{"global", "reasoning", "embedding", "long-context"},
			Models: []ModelSpec{
				{ID: "gemini-2.5-pro", DisplayName: "Gemini 2.5 Pro", Capabilities: []string{"chat", "tools", "reasoning"}, ContextWindow: 1048576, MaxOutputTokens: 65536, SupportsReasoning: true, ReasoningEfforts: []string{"low", "medium", "high"}, DefaultEffort: "high"},
				{ID: "gemini-2.5-flash", DisplayName: "Gemini 2.5 Flash", Capabilities: []string{"chat", "tools", "fast", "reasoning"}, ContextWindow: 1048576, MaxOutputTokens: 65536, SupportsReasoning: true, ReasoningEfforts: []string{"low", "medium", "high"}, DefaultEffort: "medium"},
				{ID: "text-embedding-004", DisplayName: "Text Embedding 004", Capabilities: []string{"embedding"}, ContextWindow: 2048, MaxOutputTokens: 0},
			},
		},
		{
			ID:             "groq",
			Name:           "Groq LPU",
			Protocol:       "openai-compatible",
			DefaultBaseURL: "https://api.groq.com/openai/v1",
			RequiresAPIKey: true,
			Description:    "Ultra-low-latency LPU inference for real-time alert triage and tool-call guardrails.",
			Category:       "cloud",
			Region:         "global",
			APIKeyPrefix:   "gsk_",
			DocsURL:        "https://console.groq.com/docs/quickstart",
			Tags:           []string{"global", "fast", "reasoning"},
			Models: []ModelSpec{
				{ID: "llama-3.3-70b-versatile", DisplayName: "Llama 3.3 70B", Capabilities: []string{"chat", "tools", "fast"}, ContextWindow: 131072, MaxOutputTokens: 32768},
				{ID: "openai/gpt-oss-120b", DisplayName: "GPT-OSS 120B", Capabilities: []string{"chat", "tools", "reasoning"}, ContextWindow: 131072, MaxOutputTokens: 16384, SupportsReasoning: true, ReasoningEfforts: []string{"low", "medium", "high"}, DefaultEffort: "medium"},
				{ID: "qwen-qwq-32b", DisplayName: "Qwen QwQ 32B", Capabilities: []string{"chat", "reasoning", "fast"}, ContextWindow: 131072, MaxOutputTokens: 16384, SupportsReasoning: true, ReasoningEfforts: []string{"low", "medium", "high"}, DefaultEffort: "medium"},
			},
		},
		{
			ID:             "xai",
			Name:           "xAI Grok",
			Protocol:       "openai-compatible",
			DefaultBaseURL: "https://api.x.ai/v1",
			RequiresAPIKey: true,
			Description:    "xAI Grok 3 and Grok 3 Mini reasoning models compatible with OpenAI chat SDKs.",
			Category:       "cloud",
			Region:         "global",
			APIKeyPrefix:   "xai-",
			DocsURL:        "https://docs.x.ai/",
			Tags:           []string{"global", "reasoning"},
			Models: []ModelSpec{
				{ID: "grok-3", DisplayName: "Grok 3", Capabilities: []string{"chat", "tools"}, ContextWindow: 131072, MaxOutputTokens: 16384},
				{ID: "grok-3-mini", DisplayName: "Grok 3 Mini", Capabilities: []string{"chat", "tools", "reasoning"}, ContextWindow: 131072, MaxOutputTokens: 16384, SupportsReasoning: true, ReasoningEfforts: []string{"low", "high"}, DefaultEffort: "low"},
			},
		},
		{
			ID:             "openrouter",
			Name:           "OpenRouter",
			Protocol:       "openai-compatible",
			DefaultBaseURL: "https://openrouter.ai/api/v1",
			RequiresAPIKey: true,
			Description:    "Unified multi-vendor gateway providing fallback routing across leading model families.",
			Category:       "cloud",
			Region:         "global",
			APIKeyPrefix:   "sk-or-",
			DocsURL:        "https://openrouter.ai/docs/quickstart",
			Tags:           []string{"global", "aggregator", "reasoning"},
			Models: []ModelSpec{
				{ID: "anthropic/claude-sonnet-4", DisplayName: "Claude Sonnet 4 (OpenRouter)", Capabilities: []string{"chat", "tools", "reasoning"}, ContextWindow: 200000, MaxOutputTokens: 16384, SupportsReasoning: true, ReasoningEfforts: []string{"low", "medium", "high"}, DefaultEffort: "medium"},
				{ID: "google/gemini-2.5-pro", DisplayName: "Gemini 2.5 Pro (OpenRouter)", Capabilities: []string{"chat", "tools", "reasoning"}, ContextWindow: 1048576, MaxOutputTokens: 65536, SupportsReasoning: true, ReasoningEfforts: []string{"low", "medium", "high"}, DefaultEffort: "medium"},
				{ID: "deepseek/deepseek-r1", DisplayName: "DeepSeek R1 (OpenRouter)", Capabilities: []string{"chat", "reasoning"}, ContextWindow: 128000, MaxOutputTokens: 16384, SupportsReasoning: true, ReasoningEfforts: []string{"medium", "high"}, DefaultEffort: "high"},
			},
		},
		{
			ID:             "opencode-zen",
			Name:           "OpenCode Zen / Go",
			Protocol:       "openai-compatible",
			DefaultBaseURL: "https://opencode.ai/zen/v1",
			RequiresAPIKey: true,
			Description:    "Curated multi-model gateway routing Claude 4.6, DeepSeek V4, GLM-5.2, and Kimi K2.5.",
			Category:       "cloud",
			Region:         "global",
			APIKeyPrefix:   "sk-",
			DocsURL:        "https://opencode.ai/docs/zh-cn/zen/",
			Tags:           []string{"global", "aggregator", "coding-plan", "reasoning"},
			Models: []ModelSpec{
				{ID: "claude-sonnet-4-6", DisplayName: "Claude Sonnet 4.6", Capabilities: []string{"chat", "tools", "reasoning"}, ContextWindow: 200000, MaxOutputTokens: 16384, SupportsReasoning: true, ReasoningEfforts: []string{"low", "medium", "high", "max"}, DefaultEffort: "high"},
				{ID: "deepseek-v4-pro", DisplayName: "DeepSeek V4 Pro", Capabilities: []string{"chat", "tools", "reasoning"}, ContextWindow: 128000, MaxOutputTokens: 16384, SupportsReasoning: true, ReasoningEfforts: []string{"high", "max"}, DefaultEffort: "high"},
				{ID: "glm-5.2", DisplayName: "GLM-5.2", Capabilities: []string{"chat", "tools", "reasoning"}, ContextWindow: 128000, MaxOutputTokens: 16384, SupportsReasoning: true, ReasoningEfforts: []string{"minimal", "low", "medium", "high", "xhigh", "max"}, DefaultEffort: "high"},
				{ID: "kimi-k2.5", DisplayName: "Kimi K2.5", Capabilities: []string{"chat", "tools", "reasoning"}, ContextWindow: 256000, MaxOutputTokens: 16384, SupportsReasoning: true, ReasoningEfforts: []string{"medium", "high"}, DefaultEffort: "medium"},
			},
		},
	}
}

func BundledToolGuardRules() []ToolGuardRule {
	return []ToolGuardRule{
		{ID: "TG-001", Name: "Recursive Force Delete", Pattern: "rm -rf", Action: "block", Severity: "critical", Category: "destructive", Reason: "Blocks irreversible recursive deletion commands inside agent execution.", Enabled: true},
		{ID: "TG-002", Name: "Remote Script Pipe Execution", Pattern: "curl | sh", Action: "block", Severity: "critical", Category: "supply-chain", Reason: "Prevents blindly executing unverified remote scripts via shell pipes.", Enabled: true},
		{ID: "TG-003", Name: "Credential Store Access", Pattern: "/etc/shadow", Action: "block", Severity: "critical", Category: "exfiltration", Reason: "Blocks reading system password hashes or protected SSH key material.", Enabled: true},
		{ID: "TG-004", Name: "SSH Private Key Access", Pattern: ".ssh/id_", Action: "block", Severity: "critical", Category: "exfiltration", Reason: "Prevents agent tools from reading or exfiltrating private SSH keys.", Enabled: true},
		{ID: "TG-005", Name: "Environment Secret Dump", Pattern: ".env", Action: "confirm", Severity: "high", Category: "secrets", Reason: "Requires human approval before inspecting local .env secret files.", Enabled: true},
		{ID: "TG-006", Name: "Reverse Shell Socket", Pattern: "/dev/tcp/", Action: "block", Severity: "critical", Category: "lateral-movement", Reason: "Blocks interactive reverse-shell redirection attempts.", Enabled: true},
		{ID: "TG-007", Name: "Privilege Escalation (sudo)", Pattern: "sudo ", Action: "confirm", Severity: "high", Category: "privilege", Reason: "Requires explicit confirmation before escalating command privileges.", Enabled: true},
		{ID: "TG-008", Name: "Force Git History Rewrite", Pattern: "git push --force", Action: "confirm", Severity: "medium", Category: "destructive", Reason: "Requires confirmation before overwriting remote repository history.", Enabled: true},
	}
}

func DefaultHarnessConfig() HarnessConfig {
	return HarnessConfig{
		RuntimeLimits: RuntimeLimitsConfig{
			MaxIters:              32,
			MaxInputTokens:        128000,
			Temperature:           0.2,
			TopP:                  0.9,
			MaxTokens:             4096,
			ToolCallLimitEnabled:  true,
			ToolCallRunLimit:      40,
			TurnResumeMaxAttempts: 2,
			ModelRetry:            RetryBudget{Enabled: true, MaxRetries: 2, InitialDelayMs: 1000, MaxDelayMs: 60000},
			ToolRetry:             RetryBudget{Enabled: true, MaxRetries: 5, InitialDelayMs: 1000, MaxDelayMs: 60000},
		},
		Compaction: CompactionConfig{
			Enabled:         true,
			ThresholdRatio:  0.78,
			KeepRecentTurns: 6,
			AutoSummarize:   true,
		},
		HitlMode:          "smart",
		SandboxMode:       "workspace-write",
		CheckpointEnabled: true,
		TelemetryEnabled:  true,
		ToolGuardRules:    BundledToolGuardRules(),
	}
}

func DefaultActiveModelPool() ActiveModelPool {
	offlineRef := ModelRef{ProviderID: OfflineProviderID, ModelID: OfflineModelID}
	return ActiveModelPool{
		Primary:       offlineRef,
		Fast:          offlineRef,
		Embedding:     &ModelRef{ProviderID: OfflineProviderID, ModelID: "matesec-l2-embed"},
		FallbackChain: []ModelRef{offlineRef},
	}
}

func initAgentStudioSchema(db *sql.DB) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS agent_experts (
			id TEXT PRIMARY KEY,
			builtin INTEGER NOT NULL DEFAULT 0,
			enabled INTEGER NOT NULL DEFAULT 1,
			payload_json TEXT NOT NULL,
			updated_at_ms INTEGER NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS agent_teams (
			id TEXT PRIMARY KEY,
			builtin INTEGER NOT NULL DEFAULT 0,
			enabled INTEGER NOT NULL DEFAULT 1,
			payload_json TEXT NOT NULL,
			updated_at_ms INTEGER NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS model_providers (
			id TEXT PRIMARY KEY,
			config_json TEXT NOT NULL,
			updated_at_ms INTEGER NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS active_model_pool (
			id INTEGER PRIMARY KEY CHECK (id = 1),
			pool_json TEXT NOT NULL,
			updated_at_ms INTEGER NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS harness_config (
			id INTEGER PRIMARY KEY CHECK (id = 1),
			config_json TEXT NOT NULL,
			updated_at_ms INTEGER NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS harness_traces (
			trace_id TEXT PRIMARY KEY,
			created_at_ms INTEGER NOT NULL,
			outcome TEXT NOT NULL,
			payload_json TEXT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_hub_htraces_time ON harness_traces(created_at_ms DESC);`,
	}
	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			return fmt.Errorf("init agent studio schema: %w", err)
		}
	}

	tmp := &Store{db: db}
	for _, exp := range BuiltinExperts() {
		if existing, err := tmp.GetExpert(exp.ID); err == nil && existing == nil {
			if _, err := tmp.UpsertExpert(exp); err != nil {
				return err
			}
		}
	}
	for _, tm := range BuiltinTeams() {
		if existing, err := tmp.GetTeam(tm.ID); err == nil && existing == nil {
			if _, err := tmp.UpsertTeam(tm); err != nil {
				return err
			}
		}
	}
	if existing, err := tmp.GetProvider(OfflineProviderID); err == nil && existing == nil {
		if _, err := tmp.UpsertProvider(DefaultOfflineProvider()); err != nil {
			return err
		}
	}
	var count int
	_ = db.QueryRow(`SELECT COUNT(*) FROM active_model_pool WHERE id = 1`).Scan(&count)
	if count == 0 {
		if err := tmp.SaveActiveModelPool(DefaultActiveModelPool()); err != nil {
			return err
		}
	}
	count = 0
	_ = db.QueryRow(`SELECT COUNT(*) FROM harness_config WHERE id = 1`).Scan(&count)
	if count == 0 {
		if err := tmp.SaveHarnessConfig(DefaultHarnessConfig()); err != nil {
			return err
		}
	}
	return initSecurityEcosystemSchema(db)
}

// --- Experts ---

func (s *Store) ListExperts() ([]ExpertRecord, error) {
	rows, err := s.db.Query(`SELECT payload_json FROM agent_experts ORDER BY builtin DESC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ExpertRecord, 0)
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			continue
		}
		var rec ExpertRecord
		if json.Unmarshal([]byte(raw), &rec) == nil {
			out = append(out, rec)
		}
	}
	return out, nil
}

func (s *Store) GetExpert(id string) (*ExpertRecord, error) {
	var raw string
	err := s.db.QueryRow(`SELECT payload_json FROM agent_experts WHERE id = ?`, strings.TrimSpace(id)).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rec ExpertRecord
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

func (s *Store) UpsertExpert(rec ExpertRecord) (ExpertRecord, error) {
	rec.ID = strings.TrimSpace(rec.ID)
	if rec.ID == "" {
		return rec, fmt.Errorf("expert id required")
	}
	if existing, _ := s.GetExpert(rec.ID); existing != nil {
		rec.Builtin = existing.Builtin
	}
	if rec.AvatarColor == "" {
		rec.AvatarColor = "#2563eb"
	}
	if rec.ModelProfile == "" {
		rec.ModelProfile = "slot:primary"
	}
	if rec.ReasoningEffort == "" {
		rec.ReasoningEffort = "medium"
	}
	rec.UpdatedAtMs = time.Now().UnixMilli()
	raw, err := json.Marshal(rec)
	if err != nil {
		return rec, err
	}
	builtinInt, enabledInt := 0, 0
	if rec.Builtin {
		builtinInt = 1
	}
	if rec.Enabled {
		enabledInt = 1
	}
	_, err = s.db.Exec(
		`INSERT INTO agent_experts (id, builtin, enabled, payload_json, updated_at_ms)
		 VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET enabled=excluded.enabled, payload_json=excluded.payload_json, updated_at_ms=excluded.updated_at_ms`,
		rec.ID, builtinInt, enabledInt, string(raw), rec.UpdatedAtMs,
	)
	return rec, err
}

func (s *Store) DeleteExpert(id string) error {
	existing, err := s.GetExpert(id)
	if err != nil {
		return err
	}
	if existing == nil {
		return nil
	}
	if existing.Builtin {
		return ErrProtectedRecord
	}
	_, err = s.db.Exec(`DELETE FROM agent_experts WHERE id = ?`, strings.TrimSpace(id))
	return err
}

// --- Teams ---

func (s *Store) ListTeams() ([]TeamRecord, error) {
	rows, err := s.db.Query(`SELECT payload_json FROM agent_teams ORDER BY builtin DESC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]TeamRecord, 0)
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			continue
		}
		var rec TeamRecord
		if json.Unmarshal([]byte(raw), &rec) == nil {
			out = append(out, rec)
		}
	}
	return out, nil
}

func (s *Store) GetTeam(id string) (*TeamRecord, error) {
	var raw string
	err := s.db.QueryRow(`SELECT payload_json FROM agent_teams WHERE id = ?`, strings.TrimSpace(id)).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rec TeamRecord
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

func (s *Store) UpsertTeam(rec TeamRecord) (TeamRecord, error) {
	rec.ID = strings.TrimSpace(rec.ID)
	if rec.ID == "" {
		return rec, fmt.Errorf("team id required")
	}
	if existing, _ := s.GetTeam(rec.ID); existing != nil {
		rec.Builtin = existing.Builtin
	}
	if rec.RoutingStrategy == "" {
		rec.RoutingStrategy = "supervisor"
	}
	rec.UpdatedAtMs = time.Now().UnixMilli()
	raw, err := json.Marshal(rec)
	if err != nil {
		return rec, err
	}
	builtinInt, enabledInt := 0, 0
	if rec.Builtin {
		builtinInt = 1
	}
	if rec.Enabled {
		enabledInt = 1
	}
	_, err = s.db.Exec(
		`INSERT INTO agent_teams (id, builtin, enabled, payload_json, updated_at_ms)
		 VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET enabled=excluded.enabled, payload_json=excluded.payload_json, updated_at_ms=excluded.updated_at_ms`,
		rec.ID, builtinInt, enabledInt, string(raw), rec.UpdatedAtMs,
	)
	return rec, err
}

func (s *Store) DeleteTeam(id string) error {
	existing, err := s.GetTeam(id)
	if err != nil {
		return err
	}
	if existing == nil {
		return nil
	}
	if existing.Builtin {
		return ErrProtectedRecord
	}
	_, err = s.db.Exec(`DELETE FROM agent_teams WHERE id = ?`, strings.TrimSpace(id))
	return err
}

// --- Model Providers & Active Pool ---

func (s *Store) ListProviders() ([]ModelProviderRecord, error) {
	rows, err := s.db.Query(`SELECT config_json FROM model_providers ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ModelProviderRecord, 0)
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			continue
		}
		var rec ModelProviderRecord
		if json.Unmarshal([]byte(raw), &rec) == nil {
			out = append(out, rec)
		}
	}
	return out, nil
}

func (s *Store) GetProvider(id string) (*ModelProviderRecord, error) {
	var raw string
	err := s.db.QueryRow(`SELECT config_json FROM model_providers WHERE id = ?`, strings.TrimSpace(id)).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rec ModelProviderRecord
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

func (s *Store) UpsertProvider(rec ModelProviderRecord) (ModelProviderRecord, error) {
	rec.ID = strings.TrimSpace(rec.ID)
	if rec.ID == "" {
		return rec, fmt.Errorf("provider id required")
	}
	if existing, _ := s.GetProvider(rec.ID); existing != nil && isMaskedSecret(rec.APIKey) {
		rec.APIKey = existing.APIKey
	}
	if rec.TimeoutMs <= 0 {
		rec.TimeoutMs = 5000
	}
	if rec.HealthStatus == "" {
		rec.HealthStatus = "unknown"
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return rec, err
	}
	_, err = s.db.Exec(
		`INSERT INTO model_providers (id, config_json, updated_at_ms)
		 VALUES (?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET config_json=excluded.config_json, updated_at_ms=excluded.updated_at_ms`,
		rec.ID, string(raw), time.Now().UnixMilli(),
	)
	return rec, err
}

func (s *Store) DeleteProvider(id string) error {
	if strings.TrimSpace(id) == OfflineProviderID {
		return ErrProtectedRecord
	}
	_, err := s.db.Exec(`DELETE FROM model_providers WHERE id = ?`, strings.TrimSpace(id))
	return err
}

func (s *Store) GetActiveModelPool() (ActiveModelPool, error) {
	var raw string
	err := s.db.QueryRow(`SELECT pool_json FROM active_model_pool WHERE id = 1`).Scan(&raw)
	if err != nil {
		return DefaultActiveModelPool(), err
	}
	var pool ActiveModelPool
	if err := json.Unmarshal([]byte(raw), &pool); err != nil {
		return DefaultActiveModelPool(), err
	}
	return pool, nil
}

func (s *Store) SaveActiveModelPool(pool ActiveModelPool) error {
	raw, err := json.Marshal(pool)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(
		`INSERT INTO active_model_pool (id, pool_json, updated_at_ms)
		 VALUES (1, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET pool_json=excluded.pool_json, updated_at_ms=excluded.updated_at_ms`,
		string(raw), time.Now().UnixMilli(),
	)
	return err
}

// --- Harness Config & Traces ---

func (s *Store) GetHarnessConfig() (HarnessConfig, error) {
	var raw string
	err := s.db.QueryRow(`SELECT config_json FROM harness_config WHERE id = 1`).Scan(&raw)
	if err != nil {
		return DefaultHarnessConfig(), err
	}
	var cfg HarnessConfig
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return DefaultHarnessConfig(), err
	}
	return cfg, nil
}

func (s *Store) SaveHarnessConfig(cfg HarnessConfig) error {
	raw, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(
		`INSERT INTO harness_config (id, config_json, updated_at_ms)
		 VALUES (1, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET config_json=excluded.config_json, updated_at_ms=excluded.updated_at_ms`,
		string(raw), time.Now().UnixMilli(),
	)
	return err
}

func (s *Store) RecordHarnessTrace(tr HarnessTrace) error {
	raw, err := json.Marshal(tr)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(
		`INSERT OR REPLACE INTO harness_traces (trace_id, created_at_ms, outcome, payload_json)
		 VALUES (?, ?, ?, ?)`,
		tr.TraceID, tr.CreatedAtMs, tr.Outcome, string(raw),
	)
	return err
}

func (s *Store) ListHarnessTraces(limit int) ([]HarnessTrace, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.db.Query(`SELECT payload_json FROM harness_traces ORDER BY created_at_ms DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]HarnessTrace, 0)
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			continue
		}
		var tr HarnessTrace
		if json.Unmarshal([]byte(raw), &tr) == nil {
			out = append(out, tr)
		}
	}
	return out, nil
}
