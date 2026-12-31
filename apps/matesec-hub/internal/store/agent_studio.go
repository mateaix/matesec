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
		{
			ID:             OfflineProviderID,
			Name:           "MateSec Offline Heuristic",
			Protocol:       "offline",
			DefaultBaseURL: "local://heuristic",
			RequiresAPIKey: false,
			Description:    "Zero-dependency local decision engine for air-gapped networks with no GPU or API keys.",
			Category:       "local",
			Models:         DefaultOfflineProvider().Models,
		},
		{
			ID:             "ollama",
			Name:           "Ollama (Local)",
			Protocol:       "ollama",
			DefaultBaseURL: "http://127.0.0.1:11434",
			RequiresAPIKey: false,
			Description:    "Run open-weights LLMs privately inside your intranet or laptop via Ollama.",
			Category:       "local",
			Models: []ModelSpec{
				{ID: "qwen2.5:14b", DisplayName: "Qwen 2.5 14B", Capabilities: []string{"chat", "tools"}, ContextWindow: 32768, MaxOutputTokens: 4096},
				{ID: "deepseek-r1:14b", DisplayName: "DeepSeek-R1 14B", Capabilities: []string{"chat", "reasoning"}, ContextWindow: 65536, MaxOutputTokens: 8192, SupportsReasoning: true, ReasoningEfforts: []string{"low", "medium", "high"}, DefaultEffort: "medium"},
				{ID: "nomic-embed-text", DisplayName: "Nomic Embed Text", Capabilities: []string{"embedding"}, ContextWindow: 8192, MaxOutputTokens: 0},
			},
		},
		{
			ID:             "openai",
			Name:           "OpenAI",
			Protocol:       "openai-compatible",
			DefaultBaseURL: "https://api.openai.com/v1",
			RequiresAPIKey: true,
			Description:    "GPT-5 / GPT-4.1 and o3 reasoning models via the OpenAI API.",
			Category:       "cloud",
			Models: []ModelSpec{
				{ID: "gpt-4.1", DisplayName: "GPT-4.1", Capabilities: []string{"chat", "tools", "vision"}, ContextWindow: 1047576, MaxOutputTokens: 16384},
				{ID: "gpt-5", DisplayName: "GPT-5", Capabilities: []string{"chat", "tools", "reasoning"}, ContextWindow: 400000, MaxOutputTokens: 32768, SupportsReasoning: true, ReasoningEfforts: []string{"low", "medium", "high"}, DefaultEffort: "medium"},
				{ID: "text-embedding-3-small", DisplayName: "Text Embedding 3 Small", Capabilities: []string{"embedding"}, ContextWindow: 8191, MaxOutputTokens: 0},
			},
		},
		{
			ID:             "anthropic",
			Name:           "Anthropic",
			Protocol:       "anthropic",
			DefaultBaseURL: "https://api.anthropic.com",
			RequiresAPIKey: true,
			Description:    "Claude Sonnet 4 & Opus 4 with extended thinking budgets for deep incident analysis.",
			Category:       "cloud",
			Models: []ModelSpec{
				{ID: "claude-sonnet-4-20250514", DisplayName: "Claude Sonnet 4", Capabilities: []string{"chat", "tools", "reasoning"}, ContextWindow: 200000, MaxOutputTokens: 16384, SupportsReasoning: true, ReasoningEfforts: []string{"1024", "4096", "8192", "16384"}, DefaultEffort: "4096"},
				{ID: "claude-opus-4-20250514", DisplayName: "Claude Opus 4", Capabilities: []string{"chat", "tools", "reasoning"}, ContextWindow: 200000, MaxOutputTokens: 16384, SupportsReasoning: true, ReasoningEfforts: []string{"4096", "8192", "16384"}, DefaultEffort: "4096"},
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
			Models: []ModelSpec{
				{ID: "gemini-2.5-pro", DisplayName: "Gemini 2.5 Pro", Capabilities: []string{"chat", "tools", "reasoning"}, ContextWindow: 1048576, MaxOutputTokens: 65536, SupportsReasoning: true, ReasoningEfforts: []string{"low", "medium", "high"}, DefaultEffort: "high"},
				{ID: "gemini-2.5-flash", DisplayName: "Gemini 2.5 Flash", Capabilities: []string{"chat", "tools", "fast"}, ContextWindow: 1048576, MaxOutputTokens: 65536, SupportsReasoning: true, ReasoningEfforts: []string{"low", "medium", "high"}, DefaultEffort: "medium"},
			},
		},
		{
			ID:             "deepseek",
			Name:           "DeepSeek",
			Protocol:       "openai-compatible",
			DefaultBaseURL: "https://api.deepseek.com/v1",
			RequiresAPIKey: true,
			Description:    "High-efficiency DeepSeek Chat and Reasoner endpoints compatible with OpenAI SDKs.",
			Category:       "cloud",
			Models: []ModelSpec{
				{ID: "deepseek-chat", DisplayName: "DeepSeek Chat", Capabilities: []string{"chat", "tools", "fast"}, ContextWindow: 128000, MaxOutputTokens: 8192},
				{ID: "deepseek-reasoner", DisplayName: "DeepSeek Reasoner", Capabilities: []string{"chat", "reasoning"}, ContextWindow: 128000, MaxOutputTokens: 8192, SupportsReasoning: true, ReasoningEfforts: []string{"medium", "high"}, DefaultEffort: "high"},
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
			Models: []ModelSpec{
				{ID: "anthropic/claude-sonnet-4", DisplayName: "Claude Sonnet 4 (OpenRouter)", Capabilities: []string{"chat", "tools"}, ContextWindow: 200000, MaxOutputTokens: 16384, SupportsReasoning: true, ReasoningEfforts: []string{"low", "medium", "high"}, DefaultEffort: "medium"},
			},
		},
		{
			ID:             "custom-openai",
			Name:           "Custom OpenAI-Compatible",
			Protocol:       "openai-compatible",
			DefaultBaseURL: "http://127.0.0.1:8000/v1",
			RequiresAPIKey: false,
			Description:    "Connect internal vLLM, LiteLLM, LM Studio, or corporate AI gateways.",
			Category:       "custom",
			Models: []ModelSpec{
				{ID: "default-model", DisplayName: "Default Model", Capabilities: []string{"chat", "tools"}, ContextWindow: 65536, MaxOutputTokens: 4096},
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
