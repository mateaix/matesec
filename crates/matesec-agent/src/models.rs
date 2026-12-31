//! Multi-provider Model Registry, ActiveModelPool routing, secret masking, and connectivity probe.
//!
//! Benchmarked from `octop/infra/agents/providers/{presets,store,probe,reasoning,resolved}.py`.
//! Ships with `offline-heuristic` enabled by default so MateSec runs completely offline without GPU
//! or external API keys.

use chrono::Utc;
use matesec_core::{MateSecError, Result};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const OFFLINE_PROVIDER_ID: &str = "offline-heuristic";
pub const OFFLINE_MODEL_ID: &str = "matesec-l3-guard";

/// Capabilities and reasoning metadata for one model under a provider.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModelSpec {
    pub id: String,
    pub display_name: String,
    #[serde(default)]
    pub capabilities: Vec<String>,
    pub context_window: u32,
    pub max_output_tokens: u32,
    #[serde(default)]
    pub supports_reasoning: bool,
    #[serde(default)]
    pub reasoning_efforts: Vec<String>,
    #[serde(default)]
    pub default_effort: Option<String>,
}

/// Built-in provider template shown in the quick-add gallery.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProviderPreset {
    pub id: String,
    pub name: String,
    /// `offline` | `openai-compatible` | `anthropic` | `gemini` | `ollama`
    pub protocol: String,
    pub default_base_url: String,
    pub requires_api_key: bool,
    pub description: String,
    /// `local` | `cloud` | `custom`
    pub category: String,
    pub models: Vec<ModelSpec>,
}

/// Configured provider instance stored in SQLite WAL.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProviderConfig {
    pub id: String,
    pub preset_id: String,
    pub name: String,
    pub protocol: String,
    pub base_url: String,
    #[serde(default)]
    pub api_key: String,
    pub enabled: bool,
    pub timeout_ms: u64,
    #[serde(default)]
    pub models: Vec<ModelSpec>,
    #[serde(default = "default_health_status")]
    pub health_status: String,
    #[serde(default)]
    pub last_latency_ms: u64,
    #[serde(default)]
    pub last_checked_ms: i64,
}

fn default_health_status() -> String {
    "unknown".to_string()
}

/// Mask a secret key so raw credentials are never leaked in CLI/API/UI output.
pub fn mask_secret(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() <= 8 {
        return "••••••••".to_string();
    }
    let head: String = chars.iter().take(4).collect();
    let tail: String = chars.iter().skip(chars.len() - 4).collect();
    format!("{head}••••{tail}")
}

fn is_masked_secret(val: &str) -> bool {
    let t = val.trim();
    t.is_empty() || t.contains("••••") || t.starts_with("***")
}

impl ProviderConfig {
    /// Return a clone with `api_key` masked for safe display and serialization.
    pub fn redacted(&self) -> Self {
        let mut out = self.clone();
        out.api_key = mask_secret(&self.api_key);
        out
    }

    /// Build the default built-in offline heuristic provider.
    pub fn offline_default() -> Self {
        Self {
            id: OFFLINE_PROVIDER_ID.to_string(),
            preset_id: OFFLINE_PROVIDER_ID.to_string(),
            name: "MateSec Offline Heuristic".to_string(),
            protocol: "offline".to_string(),
            base_url: "local://heuristic".to_string(),
            api_key: String::new(),
            enabled: true,
            timeout_ms: 500,
            models: vec![
                ModelSpec {
                    id: OFFLINE_MODEL_ID.to_string(),
                    display_name: "MateSec L3 Heuristic Guard".to_string(),
                    capabilities: vec!["chat".to_string(), "guard".to_string(), "fast".to_string()],
                    context_window: 32_768,
                    max_output_tokens: 2_048,
                    supports_reasoning: false,
                    reasoning_efforts: vec![],
                    default_effort: None,
                },
                ModelSpec {
                    id: "matesec-l2-embed".to_string(),
                    display_name: "MateSec L2 Local Feature Embed".to_string(),
                    capabilities: vec!["embedding".to_string()],
                    context_window: 8_192,
                    max_output_tokens: 0,
                    supports_reasoning: false,
                    reasoning_efforts: vec![],
                    default_effort: None,
                },
            ],
            health_status: "healthy".to_string(),
            last_latency_ms: 0,
            last_checked_ms: Utc::now().timestamp_millis(),
        }
    }
}

/// Reference to a specific model inside a configured provider.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModelRef {
    pub provider_id: String,
    pub model_id: String,
}

impl ModelRef {
    pub fn offline_guard() -> Self {
        Self {
            provider_id: OFFLINE_PROVIDER_ID.to_string(),
            model_id: OFFLINE_MODEL_ID.to_string(),
        }
    }
}

/// Active routing slots across the agent harness and experts.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActiveModelPool {
    pub primary: ModelRef,
    pub fast: ModelRef,
    #[serde(default)]
    pub embedding: Option<ModelRef>,
    #[serde(default)]
    pub fallback_chain: Vec<ModelRef>,
}

impl Default for ActiveModelPool {
    fn default() -> Self {
        Self {
            primary: ModelRef::offline_guard(),
            fast: ModelRef::offline_guard(),
            embedding: Some(ModelRef {
                provider_id: OFFLINE_PROVIDER_ID.to_string(),
                model_id: "matesec-l2-embed".to_string(),
            }),
            fallback_chain: vec![ModelRef::offline_guard()],
        }
    }
}

impl ActiveModelPool {
    /// Resolve a slot (`primary` | `fast` | `embedding`) to an enabled provider+model,
    /// walking `fallback_chain` and finally guaranteeing the offline heuristic fallback.
    pub fn resolve_slot(&self, slot: &str, providers: &[ProviderConfig]) -> ModelRef {
        let candidate = match slot.trim().to_ascii_lowercase().as_str() {
            "fast" => Some(&self.fast),
            "embedding" => self.embedding.as_ref(),
            _ => Some(&self.primary),
        };
        if let Some(c) = candidate {
            if is_ref_available(c, providers) {
                return c.clone();
            }
        }
        for fb in &self.fallback_chain {
            if is_ref_available(fb, providers) {
                return fb.clone();
            }
        }
        ModelRef::offline_guard()
    }
}

fn is_ref_available(r: &ModelRef, providers: &[ProviderConfig]) -> bool {
    providers.iter().any(|p| {
        p.enabled
            && p.id == r.provider_id
            && (p.models.is_empty() || p.models.iter().any(|m| m.id == r.model_id))
    })
}

/// Result returned when probing a provider endpoint.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProbeResult {
    pub ok: bool,
    /// `healthy` | `offline` | `degraded`
    pub status: String,
    pub latency_ms: u64,
    pub message: String,
}

/// Return the 8 curated provider presets benchmarked from Octop.
pub fn builtin_provider_presets() -> Vec<ProviderPreset> {
    vec![
        ProviderPreset {
            id: OFFLINE_PROVIDER_ID.to_string(),
            name: "MateSec Offline Heuristic".to_string(),
            protocol: "offline".to_string(),
            default_base_url: "local://heuristic".to_string(),
            requires_api_key: false,
            description: "Zero-dependency local decision engine for air-gapped networks with no GPU or API keys.".to_string(),
            category: "local".to_string(),
            models: ProviderConfig::offline_default().models,
        },
        ProviderPreset {
            id: "ollama".to_string(),
            name: "Ollama (Local)".to_string(),
            protocol: "ollama".to_string(),
            default_base_url: "http://127.0.0.1:11434".to_string(),
            requires_api_key: false,
            description: "Run open-weights LLMs privately inside your intranet or laptop via Ollama.".to_string(),
            category: "local".to_string(),
            models: vec![
                ModelSpec {
                    id: "qwen2.5:14b".to_string(),
                    display_name: "Qwen 2.5 14B".to_string(),
                    capabilities: vec!["chat".to_string(), "tools".to_string()],
                    context_window: 32_768,
                    max_output_tokens: 4_096,
                    supports_reasoning: false,
                    reasoning_efforts: vec![],
                    default_effort: None,
                },
                ModelSpec {
                    id: "deepseek-r1:14b".to_string(),
                    display_name: "DeepSeek-R1 14B".to_string(),
                    capabilities: vec!["chat".to_string(), "reasoning".to_string()],
                    context_window: 65_536,
                    max_output_tokens: 8_192,
                    supports_reasoning: true,
                    reasoning_efforts: vec!["low".to_string(), "medium".to_string(), "high".to_string()],
                    default_effort: Some("medium".to_string()),
                },
                ModelSpec {
                    id: "nomic-embed-text".to_string(),
                    display_name: "Nomic Embed Text".to_string(),
                    capabilities: vec!["embedding".to_string()],
                    context_window: 8_192,
                    max_output_tokens: 0,
                    supports_reasoning: false,
                    reasoning_efforts: vec![],
                    default_effort: None,
                },
            ],
        },
        ProviderPreset {
            id: "openai".to_string(),
            name: "OpenAI".to_string(),
            protocol: "openai-compatible".to_string(),
            default_base_url: "https://api.openai.com/v1".to_string(),
            requires_api_key: true,
            description: "GPT-5 / GPT-4.1 and o3 reasoning models via the OpenAI API.".to_string(),
            category: "cloud".to_string(),
            models: vec![
                ModelSpec {
                    id: "gpt-4.1".to_string(),
                    display_name: "GPT-4.1".to_string(),
                    capabilities: vec!["chat".to_string(), "tools".to_string(), "vision".to_string()],
                    context_window: 1_047_576,
                    max_output_tokens: 16_384,
                    supports_reasoning: false,
                    reasoning_efforts: vec![],
                    default_effort: None,
                },
                ModelSpec {
                    id: "gpt-5".to_string(),
                    display_name: "GPT-5".to_string(),
                    capabilities: vec!["chat".to_string(), "tools".to_string(), "reasoning".to_string()],
                    context_window: 400_000,
                    max_output_tokens: 32_768,
                    supports_reasoning: true,
                    reasoning_efforts: vec!["low".to_string(), "medium".to_string(), "high".to_string()],
                    default_effort: Some("medium".to_string()),
                },
                ModelSpec {
                    id: "text-embedding-3-small".to_string(),
                    display_name: "Text Embedding 3 Small".to_string(),
                    capabilities: vec!["embedding".to_string()],
                    context_window: 8_191,
                    max_output_tokens: 0,
                    supports_reasoning: false,
                    reasoning_efforts: vec![],
                    default_effort: None,
                },
            ],
        },
        ProviderPreset {
            id: "anthropic".to_string(),
            name: "Anthropic".to_string(),
            protocol: "anthropic".to_string(),
            default_base_url: "https://api.anthropic.com".to_string(),
            requires_api_key: true,
            description: "Claude Sonnet 4 & Opus 4 with extended thinking budgets for deep incident analysis.".to_string(),
            category: "cloud".to_string(),
            models: vec![
                ModelSpec {
                    id: "claude-sonnet-4-20250514".to_string(),
                    display_name: "Claude Sonnet 4".to_string(),
                    capabilities: vec!["chat".to_string(), "tools".to_string(), "reasoning".to_string()],
                    context_window: 200_000,
                    max_output_tokens: 16_384,
                    supports_reasoning: true,
                    reasoning_efforts: vec!["1024".to_string(), "4096".to_string(), "8192".to_string(), "16384".to_string()],
                    default_effort: Some("4096".to_string()),
                },
                ModelSpec {
                    id: "claude-opus-4-20250514".to_string(),
                    display_name: "Claude Opus 4".to_string(),
                    capabilities: vec!["chat".to_string(), "tools".to_string(), "reasoning".to_string()],
                    context_window: 200_000,
                    max_output_tokens: 16_384,
                    supports_reasoning: true,
                    reasoning_efforts: vec!["4096".to_string(), "8192".to_string(), "16384".to_string()],
                    default_effort: Some("4096".to_string()),
                },
            ],
        },
        ProviderPreset {
            id: "gemini".to_string(),
            name: "Google Gemini".to_string(),
            protocol: "gemini".to_string(),
            default_base_url: "https://generativelanguage.googleapis.com/v1beta".to_string(),
            requires_api_key: true,
            description: "Long-context Gemini 2.5 Pro & Flash models ideal for correlating full gateway audit logs.".to_string(),
            category: "cloud".to_string(),
            models: vec![
                ModelSpec {
                    id: "gemini-2.5-pro".to_string(),
                    display_name: "Gemini 2.5 Pro".to_string(),
                    capabilities: vec!["chat".to_string(), "tools".to_string(), "reasoning".to_string()],
                    context_window: 1_048_576,
                    max_output_tokens: 65_536,
                    supports_reasoning: true,
                    reasoning_efforts: vec!["low".to_string(), "medium".to_string(), "high".to_string()],
                    default_effort: Some("high".to_string()),
                },
                ModelSpec {
                    id: "gemini-2.5-flash".to_string(),
                    display_name: "Gemini 2.5 Flash".to_string(),
                    capabilities: vec!["chat".to_string(), "tools".to_string(), "fast".to_string()],
                    context_window: 1_048_576,
                    max_output_tokens: 65_536,
                    supports_reasoning: true,
                    reasoning_efforts: vec!["low".to_string(), "medium".to_string(), "high".to_string()],
                    default_effort: Some("medium".to_string()),
                },
            ],
        },
        ProviderPreset {
            id: "deepseek".to_string(),
            name: "DeepSeek".to_string(),
            protocol: "openai-compatible".to_string(),
            default_base_url: "https://api.deepseek.com/v1".to_string(),
            requires_api_key: true,
            description: "High-efficiency DeepSeek Chat and Reasoner endpoints compatible with OpenAI SDKs.".to_string(),
            category: "cloud".to_string(),
            models: vec![
                ModelSpec {
                    id: "deepseek-chat".to_string(),
                    display_name: "DeepSeek Chat".to_string(),
                    capabilities: vec!["chat".to_string(), "tools".to_string(), "fast".to_string()],
                    context_window: 128_000,
                    max_output_tokens: 8_192,
                    supports_reasoning: false,
                    reasoning_efforts: vec![],
                    default_effort: None,
                },
                ModelSpec {
                    id: "deepseek-reasoner".to_string(),
                    display_name: "DeepSeek Reasoner".to_string(),
                    capabilities: vec!["chat".to_string(), "reasoning".to_string()],
                    context_window: 128_000,
                    max_output_tokens: 8_192,
                    supports_reasoning: true,
                    reasoning_efforts: vec!["medium".to_string(), "high".to_string()],
                    default_effort: Some("high".to_string()),
                },
            ],
        },
        ProviderPreset {
            id: "openrouter".to_string(),
            name: "OpenRouter".to_string(),
            protocol: "openai-compatible".to_string(),
            default_base_url: "https://openrouter.ai/api/v1".to_string(),
            requires_api_key: true,
            description: "Unified multi-vendor gateway providing fallback routing across leading model families.".to_string(),
            category: "cloud".to_string(),
            models: vec![ModelSpec {
                id: "anthropic/claude-sonnet-4".to_string(),
                display_name: "Claude Sonnet 4 (OpenRouter)".to_string(),
                capabilities: vec!["chat".to_string(), "tools".to_string()],
                context_window: 200_000,
                max_output_tokens: 16_384,
                supports_reasoning: true,
                reasoning_efforts: vec!["low".to_string(), "medium".to_string(), "high".to_string()],
                default_effort: Some("medium".to_string()),
            }],
        },
        ProviderPreset {
            id: "custom-openai".to_string(),
            name: "Custom OpenAI-Compatible".to_string(),
            protocol: "openai-compatible".to_string(),
            default_base_url: "http://127.0.0.1:8000/v1".to_string(),
            requires_api_key: false,
            description: "Connect internal vLLM, LiteLLM, LM Studio, or corporate AI gateways.".to_string(),
            category: "custom".to_string(),
            models: vec![ModelSpec {
                id: "default-model".to_string(),
                display_name: "Default Model".to_string(),
                capabilities: vec!["chat".to_string(), "tools".to_string()],
                context_window: 65_536,
                max_output_tokens: 4_096,
                supports_reasoning: false,
                reasoning_efforts: vec![],
                default_effort: None,
            }],
        },
    ]
}

fn parse_host_port(base_url: &str) -> Option<String> {
    let trimmed = base_url.trim();
    if trimmed.is_empty() || trimmed.starts_with("local://") {
        return None;
    }
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        ("http", r)
    } else {
        ("http", trimmed)
    };
    let authority = rest.split('/').next().unwrap_or(rest).trim();
    if authority.is_empty() {
        return None;
    }
    if authority.contains(':') {
        Some(authority.to_string())
    } else {
        let default_port = if scheme == "https" { 443 } else { 80 };
        Some(format!("{authority}:{default_port}"))
    }
}

/// Probe a configured model provider (instant 0ms for offline heuristic, bounded TCP check otherwise).
pub async fn probe_provider(provider: &ProviderConfig) -> ProbeResult {
    if provider.protocol == "offline" || provider.id == OFFLINE_PROVIDER_ID {
        return ProbeResult {
            ok: true,
            status: "healthy".to_string(),
            latency_ms: 0,
            message: "Built-in offline heuristic engine ready (no external network required).".to_string(),
        };
    }

    let Some(host_port) = parse_host_port(&provider.base_url) else {
        return ProbeResult {
            ok: false,
            status: "offline".to_string(),
            latency_ms: 0,
            message: format!("Invalid base URL '{}'", provider.base_url),
        };
    };

    let timeout_ms = provider.timeout_ms.clamp(500, 10_000);
    let started = Instant::now();
    match tokio::time::timeout(
        Duration::from_millis(timeout_ms),
        tokio::net::TcpStream::connect(&host_port),
    )
    .await
    {
        Ok(Ok(_stream)) => ProbeResult {
            ok: true,
            status: "healthy".to_string(),
            latency_ms: started.elapsed().as_millis() as u64,
            message: format!("TCP endpoint {host_port} reachable."),
        },
        Ok(Err(err)) => ProbeResult {
            ok: false,
            status: "offline".to_string(),
            latency_ms: started.elapsed().as_millis() as u64,
            message: format!("Connection failed ({host_port}): {err}"),
        },
        Err(_) => ProbeResult {
            ok: false,
            status: "degraded".to_string(),
            latency_ms: timeout_ms,
            message: format!("Timed out reaching {host_port} after {timeout_ms}ms."),
        },
    }
}

/// Thread-safe SQLite WAL persistence for model providers and the active model routing pool.
#[derive(Clone)]
pub struct ModelConfigStore {
    conn: Arc<Mutex<Connection>>,
}

impl ModelConfigStore {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path)
            .map_err(|e| MateSecError::Storage(format!("failed opening model config db: {e}")))?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()
            .map_err(|e| MateSecError::Storage(format!("failed opening model memory db: {e}")))?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS model_providers (
                 id TEXT PRIMARY KEY,
                 config_json TEXT NOT NULL,
                 updated_at_ms INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS active_model_pool (
                 id INTEGER PRIMARY KEY CHECK (id = 1),
                 pool_json TEXT NOT NULL,
                 updated_at_ms INTEGER NOT NULL
             );",
        )
        .map_err(|e| MateSecError::Storage(format!("model config schema init failed: {e}")))?;

        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        if store.get_provider(OFFLINE_PROVIDER_ID)?.is_none() {
            store.upsert_provider(&ProviderConfig::offline_default())?;
        }
        let has_pool: i64 = {
            let guard = store.lock_conn();
            guard
                .query_row("SELECT COUNT(*) FROM active_model_pool WHERE id = 1", [], |r| {
                    r.get(0)
                })
                .unwrap_or(0)
        };
        if has_pool == 0 {
            store.save_pool(&ActiveModelPool::default())?;
        }
        Ok(store)
    }

    fn lock_conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn list_providers(&self) -> Result<Vec<ProviderConfig>> {
        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare("SELECT config_json FROM model_providers ORDER BY id ASC")
            .map_err(|e| MateSecError::Storage(format!("failed listing providers: {e}")))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|e| MateSecError::Storage(format!("failed mapping providers: {e}")))?;
        let mut out = Vec::new();
        for raw in rows.flatten() {
            if let Ok(cfg) = serde_json::from_str::<ProviderConfig>(&raw) {
                out.push(cfg);
            }
        }
        Ok(out)
    }

    pub fn get_provider(&self, id: &str) -> Result<Option<ProviderConfig>> {
        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare("SELECT config_json FROM model_providers WHERE id = ?1")
            .map_err(|e| MateSecError::Storage(format!("failed preparing get_provider: {e}")))?;
        let mut rows = stmt
            .query(params![id.trim()])
            .map_err(|e| MateSecError::Storage(format!("failed querying provider: {e}")))?;
        if let Some(row) = rows
            .next()
            .map_err(|e| MateSecError::Storage(format!("failed reading provider row: {e}")))?
        {
            let raw: String = row
                .get(0)
                .map_err(|e| MateSecError::Storage(format!("invalid provider row: {e}")))?;
            let cfg = serde_json::from_str::<ProviderConfig>(&raw)
                .map_err(|e| MateSecError::Storage(format!("invalid provider json: {e}")))?;
            Ok(Some(cfg))
        } else {
            Ok(None)
        }
    }

    /// Upsert a provider config while preserving an existing stored `api_key` if the incoming
    /// value is empty or masked (`••••` / `***`).
    pub fn upsert_provider(&self, incoming: &ProviderConfig) -> Result<ProviderConfig> {
        let id = incoming.id.trim();
        if id.is_empty() {
            return Err(MateSecError::Config("provider id cannot be empty".to_string()));
        }
        let mut cfg = incoming.clone();
        cfg.id = id.to_string();
        if let Some(existing) = self.get_provider(id)? {
            if is_masked_secret(&cfg.api_key) {
                cfg.api_key = existing.api_key;
            }
        }
        let json = serde_json::to_string(&cfg)
            .map_err(|e| MateSecError::Storage(format!("failed serializing provider: {e}")))?;
        let now_ms = Utc::now().timestamp_millis();
        let conn = self.lock_conn();
        conn.execute(
            "INSERT INTO model_providers (id, config_json, updated_at_ms)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(id) DO UPDATE SET
               config_json = excluded.config_json,
               updated_at_ms = excluded.updated_at_ms",
            params![cfg.id, json, now_ms],
        )
        .map_err(|e| MateSecError::Storage(format!("failed saving provider: {e}")))?;
        Ok(cfg)
    }

    pub fn update_health(&self, id: &str, probe: &ProbeResult) -> Result<()> {
        if let Some(mut cfg) = self.get_provider(id)? {
            cfg.health_status = probe.status.clone();
            cfg.last_latency_ms = probe.latency_ms;
            cfg.last_checked_ms = Utc::now().timestamp_millis();
            let _ = self.upsert_provider(&cfg)?;
        }
        Ok(())
    }

    pub fn delete_provider(&self, id: &str) -> Result<bool> {
        if id.trim() == OFFLINE_PROVIDER_ID {
            return Err(MateSecError::Config(
                "cannot delete built-in offline-heuristic provider".to_string(),
            ));
        }
        let conn = self.lock_conn();
        let affected = conn
            .execute("DELETE FROM model_providers WHERE id = ?1", params![id.trim()])
            .map_err(|e| MateSecError::Storage(format!("failed deleting provider: {e}")))?;
        Ok(affected > 0)
    }

    pub fn get_pool(&self) -> Result<ActiveModelPool> {
        let conn = self.lock_conn();
        let raw: String = conn
            .query_row("SELECT pool_json FROM active_model_pool WHERE id = 1", [], |r| {
                r.get(0)
            })
            .map_err(|e| MateSecError::Storage(format!("failed loading model pool: {e}")))?;
        serde_json::from_str(&raw)
            .map_err(|e| MateSecError::Storage(format!("invalid model pool json: {e}")))
    }

    pub fn save_pool(&self, pool: &ActiveModelPool) -> Result<()> {
        let json = serde_json::to_string(pool)
            .map_err(|e| MateSecError::Storage(format!("failed serializing model pool: {e}")))?;
        let now_ms = Utc::now().timestamp_millis();
        let conn = self.lock_conn();
        conn.execute(
            "INSERT INTO active_model_pool (id, pool_json, updated_at_ms)
             VALUES (1, ?1, ?2)
             ON CONFLICT(id) DO UPDATE SET
               pool_json = excluded.pool_json,
               updated_at_ms = excluded.updated_at_ms",
            params![json, now_ms],
        )
        .map_err(|e| MateSecError::Storage(format!("failed saving model pool: {e}")))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presets_and_secret_masking() {
        let presets = builtin_provider_presets();
        assert_eq!(presets.len(), 8);
        assert_eq!(mask_secret(""), "");
        assert_eq!(mask_secret("short"), "••••••••");
        assert_eq!(mask_secret("sk-1234567890abcdef"), "sk-1••••cdef");
    }

    #[test]
    fn fallback_routing_uses_offline_when_primary_disabled() {
        let offline = ProviderConfig::offline_default();
        let mut cloud = ProviderConfig {
            id: "openai-prod".to_string(),
            preset_id: "openai".to_string(),
            name: "OpenAI".to_string(),
            protocol: "openai-compatible".to_string(),
            base_url: "https://api.openai.com/v1".to_string(),
            api_key: "sk-secret123456".to_string(),
            enabled: false,
            timeout_ms: 3000,
            models: vec![],
            health_status: "offline".to_string(),
            last_latency_ms: 0,
            last_checked_ms: 0,
        };
        let pool = ActiveModelPool {
            primary: ModelRef {
                provider_id: "openai-prod".to_string(),
                model_id: "gpt-4.1".to_string(),
            },
            fast: ModelRef::offline_guard(),
            embedding: None,
            fallback_chain: vec![ModelRef::offline_guard()],
        };
        let resolved = pool.resolve_slot("primary", &[offline.clone(), cloud.clone()]);
        assert_eq!(resolved, ModelRef::offline_guard());

        cloud.enabled = true;
        let resolved_online = pool.resolve_slot("primary", &[offline, cloud]);
        assert_eq!(resolved_online.provider_id, "openai-prod");
    }

    #[test]
    fn store_preserves_secret_and_protects_offline() {
        let store = ModelConfigStore::open_in_memory().expect("open model store");
        let list = store.list_providers().expect("list");
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, OFFLINE_PROVIDER_ID);

        let err = store.delete_provider(OFFLINE_PROVIDER_ID).unwrap_err();
        assert!(err.to_string().contains("offline-heuristic"));

        let created = store
            .upsert_provider(&ProviderConfig {
                id: "my-openai".to_string(),
                preset_id: "openai".to_string(),
                name: "My OpenAI".to_string(),
                protocol: "openai-compatible".to_string(),
                base_url: "https://api.openai.com/v1".to_string(),
                api_key: "sk-abcdef123456789".to_string(),
                enabled: true,
                timeout_ms: 5000,
                models: vec![],
                health_status: "unknown".to_string(),
                last_latency_ms: 0,
                last_checked_ms: 0,
            })
            .expect("insert provider");
        assert_eq!(created.redacted().api_key, "sk-a••••6789");

        // Update with masked key preserves original secret.
        let mut update = created.redacted();
        update.name = "My OpenAI Renamed".to_string();
        let saved = store.upsert_provider(&update).expect("update provider");
        assert_eq!(saved.api_key, "sk-abcdef123456789");
        assert_eq!(saved.name, "My OpenAI Renamed");

        assert!(store.delete_provider("my-openai").expect("delete"));
    }

    #[tokio::test]
    async fn offline_probe_is_instant_healthy() {
        let res = probe_provider(&ProviderConfig::offline_default()).await;
        assert!(res.ok);
        assert_eq!(res.status, "healthy");
        assert_eq!(res.latency_ms, 0);
    }
}
