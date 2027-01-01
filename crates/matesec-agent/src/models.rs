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
    /// `cn` | `global` | `local`
    #[serde(default)]
    pub region: String,
    /// Common API key prefix hint (e.g. `sk-`, `gsk_`, `ms-`, `bce-v3/`).
    #[serde(default)]
    pub api_key_prefix: String,
    /// Official docs or API key console URL.
    #[serde(default)]
    pub docs_url: String,
    /// Capability/scenario tags (e.g. `cn-direct`, `reasoning`, `embedding`, `coding-plan`).
    #[serde(default)]
    pub tags: Vec<String>,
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

fn spec(id: &str, name: &str, caps: &[&str], ctx: u32, max_out: u32) -> ModelSpec {
    ModelSpec {
        id: id.to_string(),
        display_name: name.to_string(),
        capabilities: caps.iter().map(|s| s.to_string()).collect(),
        context_window: ctx,
        max_output_tokens: max_out,
        supports_reasoning: false,
        reasoning_efforts: vec![],
        default_effort: None,
    }
}

fn spec_r(
    id: &str,
    name: &str,
    caps: &[&str],
    ctx: u32,
    max_out: u32,
    efforts: &[&str],
    default_effort: &str,
) -> ModelSpec {
    ModelSpec {
        id: id.to_string(),
        display_name: name.to_string(),
        capabilities: caps.iter().map(|s| s.to_string()).collect(),
        context_window: ctx,
        max_output_tokens: max_out,
        supports_reasoning: true,
        reasoning_efforts: efforts.iter().map(|s| s.to_string()).collect(),
        default_effort: Some(default_effort.to_string()),
    }
}

/// Return the 28 curated provider presets benchmarked from Octop,
/// covering 16 domestic CN direct endpoints, 7 global cloud/aggregator providers,
/// and 5 local/private/intranet inference gateways.
pub fn builtin_provider_presets() -> Vec<ProviderPreset> {
    let tags = |arr: &[&str]| arr.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    vec![
        // --- Local / Private / Intranet (5) ---
        ProviderPreset {
            id: OFFLINE_PROVIDER_ID.to_string(),
            name: "MateSec Offline Heuristic".to_string(),
            protocol: "offline".to_string(),
            default_base_url: "local://heuristic".to_string(),
            requires_api_key: false,
            description: "Zero-dependency local decision engine for air-gapped networks with no GPU or API keys.".to_string(),
            category: "local".to_string(),
            region: "local".to_string(),
            api_key_prefix: String::new(),
            docs_url: String::new(),
            tags: tags(&["offline", "no-key", "fast"]),
            models: ProviderConfig::offline_default().models,
        },
        ProviderPreset {
            id: "ollama".to_string(),
            name: "Ollama".to_string(),
            protocol: "ollama".to_string(),
            default_base_url: "http://127.0.0.1:11434".to_string(),
            requires_api_key: false,
            description: "Run open-weights LLMs privately inside your intranet or laptop via Ollama.".to_string(),
            category: "local".to_string(),
            region: "local".to_string(),
            api_key_prefix: String::new(),
            docs_url: "https://ollama.com/search".to_string(),
            tags: tags(&["local", "no-key", "reasoning", "embedding"]),
            models: vec![
                spec("qwen3:14b", "Qwen 3 14B", &["chat", "tools", "reasoning"], 40_960, 8_192),
                spec("qwen2.5:14b", "Qwen 2.5 14B", &["chat", "tools"], 32_768, 4_096),
                spec_r("deepseek-r1:14b", "DeepSeek-R1 14B", &["chat", "reasoning"], 65_536, 8_192, &["low", "medium", "high"], "medium"),
                spec("bge-m3", "BGE-M3", &["embedding"], 8_192, 0),
                spec("nomic-embed-text", "Nomic Embed Text", &["embedding"], 8_192, 0),
            ],
        },
        ProviderPreset {
            id: "vllm".to_string(),
            name: "vLLM / SGLang".to_string(),
            protocol: "openai-compatible".to_string(),
            default_base_url: "http://127.0.0.1:8000/v1".to_string(),
            requires_api_key: false,
            description: "High-throughput intranet GPU inference server compatible with OpenAI chat APIs.".to_string(),
            category: "local".to_string(),
            region: "local".to_string(),
            api_key_prefix: String::new(),
            docs_url: "https://docs.vllm.ai/".to_string(),
            tags: tags(&["local", "intranet", "no-key", "reasoning"]),
            models: vec![
                spec("Qwen/Qwen3-32B", "Qwen3 32B", &["chat", "tools"], 40_960, 8_192),
                spec_r("deepseek-ai/DeepSeek-R1-Distill-Qwen-32B", "DeepSeek-R1 Distill Qwen 32B", &["chat", "reasoning"], 65_536, 8_192, &["medium", "high"], "high"),
            ],
        },
        ProviderPreset {
            id: "lmstudio".to_string(),
            name: "LM Studio / llama.cpp".to_string(),
            protocol: "openai-compatible".to_string(),
            default_base_url: "http://127.0.0.1:1234/v1".to_string(),
            requires_api_key: false,
            description: "Local desktop inference endpoint for Apple Silicon / CPU quantized GGUF models.".to_string(),
            category: "local".to_string(),
            region: "local".to_string(),
            api_key_prefix: String::new(),
            docs_url: "https://lmstudio.ai/docs".to_string(),
            tags: tags(&["local", "no-key", "reasoning"]),
            models: vec![
                spec("qwen2.5-14b-instruct", "Qwen 2.5 14B Instruct", &["chat", "tools"], 32_768, 4_096),
                spec_r("deepseek-r1-distill-qwen-14b", "DeepSeek-R1 Distill Qwen 14B", &["chat", "reasoning"], 32_768, 8_192, &["low", "medium", "high"], "medium"),
            ],
        },
        ProviderPreset {
            id: "custom-openai".to_string(),
            name: "Custom OpenAI-Compatible".to_string(),
            protocol: "openai-compatible".to_string(),
            default_base_url: "http://127.0.0.1:3000/v1".to_string(),
            requires_api_key: false,
            description: "Connect OneAPI, NewAPI, LiteLLM, or private corporate AI gateways.".to_string(),
            category: "custom".to_string(),
            region: "local".to_string(),
            api_key_prefix: "sk-".to_string(),
            docs_url: String::new(),
            tags: tags(&["custom", "gateway", "no-key"]),
            models: vec![
                spec("default-model", "Default Model", &["chat", "tools"], 65_536, 4_096),
            ],
        },

        // --- Domestic CN Direct (16) ---
        ProviderPreset {
            id: "deepseek".to_string(),
            name: "DeepSeek (深度求索)".to_string(),
            protocol: "openai-compatible".to_string(),
            default_base_url: "https://api.deepseek.com/v1".to_string(),
            requires_api_key: true,
            description: "High-efficiency DeepSeek Chat, Reasoner, V4 Pro and Flash endpoints.".to_string(),
            category: "cloud".to_string(),
            region: "cn".to_string(),
            api_key_prefix: "sk-".to_string(),
            docs_url: "https://api-docs.deepseek.com/".to_string(),
            tags: tags(&["cn-direct", "reasoning", "fast"]),
            models: vec![
                spec("deepseek-chat", "DeepSeek Chat", &["chat", "tools", "fast"], 128_000, 8_192),
                spec_r("deepseek-reasoner", "DeepSeek Reasoner", &["chat", "reasoning"], 128_000, 8_192, &["medium", "high"], "high"),
                spec_r("deepseek-v4-pro", "DeepSeek V4 Pro", &["chat", "tools", "reasoning"], 128_000, 16_384, &["high", "max"], "high"),
                spec_r("deepseek-flash", "DeepSeek Flash", &["chat", "tools", "fast", "reasoning"], 128_000, 8_192, &["high", "max"], "high"),
            ],
        },
        ProviderPreset {
            id: "dashscope".to_string(),
            name: "阿里云百炼 (DashScope / 通义千问)".to_string(),
            protocol: "openai-compatible".to_string(),
            default_base_url: "https://dashscope.aliyuncs.com/compatible-mode/v1".to_string(),
            requires_api_key: true,
            description: "Alibaba Cloud Model Studio hosting Qwen3, QwQ reasoning, Coder, and text-embedding-v4.".to_string(),
            category: "cloud".to_string(),
            region: "cn".to_string(),
            api_key_prefix: "sk-".to_string(),
            docs_url: "https://help.aliyun.com/zh/model-studio/".to_string(),
            tags: tags(&["cn-direct", "reasoning", "embedding", "coding"]),
            models: vec![
                spec_r("qwen3-max", "Qwen3 Max", &["chat", "tools", "reasoning"], 128_000, 8_192, &["low", "medium", "high"], "medium"),
                spec("qwen-plus", "Qwen Plus", &["chat", "tools"], 131_072, 8_192),
                spec("qwen-turbo", "Qwen Turbo", &["chat", "tools", "fast"], 131_072, 8_192),
                spec_r("qwq-plus", "QwQ Plus", &["chat", "reasoning"], 131_072, 8_192, &["medium", "high"], "high"),
                spec("qwen3-coder-plus", "Qwen3 Coder Plus", &["chat", "tools", "coding"], 131_072, 16_384),
                spec("text-embedding-v4", "Text Embedding v4", &["embedding"], 8_192, 0),
            ],
        },
        ProviderPreset {
            id: "volcengine-cn".to_string(),
            name: "火山方舟 (豆包 Doubao)".to_string(),
            protocol: "openai-compatible".to_string(),
            default_base_url: "https://ark.cn-beijing.volces.com/api/v3".to_string(),
            requires_api_key: true,
            description: "ByteDance Volcano Ark platform serving Doubao 1.5/Seed and hosted DeepSeek R1/V3.".to_string(),
            category: "cloud".to_string(),
            region: "cn".to_string(),
            api_key_prefix: String::new(),
            docs_url: "https://www.volcengine.com/docs/82379/1399008".to_string(),
            tags: tags(&["cn-direct", "reasoning"]),
            models: vec![
                spec("doubao-1-5-pro-256k", "Doubao 1.5 Pro 256K", &["chat", "tools"], 256_000, 12_288),
                spec_r("doubao-1-5-thinking-pro", "Doubao 1.5 Thinking Pro", &["chat", "reasoning"], 128_000, 16_384, &["medium", "high"], "high"),
                spec_r("doubao-seed-1-6", "Doubao Seed 1.6", &["chat", "tools", "reasoning"], 256_000, 16_384, &["low", "medium", "high"], "medium"),
                spec_r("deepseek-r1-250120", "DeepSeek R1 (Ark)", &["chat", "reasoning"], 96_000, 16_384, &["medium", "high"], "high"),
                spec("deepseek-v3-250324", "DeepSeek V3 (Ark)", &["chat", "tools"], 96_000, 16_384),
            ],
        },
        ProviderPreset {
            id: "zhipu-cn".to_string(),
            name: "智谱 BigModel (GLM)".to_string(),
            protocol: "openai-compatible".to_string(),
            default_base_url: "https://open.bigmodel.cn/api/paas/v4".to_string(),
            requires_api_key: true,
            description: "Zhipu AI BigModel platform with GLM-5, GLM-4.7 thinking, Flash, and Embedding-3.".to_string(),
            category: "cloud".to_string(),
            region: "cn".to_string(),
            api_key_prefix: String::new(),
            docs_url: "https://docs.bigmodel.cn/".to_string(),
            tags: tags(&["cn-direct", "reasoning", "embedding"]),
            models: vec![
                spec_r("glm-5", "GLM-5", &["chat", "tools", "reasoning"], 128_000, 16_384, &["low", "medium", "high"], "medium"),
                spec_r("glm-4.7", "GLM-4.7", &["chat", "tools", "reasoning"], 128_000, 16_384, &["low", "medium", "high"], "medium"),
                spec("glm-4-plus", "GLM-4 Plus", &["chat", "tools"], 128_000, 4_096),
                spec("glm-4-flash", "GLM-4 Flash", &["chat", "tools", "fast"], 128_000, 4_096),
                spec("embedding-3", "Embedding-3", &["embedding"], 8_192, 0),
            ],
        },
        ProviderPreset {
            id: "kimi-cn".to_string(),
            name: "月之暗面 Kimi (Moonshot 中国站)".to_string(),
            protocol: "openai-compatible".to_string(),
            default_base_url: "https://api.moonshot.cn/v1".to_string(),
            requires_api_key: true,
            description: "Moonshot AI China endpoint featuring Kimi K2.5, K2 Thinking, and long-context models.".to_string(),
            category: "cloud".to_string(),
            region: "cn".to_string(),
            api_key_prefix: "sk-".to_string(),
            docs_url: "https://platform.moonshot.cn/docs/overview".to_string(),
            tags: tags(&["cn-direct", "reasoning", "long-context"]),
            models: vec![
                spec_r("kimi-k2.5", "Kimi K2.5", &["chat", "tools", "vision", "reasoning"], 256_000, 16_384, &["low", "medium", "high"], "medium"),
                spec_r("kimi-k2-thinking", "Kimi K2 Thinking", &["chat", "tools", "reasoning"], 256_000, 16_384, &["medium", "high"], "high"),
                spec("moonshot-v1-128k", "Moonshot v1 128K", &["chat", "tools"], 128_000, 8_192),
                spec("moonshot-v1-32k", "Moonshot v1 32K", &["chat", "tools", "fast"], 32_000, 4_096),
            ],
        },
        ProviderPreset {
            id: "minimax-cn".to_string(),
            name: "MiniMax (稀宇科技)".to_string(),
            protocol: "openai-compatible".to_string(),
            default_base_url: "https://api.minimaxi.com/v1".to_string(),
            requires_api_key: true,
            description: "MiniMax China OpenAI-compatible API with M2.7, M2.5 reasoning, and ultra-long context.".to_string(),
            category: "cloud".to_string(),
            region: "cn".to_string(),
            api_key_prefix: String::new(),
            docs_url: "https://platform.minimaxi.com/".to_string(),
            tags: tags(&["cn-direct", "reasoning"]),
            models: vec![
                spec_r("MiniMax-M2.7", "MiniMax M2.7", &["chat", "tools", "reasoning"], 204_800, 16_384, &["medium", "high"], "high"),
                spec_r("MiniMax-M2.5", "MiniMax M2.5", &["chat", "tools", "reasoning"], 204_800, 16_384, &["medium", "high"], "medium"),
                spec("MiniMax-Text-01", "MiniMax Text 01", &["chat", "tools"], 1_000_000, 8_192),
            ],
        },
        ProviderPreset {
            id: "tencent-hunyuan".to_string(),
            name: "腾讯混元 (Tencent Hunyuan)".to_string(),
            protocol: "openai-compatible".to_string(),
            default_base_url: "https://api.hunyuan.cloud.tencent.com/v1".to_string(),
            requires_api_key: true,
            description: "Tencent Hunyuan Cloud direct API for TurboS, T1 reasoning, Large, and Embeddings.".to_string(),
            category: "cloud".to_string(),
            region: "cn".to_string(),
            api_key_prefix: "sk-".to_string(),
            docs_url: "https://cloud.tencent.com/document/product/1729".to_string(),
            tags: tags(&["cn-direct", "reasoning", "embedding"]),
            models: vec![
                spec("hunyuan-turbos-latest", "Hunyuan TurboS", &["chat", "tools", "fast"], 128_000, 8_192),
                spec_r("hunyuan-t1-latest", "Hunyuan T1", &["chat", "reasoning"], 128_000, 16_384, &["medium", "high"], "high"),
                spec("hunyuan-large", "Hunyuan Large", &["chat", "tools"], 256_000, 8_192),
                spec("hunyuan-embedding", "Hunyuan Embedding", &["embedding"], 1_024, 0),
            ],
        },
        ProviderPreset {
            id: "tencent-token-plan".to_string(),
            name: "腾讯云 Token Plan / TokenHub".to_string(),
            protocol: "openai-compatible".to_string(),
            default_base_url: "https://tokenhub.tencentmaas.com/plan/v3".to_string(),
            requires_api_key: true,
            description: "Tencent Cloud unified Token Plan subscription routing DeepSeek V4, Kimi, GLM-5, and HY4.".to_string(),
            category: "cloud".to_string(),
            region: "cn".to_string(),
            api_key_prefix: "sk-".to_string(),
            docs_url: "https://cloud.tencent.com/document/product/1823".to_string(),
            tags: tags(&["cn-direct", "coding-plan", "aggregator", "reasoning"]),
            models: vec![
                spec_r("deepseek-v4-pro", "DeepSeek V4 Pro", &["chat", "tools", "reasoning"], 128_000, 16_384, &["high", "max"], "high"),
                spec_r("deepseek-v4-flash", "DeepSeek V4 Flash", &["chat", "tools", "fast", "reasoning"], 128_000, 8_192, &["high", "max"], "high"),
                spec_r("kimi-k2.5", "Kimi K2.5", &["chat", "tools", "reasoning"], 256_000, 16_384, &["medium", "high"], "medium"),
                spec_r("glm-5", "GLM-5", &["chat", "tools", "reasoning"], 128_000, 16_384, &["medium", "high"], "medium"),
                spec_r("hy4", "Hunyuan HY4", &["chat", "tools", "reasoning"], 128_000, 8_192, &["medium", "high"], "medium"),
                spec("tc-code-latest", "Tencent Code Latest", &["chat", "tools", "coding"], 128_000, 16_384),
            ],
        },
        ProviderPreset {
            id: "tencent-hai".to_string(),
            name: "腾讯云 HAI".to_string(),
            protocol: "openai-compatible".to_string(),
            default_base_url: "https://api.model.haihub.cn/v1".to_string(),
            requires_api_key: true,
            description: "Tencent Cloud Hyper Application Inventor managed model hub for DeepSeek, Kimi, and MiniMax.".to_string(),
            category: "cloud".to_string(),
            region: "cn".to_string(),
            api_key_prefix: "sk-".to_string(),
            docs_url: "https://cloud.tencent.com/document/product/1721".to_string(),
            tags: tags(&["cn-direct", "reasoning"]),
            models: vec![
                spec_r("DeepSeek-V4-Pro", "DeepSeek V4 Pro", &["chat", "tools", "reasoning"], 128_000, 16_384, &["high", "max"], "high"),
                spec_r("deepseek-flash", "DeepSeek Flash", &["chat", "tools", "fast", "reasoning"], 128_000, 8_192, &["high", "max"], "high"),
                spec_r("Kimi-K2.5", "Kimi K2.5", &["chat", "tools", "reasoning"], 256_000, 16_384, &["medium", "high"], "medium"),
                spec_r("MiniMax-M2.7", "MiniMax M2.7", &["chat", "tools", "reasoning"], 204_800, 16_384, &["medium", "high"], "high"),
            ],
        },
        ProviderPreset {
            id: "siliconflow-cn".to_string(),
            name: "硅基流动 (SiliconFlow 中国站)".to_string(),
            protocol: "openai-compatible".to_string(),
            default_base_url: "https://api.siliconflow.cn/v1".to_string(),
            requires_api_key: true,
            description: "High-speed domestic inference for DeepSeek-R1/V3, Qwen3-235B, Qwen3-Embedding, and BGE-M3.".to_string(),
            category: "cloud".to_string(),
            region: "cn".to_string(),
            api_key_prefix: "sk-".to_string(),
            docs_url: "https://docs.siliconflow.cn/cn/userguide/introduction".to_string(),
            tags: tags(&["cn-direct", "aggregator", "reasoning", "embedding"]),
            models: vec![
                spec_r("deepseek-ai/DeepSeek-R1", "DeepSeek R1", &["chat", "reasoning"], 128_000, 16_384, &["medium", "high"], "high"),
                spec("deepseek-ai/DeepSeek-V3", "DeepSeek V3", &["chat", "tools"], 128_000, 8_192),
                spec_r("Qwen/Qwen3-235B-A22B", "Qwen3 235B A22B", &["chat", "tools", "reasoning"], 131_072, 16_384, &["low", "medium", "high"], "medium"),
                spec("Qwen/Qwen3-Embedding-8B", "Qwen3 Embedding 8B", &["embedding"], 32_768, 0),
                spec("BAAI/bge-m3", "BGE-M3", &["embedding"], 8_192, 0),
            ],
        },
        ProviderPreset {
            id: "modelscope".to_string(),
            name: "魔搭社区 (ModelScope API-Inference)".to_string(),
            protocol: "openai-compatible".to_string(),
            default_base_url: "https://api-inference.modelscope.cn/v1".to_string(),
            requires_api_key: true,
            description: "ModelScope free-quota API inference for Qwen3, DeepSeek-R1, and Coder models.".to_string(),
            category: "cloud".to_string(),
            region: "cn".to_string(),
            api_key_prefix: "ms-".to_string(),
            docs_url: "https://modelscope.cn/docs/model-service/API-Inference/intro".to_string(),
            tags: tags(&["cn-direct", "reasoning", "coding"]),
            models: vec![
                spec("Qwen/Qwen3-32B", "Qwen3 32B", &["chat", "tools"], 131_072, 8_192),
                spec_r("deepseek-ai/DeepSeek-R1", "DeepSeek R1", &["chat", "reasoning"], 128_000, 16_384, &["medium", "high"], "high"),
                spec("Qwen/Qwen2.5-Coder-32B-Instruct", "Qwen2.5 Coder 32B", &["chat", "tools", "coding"], 131_072, 8_192),
            ],
        },
        ProviderPreset {
            id: "qianfan".to_string(),
            name: "百度智能云千帆 (文心 ERNIE)".to_string(),
            protocol: "openai-compatible".to_string(),
            default_base_url: "https://qianfan.baidubce.com/v2".to_string(),
            requires_api_key: true,
            description: "Baidu Cloud Qianfan v2 endpoint supporting ERNIE 4.5, X1 reasoning, DeepSeek-R1, and BGE.".to_string(),
            category: "cloud".to_string(),
            region: "cn".to_string(),
            api_key_prefix: "bce-v3/".to_string(),
            docs_url: "https://cloud.baidu.com/doc/WENXINWORKSHOP/index.html".to_string(),
            tags: tags(&["cn-direct", "reasoning", "embedding"]),
            models: vec![
                spec("ernie-4.5-turbo-128k", "ERNIE 4.5 Turbo 128K", &["chat", "tools"], 128_000, 12_288),
                spec_r("ernie-x1-turbo-32k", "ERNIE X1 Turbo", &["chat", "reasoning"], 32_768, 16_384, &["medium", "high"], "high"),
                spec_r("deepseek-r1", "DeepSeek R1 (Qianfan)", &["chat", "reasoning"], 65_536, 16_384, &["medium", "high"], "high"),
                spec("bge-large-zh", "BGE Large ZH", &["embedding"], 512, 0),
            ],
        },
        ProviderPreset {
            id: "iflytek-spark".to_string(),
            name: "讯飞星火 (iFlytek Spark / Astron)".to_string(),
            protocol: "openai-compatible".to_string(),
            default_base_url: "https://spark-api-open.xf-yun.com/v1".to_string(),
            requires_api_key: true,
            description: "iFlytek Spark OpenAI-compatible gateway with 4.0 Ultra, v3.5, X1 reasoning, and Lite.".to_string(),
            category: "cloud".to_string(),
            region: "cn".to_string(),
            api_key_prefix: String::new(),
            docs_url: "https://xinghuo.xfyun.com/".to_string(),
            tags: tags(&["cn-direct", "reasoning"]),
            models: vec![
                spec("4.0Ultra", "Spark 4.0 Ultra", &["chat", "tools"], 128_000, 8_192),
                spec("generalv3.5", "Spark Max v3.5", &["chat", "tools"], 128_000, 8_192),
                spec_r("x1", "Spark X1", &["chat", "reasoning"], 32_768, 16_384, &["medium", "high"], "high"),
                spec("lite", "Spark Lite", &["chat", "fast"], 8_192, 4_096),
            ],
        },
        ProviderPreset {
            id: "xiaomi-mimo".to_string(),
            name: "小米 MiMo".to_string(),
            protocol: "openai-compatible".to_string(),
            default_base_url: "https://api.xiaomimimo.com/v1".to_string(),
            requires_api_key: true,
            description: "Xiaomi MiMo lightweight reasoning and ultra-fast Flash models for real-time triage.".to_string(),
            category: "cloud".to_string(),
            region: "cn".to_string(),
            api_key_prefix: "sk-".to_string(),
            docs_url: "https://platform.xiaomimimo.com/".to_string(),
            tags: tags(&["cn-direct", "fast", "reasoning"]),
            models: vec![
                spec("mimo-v2-flash", "MiMo v2 Flash", &["chat", "tools", "fast"], 128_000, 8_192),
                spec_r("mimo-7b-rl", "MiMo 7B RL", &["chat", "reasoning"], 32_768, 8_192, &["medium", "high"], "medium"),
            ],
        },
        ProviderPreset {
            id: "stepfun".to_string(),
            name: "阶跃星辰 (StepFun)".to_string(),
            protocol: "openai-compatible".to_string(),
            default_base_url: "https://api.stepfun.com/v1".to_string(),
            requires_api_key: true,
            description: "StepFun platform serving Step-2 flagship, R1-V reasoning, and long-context models.".to_string(),
            category: "cloud".to_string(),
            region: "cn".to_string(),
            api_key_prefix: String::new(),
            docs_url: "https://platform.stepfun.com/docs/overview/quickstart".to_string(),
            tags: tags(&["cn-direct", "reasoning"]),
            models: vec![
                spec("step-2-16k", "Step-2 16K", &["chat", "tools"], 16_384, 4_096),
                spec_r("step-r1-v-mini", "Step R1-V Mini", &["chat", "reasoning"], 100_000, 16_384, &["medium", "high"], "high"),
                spec("step-1-128k", "Step-1 128K", &["chat", "tools"], 128_000, 8_192),
            ],
        },
        ProviderPreset {
            id: "baichuan".to_string(),
            name: "百川智能 (Baichuan)".to_string(),
            protocol: "openai-compatible".to_string(),
            default_base_url: "https://api.baichuan-ai.com/v1".to_string(),
            requires_api_key: true,
            description: "Baichuan AI enterprise chat and Chinese-optimized text embedding models.".to_string(),
            category: "cloud".to_string(),
            region: "cn".to_string(),
            api_key_prefix: "sk-".to_string(),
            docs_url: "https://platform.baichuan-ai.com/docs/api".to_string(),
            tags: tags(&["cn-direct", "embedding"]),
            models: vec![
                spec("Baichuan4-Turbo", "Baichuan 4 Turbo", &["chat", "tools"], 32_768, 4_096),
                spec("Baichuan4-Air", "Baichuan 4 Air", &["chat", "tools", "fast"], 32_768, 4_096),
                spec("Baichuan-Text-Embedding", "Baichuan Text Embedding", &["embedding"], 512, 0),
            ],
        },

        // --- Global Cloud & Aggregators (7) ---
        ProviderPreset {
            id: "openai".to_string(),
            name: "OpenAI".to_string(),
            protocol: "openai-compatible".to_string(),
            default_base_url: "https://api.openai.com/v1".to_string(),
            requires_api_key: true,
            description: "GPT-5, GPT-4.1, GPT-4o, o4-mini reasoning and embedding models via OpenAI API.".to_string(),
            category: "cloud".to_string(),
            region: "global".to_string(),
            api_key_prefix: "sk-".to_string(),
            docs_url: "https://platform.openai.com/docs".to_string(),
            tags: tags(&["global", "reasoning", "embedding"]),
            models: vec![
                spec_r("gpt-5", "GPT-5", &["chat", "tools", "reasoning"], 400_000, 32_768, &["minimal", "low", "medium", "high"], "medium"),
                spec("gpt-4.1", "GPT-4.1", &["chat", "tools", "vision"], 1_047_576, 16_384),
                spec("gpt-4o", "GPT-4o", &["chat", "tools", "vision"], 128_000, 16_384),
                spec_r("o4-mini", "o4-mini", &["chat", "tools", "reasoning"], 200_000, 32_768, &["low", "medium", "high"], "medium"),
                spec("text-embedding-3-small", "Text Embedding 3 Small", &["embedding"], 8_191, 0),
            ],
        },
        ProviderPreset {
            id: "anthropic".to_string(),
            name: "Anthropic Claude".to_string(),
            protocol: "anthropic".to_string(),
            default_base_url: "https://api.anthropic.com".to_string(),
            requires_api_key: true,
            description: "Claude Sonnet 4 & Opus 4 with extended thinking budgets for deep incident analysis.".to_string(),
            category: "cloud".to_string(),
            region: "global".to_string(),
            api_key_prefix: "sk-ant-".to_string(),
            docs_url: "https://docs.anthropic.com".to_string(),
            tags: tags(&["global", "reasoning"]),
            models: vec![
                spec_r("claude-sonnet-4-20250514", "Claude Sonnet 4", &["chat", "tools", "reasoning"], 200_000, 16_384, &["1024", "4096", "8192", "16384"], "4096"),
                spec_r("claude-opus-4-20250514", "Claude Opus 4", &["chat", "tools", "reasoning"], 200_000, 16_384, &["4096", "8192", "16384"], "4096"),
                spec_r("claude-3-7-sonnet-20250219", "Claude 3.7 Sonnet", &["chat", "tools", "reasoning"], 200_000, 16_384, &["1024", "4096", "8192"], "4096"),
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
            region: "global".to_string(),
            api_key_prefix: "AIza".to_string(),
            docs_url: "https://ai.google.dev/gemini-api/docs".to_string(),
            tags: tags(&["global", "reasoning", "embedding", "long-context"]),
            models: vec![
                spec_r("gemini-2.5-pro", "Gemini 2.5 Pro", &["chat", "tools", "reasoning"], 1_048_576, 65_536, &["low", "medium", "high"], "high"),
                spec_r("gemini-2.5-flash", "Gemini 2.5 Flash", &["chat", "tools", "fast", "reasoning"], 1_048_576, 65_536, &["low", "medium", "high"], "medium"),
                spec("text-embedding-004", "Text Embedding 004", &["embedding"], 2_048, 0),
            ],
        },
        ProviderPreset {
            id: "groq".to_string(),
            name: "Groq LPU".to_string(),
            protocol: "openai-compatible".to_string(),
            default_base_url: "https://api.groq.com/openai/v1".to_string(),
            requires_api_key: true,
            description: "Ultra-low-latency LPU inference for real-time alert triage and tool-call guardrails.".to_string(),
            category: "cloud".to_string(),
            region: "global".to_string(),
            api_key_prefix: "gsk_".to_string(),
            docs_url: "https://console.groq.com/docs/quickstart".to_string(),
            tags: tags(&["global", "fast", "reasoning"]),
            models: vec![
                spec("llama-3.3-70b-versatile", "Llama 3.3 70B", &["chat", "tools", "fast"], 131_072, 32_768),
                spec_r("openai/gpt-oss-120b", "GPT-OSS 120B", &["chat", "tools", "reasoning"], 131_072, 16_384, &["low", "medium", "high"], "medium"),
                spec_r("qwen-qwq-32b", "Qwen QwQ 32B", &["chat", "reasoning", "fast"], 131_072, 16_384, &["low", "medium", "high"], "medium"),
            ],
        },
        ProviderPreset {
            id: "xai".to_string(),
            name: "xAI Grok".to_string(),
            protocol: "openai-compatible".to_string(),
            default_base_url: "https://api.x.ai/v1".to_string(),
            requires_api_key: true,
            description: "xAI Grok 3 and Grok 3 Mini reasoning models compatible with OpenAI chat SDKs.".to_string(),
            category: "cloud".to_string(),
            region: "global".to_string(),
            api_key_prefix: "xai-".to_string(),
            docs_url: "https://docs.x.ai/".to_string(),
            tags: tags(&["global", "reasoning"]),
            models: vec![
                spec("grok-3", "Grok 3", &["chat", "tools"], 131_072, 16_384),
                spec_r("grok-3-mini", "Grok 3 Mini", &["chat", "tools", "reasoning"], 131_072, 16_384, &["low", "high"], "low"),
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
            region: "global".to_string(),
            api_key_prefix: "sk-or-".to_string(),
            docs_url: "https://openrouter.ai/docs/quickstart".to_string(),
            tags: tags(&["global", "aggregator", "reasoning"]),
            models: vec![
                spec_r("anthropic/claude-sonnet-4", "Claude Sonnet 4 (OpenRouter)", &["chat", "tools", "reasoning"], 200_000, 16_384, &["low", "medium", "high"], "medium"),
                spec_r("google/gemini-2.5-pro", "Gemini 2.5 Pro (OpenRouter)", &["chat", "tools", "reasoning"], 1_048_576, 65_536, &["low", "medium", "high"], "medium"),
                spec_r("deepseek/deepseek-r1", "DeepSeek R1 (OpenRouter)", &["chat", "reasoning"], 128_000, 16_384, &["medium", "high"], "high"),
            ],
        },
        ProviderPreset {
            id: "opencode-zen".to_string(),
            name: "OpenCode Zen / Go".to_string(),
            protocol: "openai-compatible".to_string(),
            default_base_url: "https://opencode.ai/zen/v1".to_string(),
            requires_api_key: true,
            description: "Curated multi-model gateway routing Claude 4.6, DeepSeek V4, GLM-5.2, and Kimi K2.5.".to_string(),
            category: "cloud".to_string(),
            region: "global".to_string(),
            api_key_prefix: "sk-".to_string(),
            docs_url: "https://opencode.ai/docs/zh-cn/zen/".to_string(),
            tags: tags(&["global", "aggregator", "coding-plan", "reasoning"]),
            models: vec![
                spec_r("claude-sonnet-4-6", "Claude Sonnet 4.6", &["chat", "tools", "reasoning"], 200_000, 16_384, &["low", "medium", "high", "max"], "high"),
                spec_r("deepseek-v4-pro", "DeepSeek V4 Pro", &["chat", "tools", "reasoning"], 128_000, 16_384, &["high", "max"], "high"),
                spec_r("glm-5.2", "GLM-5.2", &["chat", "tools", "reasoning"], 128_000, 16_384, &["minimal", "low", "medium", "high", "xhigh", "max"], "high"),
                spec_r("kimi-k2.5", "Kimi K2.5", &["chat", "tools", "reasoning"], 256_000, 16_384, &["medium", "high"], "medium"),
            ],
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
        assert_eq!(presets.len(), 28);
        let cn_count = presets.iter().filter(|p| p.region == "cn").count();
        let global_count = presets.iter().filter(|p| p.region == "global").count();
        let local_count = presets.iter().filter(|p| p.region == "local").count();
        assert_eq!(cn_count, 16);
        assert_eq!(global_count, 7);
        assert_eq!(local_count, 5);

        let mut ids = std::collections::HashSet::new();
        for p in &presets {
            assert!(ids.insert(p.id.as_str()), "duplicate preset id: {}", p.id);
            assert!(!p.models.is_empty(), "preset {} has no models", p.id);
        }
        for required in [
            "offline-heuristic",
            "deepseek",
            "dashscope",
            "volcengine-cn",
            "zhipu-cn",
            "kimi-cn",
            "minimax-cn",
            "tencent-hunyuan",
            "tencent-token-plan",
            "tencent-hai",
            "siliconflow-cn",
            "modelscope",
            "qianfan",
            "iflytek-spark",
            "xiaomi-mimo",
            "stepfun",
            "baichuan",
            "groq",
            "xai",
            "vllm",
            "lmstudio",
        ] {
            assert!(ids.contains(required), "missing required preset: {required}");
        }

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
