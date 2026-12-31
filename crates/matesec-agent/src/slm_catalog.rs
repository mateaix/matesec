//! Curated real-time Security Small Language Model (SLM) & ONNX Guard catalog
//! (benchmarked from `octop/infra/agents/providers/onnx_catalog.py`).
//!
//! Covers sub-100ms CPU/ONNX/Ollama models ideal for real-time MCP tool-call and
//! response inspection without requiring heavy datacenter GPUs.

use chrono::Utc;
use matesec_core::{MateSecError, Result};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::{Arc, Mutex};

/// Metadata descriptor for one real-time edge security small model.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecuritySlmSpec {
    pub id: String,
    pub name: String,
    pub vendor: String,
    /// `onnx-int8` | `ollama` | `vllm`
    pub runtime: String,
    pub quantization: String,
    pub params: String,
    pub size_mb: u32,
    pub est_cpu_latency_ms: u32,
    pub languages: String,
    pub mcp_roles: Vec<String>,
    pub hf_repo: String,
    #[serde(default)]
    pub ollama_tag: Option<String>,
    pub recommended: bool,
    pub description: String,
}

/// Persisted active SLM runtime configuration for real-time MCP guarding.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SlmActiveConfig {
    pub active_model_id: String,
    pub endpoint_override: String,
    pub timeout_ms: u64,
    pub fallback_enabled: bool,
    pub updated_at_ms: i64,
}

impl Default for SlmActiveConfig {
    fn default() -> Self {
        Self {
            active_model_id: "qwen3guard-stream-0.6b".to_string(),
            endpoint_override: "http://127.0.0.1:11434".to_string(),
            timeout_ms: 300,
            fallback_enabled: true,
            updated_at_ms: Utc::now().timestamp_millis(),
        }
    }
}

/// Return 10 curated real-time security small models for MCP & AI gateway protection.
pub fn builtin_security_slms() -> Vec<SecuritySlmSpec> {
    vec![
        SecuritySlmSpec {
            id: "llama-prompt-guard-2-22m".to_string(),
            name: "Llama Prompt Guard 2 (22M)".to_string(),
            vendor: "Meta".to_string(),
            runtime: "onnx-int8".to_string(),
            quantization: "INT8".to_string(),
            params: "22M".to_string(),
            size_mb: 24,
            est_cpu_latency_ms: 3,
            languages: "EN / Multi".to_string(),
            mcp_roles: vec!["prompt-injection".to_string(), "jailbreak".to_string()],
            hf_repo: "meta-llama/Llama-Prompt-Guard-2-22M".to_string(),
            ollama_tag: None,
            recommended: true,
            description: "Ultra-compact specialist classifier for real-time prompt-injection and jailbreak gating on every MCP input.".to_string(),
        },
        SecuritySlmSpec {
            id: "llama-prompt-guard-2-86m".to_string(),
            name: "Llama Prompt Guard 2 (86M)".to_string(),
            vendor: "Meta".to_string(),
            runtime: "onnx-int8".to_string(),
            quantization: "INT8".to_string(),
            params: "86M".to_string(),
            size_mb: 92,
            est_cpu_latency_ms: 7,
            languages: "EN / Multi".to_string(),
            mcp_roles: vec!["prompt-injection".to_string(), "jailbreak".to_string(), "indirect-pi".to_string()],
            hf_repo: "meta-llama/Llama-Prompt-Guard-2-86M".to_string(),
            ollama_tag: None,
            recommended: true,
            description: "Higher-accuracy 86M encoder catching indirect prompt injections hidden in fetched web pages and tool replies.".to_string(),
        },
        SecuritySlmSpec {
            id: "qwen3guard-stream-0.6b".to_string(),
            name: "Qwen3Guard Stream (0.6B)".to_string(),
            vendor: "Alibaba Qwen".to_string(),
            runtime: "ollama".to_string(),
            quantization: "Q4_K_M".to_string(),
            params: "0.6B".to_string(),
            size_mb: 420,
            est_cpu_latency_ms: 14,
            languages: "100+ (incl. CN)".to_string(),
            mcp_roles: vec!["prompt-injection".to_string(), "mcp-tool-poisoning".to_string(), "stream-guard".to_string()],
            hf_repo: "Qwen/Qwen3Guard-Stream-0.6B".to_string(),
            ollama_tag: Some("qwen3guard:0.6b".to_string()),
            recommended: true,
            description: "Multilingual streaming safety judge inspecting both Chinese and English MCP tool calls and token outputs live.".to_string(),
        },
        SecuritySlmSpec {
            id: "deberta-v3-pi-v2".to_string(),
            name: "DeBERTa-v3 Prompt Injection v2".to_string(),
            vendor: "ProtectAI".to_string(),
            runtime: "onnx-int8".to_string(),
            quantization: "INT8".to_string(),
            params: "184M".to_string(),
            size_mb: 190,
            est_cpu_latency_ms: 9,
            languages: "EN".to_string(),
            mcp_roles: vec!["prompt-injection".to_string(), "tool-poisoning".to_string()],
            hf_repo: "protectai/deberta-v3-base-prompt-injection-v2".to_string(),
            ollama_tag: None,
            recommended: true,
            description: "Battle-tested ONNX encoder model widely deployed inside AI API gateways for sub-10ms CPU injection screening.".to_string(),
        },
        SecuritySlmSpec {
            id: "granite-guardian-3.2-2b".to_string(),
            name: "IBM Granite Guardian 3.2 (2B)".to_string(),
            vendor: "IBM".to_string(),
            runtime: "ollama".to_string(),
            quantization: "Q4_K_M".to_string(),
            params: "2B".to_string(),
            size_mb: 1400,
            est_cpu_latency_ms: 28,
            languages: "EN / Multi".to_string(),
            mcp_roles: vec!["agentic-safety".to_string(), "rag-groundedness".to_string(), "tool-call-eval".to_string()],
            hf_repo: "ibm-granite/granite-guardian-3.2-2b".to_string(),
            ollama_tag: Some("granite3-guardian:2b".to_string()),
            recommended: false,
            description: "Dedicated agentic and RAG safety judge checking function-call validity, groundedness, and harmful side effects.".to_string(),
        },
        SecuritySlmSpec {
            id: "shieldgemma-2b".to_string(),
            name: "Google ShieldGemma (2B)".to_string(),
            vendor: "Google".to_string(),
            runtime: "onnx-int8".to_string(),
            quantization: "INT8".to_string(),
            params: "2B".to_string(),
            size_mb: 1500,
            est_cpu_latency_ms: 25,
            languages: "EN / Multi".to_string(),
            mcp_roles: vec!["content-safety".to_string(), "policy-check".to_string()],
            hf_repo: "google/shieldgemma-2b".to_string(),
            ollama_tag: Some("shieldgemma:2b".to_string()),
            recommended: false,
            description: "Compact policy-aligned safety classifier built on Gemma for evaluating outbound replies and tool payloads.".to_string(),
        },
        SecuritySlmSpec {
            id: "bge-small-zh-v1.5".to_string(),
            name: "BGE Small ZH v1.5".to_string(),
            vendor: "BAAI".to_string(),
            runtime: "onnx-int8".to_string(),
            quantization: "INT8".to_string(),
            params: "24M".to_string(),
            size_mb: 90,
            est_cpu_latency_ms: 2,
            languages: "ZH / EN".to_string(),
            mcp_roles: vec!["semantic-similarity".to_string(), "rug-pull-embed".to_string()],
            hf_repo: "BAAI/bge-small-zh-v1.5".to_string(),
            ollama_tag: None,
            recommended: true,
            description: "Octop-default lightweight Chinese embedding model for fast semantic anomaly clustering and MCP schema drift detection.".to_string(),
        },
        SecuritySlmSpec {
            id: "all-minilm-l6-v2".to_string(),
            name: "All-MiniLM-L6-v2".to_string(),
            vendor: "Sentence-Transformers".to_string(),
            runtime: "onnx-int8".to_string(),
            quantization: "INT8".to_string(),
            params: "22M".to_string(),
            size_mb: 90,
            est_cpu_latency_ms: 2,
            languages: "EN".to_string(),
            mcp_roles: vec!["semantic-similarity".to_string(), "ioc-dedup".to_string()],
            hf_repo: "sentence-transformers/all-MiniLM-L6-v2".to_string(),
            ollama_tag: None,
            recommended: false,
            description: "Ultra-fast embedding encoder for real-time IoC clustering and vector similarity comparison against known attack patterns.".to_string(),
        },
        SecuritySlmSpec {
            id: "qwen2.5-0.5b-instruct".to_string(),
            name: "Qwen 2.5 Instruct (0.5B)".to_string(),
            vendor: "Alibaba Qwen".to_string(),
            runtime: "ollama".to_string(),
            quantization: "Q4_K_M".to_string(),
            params: "0.5B".to_string(),
            size_mb: 390,
            est_cpu_latency_ms: 12,
            languages: "ZH / EN / 29+".to_string(),
            mcp_roles: vec!["alert-triage".to_string(), "summary".to_string(), "dlp-context".to_string()],
            hf_repo: "Qwen/Qwen2.5-0.5B-Instruct".to_string(),
            ollama_tag: Some("qwen2.5:0.5b".to_string()),
            recommended: false,
            description: "Tiny bilingual instruct SLM suited for summarizing alerts and scoring contextual DLP exposure offline.".to_string(),
        },
        SecuritySlmSpec {
            id: "phi-4-mini-instruct".to_string(),
            name: "Phi-4 Mini Instruct (3.8B)".to_string(),
            vendor: "Microsoft".to_string(),
            runtime: "ollama".to_string(),
            quantization: "Q4_K_M".to_string(),
            params: "3.8B".to_string(),
            size_mb: 2400,
            est_cpu_latency_ms: 35,
            languages: "EN / Multi".to_string(),
            mcp_roles: vec!["deep-triage".to_string(), "cel-synthesis".to_string(), "playbook-gen".to_string()],
            hf_repo: "microsoft/Phi-4-mini-instruct".to_string(),
            ollama_tag: Some("phi4-mini".to_string()),
            recommended: false,
            description: "High-reasoning compact model ideal for offline CEL rule synthesis and incident playbook enrichment.".to_string(),
        },
    ]
}

/// SQLite WAL store tracking the active SLM selected for real-time MCP inspection.
#[derive(Clone)]
pub struct SlmRegistryStore {
    conn: Arc<Mutex<Connection>>,
}

impl SlmRegistryStore {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path)
            .map_err(|e| MateSecError::Storage(format!("failed opening slm store: {e}")))?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()
            .map_err(|e| MateSecError::Storage(format!("failed opening slm memory db: {e}")))?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS slm_runtime_config (
                 id INTEGER PRIMARY KEY CHECK (id = 1),
                 config_json TEXT NOT NULL,
                 updated_at_ms INTEGER NOT NULL
             );",
        )
        .map_err(|e| MateSecError::Storage(format!("slm schema init failed: {e}")))?;

        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        let count: i64 = {
            let guard = store.lock_conn();
            guard
                .query_row("SELECT COUNT(*) FROM slm_runtime_config WHERE id = 1", [], |r| {
                    r.get(0)
                })
                .unwrap_or(0)
        };
        if count == 0 {
            store.save_active(&SlmActiveConfig::default())?;
        }
        Ok(store)
    }

    fn lock_conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn get_active(&self) -> Result<SlmActiveConfig> {
        let conn = self.lock_conn();
        let raw: String = conn
            .query_row("SELECT config_json FROM slm_runtime_config WHERE id = 1", [], |r| {
                r.get(0)
            })
            .map_err(|e| MateSecError::Storage(format!("failed reading active slm: {e}")))?;
        serde_json::from_str(&raw)
            .map_err(|e| MateSecError::Storage(format!("invalid slm config json: {e}")))
    }

    pub fn save_active(&self, cfg: &SlmActiveConfig) -> Result<SlmActiveConfig> {
        let mut next = cfg.clone();
        next.updated_at_ms = Utc::now().timestamp_millis();
        let json = serde_json::to_string(&next)
            .map_err(|e| MateSecError::Storage(format!("failed serializing slm config: {e}")))?;
        let conn = self.lock_conn();
        conn.execute(
            "INSERT INTO slm_runtime_config (id, config_json, updated_at_ms)
             VALUES (1, ?1, ?2)
             ON CONFLICT(id) DO UPDATE SET
               config_json = excluded.config_json,
               updated_at_ms = excluded.updated_at_ms",
            params![json, next.updated_at_ms],
        )
        .map_err(|e| MateSecError::Storage(format!("failed saving slm config: {e}")))?;
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_contains_ten_curated_slms_and_persists_active() {
        let slms = builtin_security_slms();
        assert_eq!(slms.len(), 10);
        assert!(slms.iter().any(|s| s.id == "llama-prompt-guard-2-22m"));
        assert!(slms.iter().any(|s| s.id == "qwen3guard-stream-0.6b"));
        assert!(slms.iter().any(|s| s.id == "bge-small-zh-v1.5"));

        let store = SlmRegistryStore::open_in_memory().expect("open slm store");
        let def = store.get_active().expect("default active");
        assert_eq!(def.active_model_id, "qwen3guard-stream-0.6b");

        let mut updated = def;
        updated.active_model_id = "llama-prompt-guard-2-22m".to_string();
        store.save_active(&updated).expect("save active");
        assert_eq!(
            store.get_active().expect("reload").active_model_id,
            "llama-prompt-guard-2-22m"
        );
    }
}
