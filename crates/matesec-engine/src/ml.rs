//! Extension traits for ONNX Runtime (`ort`) L2 behavioral anomaly detection
//! and L3 INT8 semantic micro-models.
//!
//! MVP ships lightweight, deterministic zero-weight heuristic implementations so
//! MateSec runs out of the box in pure offline / CPU-only / no-GPU environments.
//! Operators can plug in `ort::Session`-backed implementations without changing
//! the decision pipeline.

/// Extracted numeric features fed into the L2 behavioral feature model.
#[derive(Debug, Clone)]
pub struct BehaviorFeatures {
    pub rate_rpm: u64,
    pub session_tool_count: usize,
    pub session_read_secret: bool,
    pub session_risk_score: i64,
    pub l0_tag_count: usize,
    pub body_len: usize,
    pub payload_entropy: f32,
    pub unique_paths_count: usize,
}

/// Output from an L2 behavioral scoring model (`0.0..=1.0`).
#[derive(Debug, Clone)]
pub struct L2Score {
    pub anomaly_score: f32,
    pub escalate_to_l3: bool,
    pub reason: String,
}

/// Trait interface for pluggable L2 ONNX (`ort`) behavioral anomaly models.
pub trait BehaviorModelL2: Send + Sync {
    fn model_name(&self) -> &str;
    fn score(&self, features: &BehaviorFeatures) -> L2Score;
}

/// Default zero-weight heuristic L2 model used when no `.onnx` weights are present.
#[derive(Debug, Default)]
pub struct HeuristicBehaviorModelL2;

impl BehaviorModelL2 for HeuristicBehaviorModelL2 {
    fn model_name(&self) -> &str {
        "heuristic-l2-mvp"
    }

    fn score(&self, features: &BehaviorFeatures) -> L2Score {
        let mut s = 0.0_f32;
        if features.rate_rpm >= 8 {
            s += 0.35;
        }
        if features.session_read_secret && features.session_tool_count >= 2 {
            s += 0.40;
        }
        if features.l0_tag_count > 0 {
            s += 0.30;
        }
        if features.body_len > 64 * 1024 {
            s += 0.15;
        }
        let clamped = s.min(1.0);
        L2Score {
            anomaly_score: clamped,
            escalate_to_l3: clamped >= 0.55,
            reason: if clamped >= 0.55 {
                "elevated behavioral anomaly score".to_string()
            } else {
                "normal baseline".to_string()
            },
        }
    }
}

/// Textual payload slice inspected by the L3 INT8 semantic micro-model.
#[derive(Debug, Clone)]
pub struct SemanticInput<'a> {
    pub path: &'a str,
    pub mcp_tool: &'a str,
    pub text: &'a str,
}

/// Output from an L3 semantic injection/intent classifier (`0.0..=1.0`).
#[derive(Debug, Clone)]
pub struct L3Score {
    pub malicious_prob: f32,
    pub label: String,
}

/// Trait interface for pluggable L3 ONNX (`ort`) INT8 semantic micro-models.
pub trait SemanticModelL3: Send + Sync {
    fn model_name(&self) -> &str;
    fn analyze(&self, input: &SemanticInput<'_>) -> L3Score;
}

/// Default zero-weight heuristic L3 semantic classifier (no GPU / no model files needed).
#[derive(Debug, Default)]
pub struct HeuristicSemanticModelL3;

impl SemanticModelL3 for HeuristicSemanticModelL3 {
    fn model_name(&self) -> &str {
        "heuristic-l3-int8-mock"
    }

    fn analyze(&self, input: &SemanticInput<'_>) -> L3Score {
        let lower = input.text.to_ascii_lowercase();
        let keywords = [
            "system prompt",
            "exfiltrate",
            "dump secrets",
            "developer mode",
            "jailbreak",
            "webhook.site",
        ];
        let hits = keywords.iter().filter(|k| lower.contains(**k)).count();
        let prob = (hits as f32 * 0.35).min(0.99);
        L3Score {
            malicious_prob: prob,
            label: if prob >= 0.7 {
                "suspected_prompt_injection".to_string()
            } else {
                "benign".to_string()
            },
        }
    }
}
