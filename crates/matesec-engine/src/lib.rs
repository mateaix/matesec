//! MateSec L0–L3 millisecond funnel decision engine.
//!
//! Pipeline order:
//! 1. Global panic circuit breaker check (`PanicBlockAll` / `PanicPassthrough`).
//! 2. Session micro-isolation fast path.
//! 3. **L0 Fast Filter** (`l0_fast`): Aho-Corasick multi-pattern scan (incl. Octop
//!    Tool Guard & Shared-Asset exfiltration tokens), Honey-LOOT decoy token
//!    detection, and sliding-window request rate limiter.
//! 4. **L1 Policy Engine** (`l1_policy`): Cross-language CEL rules evaluating
//!    14 flat variables shared with Go `cel-go`.
//! 5. **L2 Behavior / L3 Semantic Micro-Models** (`ml`): `ort` ONNX Runtime trait
//!    interfaces with fast zero-weight heuristic defaults.
//! 6. **Hot Reload** (`hot_reload`): Lock-free atomic swap via `ArcSwap`.

#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod anomaly;
pub mod binary_guard;
pub mod hot_reload;
pub mod killchain;
pub mod l0_fast;
pub mod l1_policy;
pub mod ml;
pub mod normalize;
pub mod pipeline;
pub mod session;
pub mod slm;
pub mod ssrf_guard;

pub use anomaly::{shannon_entropy, BehavioralAnomalyModelL2};
pub use binary_guard::{inspect_binary_and_size, BinaryGuardHit, MAX_PAYLOAD_BYTES};

pub use hot_reload::{BundleReloadInfo, HotReloadEngine};
pub use killchain::{
    classify_phase, evaluate_kill_chain_and_fingerprint, AgentFingerprint, ChainEdge,
    KillChainPhase, KillChainRuleMatch,
};
pub use l0_fast::{L0FastFilter, L0Outcome};
pub use l1_policy::{L1Match, L1PolicyEngine};
pub use ml::{
    BehaviorFeatures, BehaviorModelL2, HeuristicBehaviorModelL2, HeuristicSemanticModelL3, L2Score,
    L3Score, SemanticInput, SemanticModelL3,
};
pub use normalize::{normalize_for_inspection, NormalizedPayload};
pub use pipeline::{Action, CompiledPolicyState, Decision, EngineStage, RequestContext};
pub use session::{SessionInfo, SessionMode, SessionSnapshot, SessionTracker};
pub use slm::{McpSlmVerdict, SlmCategoryScore, SlmMcpClassifier};
pub use ssrf_guard::{inspect_outbound_ssrf, validate_outbound_url, SsrfHit};
