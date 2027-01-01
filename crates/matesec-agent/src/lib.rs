//! MateSec autonomous security agent crate, benchmarked from `octop`:
//! - `experts`: Curated security expert profiles (persona, defense mode, HITL posture, skills).
//! - `memory`: Persistent SQLite WAL threat memory across daemon restarts.
//! - `skills`: Executable defense skills (`threat-hunt`, `ioc-extract`, `posture-audit`, `auto-harden`).
//! - `patrol`: Proactive background security patrol scheduler.

#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod alerts;
pub mod compaction;
pub mod connectors;
pub mod experts;
pub mod fusion;
pub mod harness;
pub mod loop_guard;
pub mod memory;
pub mod models;
pub mod patrol;
pub mod runtime_exec;
pub mod skills;
pub mod slm_catalog;
pub mod team;
pub mod watchdog;

pub use alerts::{format_alert_payload, AlertChannelKind, AlertConfig, AlertDispatcher};
pub use compaction::{compact_turns, CompactionPolicy, CompactionResult, ContextTurn};
pub use connectors::{
    builtin_vendor_catalog, format_vendor_payload, EcosystemStore, McpServerBinding,
    SecurityVendorTemplate, VendorConnectorConfig,
};
pub use experts::{builtin_experts, find_expert, ExpertStore, SecurityExpert};
pub use fusion::{McpFusionDecision, McpRealtimeRequest, SecurityFusionEngine, VendorFanoutPreview};
pub use harness::{
    bundled_tool_guard_rules, CompactionConfig, HarnessConfig, HarnessDryRunInput, HarnessRunner,
    HarnessStore, HarnessTrace, HarnessTraceStep, RetryBudget, RuntimeLimitsConfig,
    ToolGuardAction, ToolGuardRule,
};
pub use loop_guard::{full_jitter_backoff_ms, LoopVerdict, ToolLoopGuard};
pub use memory::{ThreatMemoryEntry, ThreatMemoryStore};
pub use models::{
    builtin_provider_presets, mask_secret, probe_provider, ActiveModelPool, ModelConfigStore,
    ModelRef, ModelSpec, ProbeResult, ProviderConfig, ProviderPreset, OFFLINE_MODEL_ID,
    OFFLINE_PROVIDER_ID,
};
pub use patrol::{run_patrol_cycle, spawn_patrol_loop};
pub use runtime_exec::{
    ActionCheckpoint, HarnessRunRecord, HitlSessionMode, ModelFailoverCircuit, PendingApproval,
    ProviderHealthState, RapidResponseRuntime, ResponseRunRequest, RunStageRecord,
    RuntimeExecStore,
};
pub use skills::{DefenseSkill, SkillContext, SkillRegistry, SkillReport};
pub use slm_catalog::{builtin_security_slms, SecuritySlmSpec, SlmActiveConfig, SlmRegistryStore};
pub use team::{builtin_teams, IncidentPlaybookReport, SecurityTeamCoordinator, SecurityTeamProfile, TeamStore};
pub use watchdog::{AgentWatchdog, WatchdogSnapshot, WatchdogState};
