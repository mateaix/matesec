//! MateSec core data structures, configuration layout, OCSF security events,
//! lock-free runtime metrics, and Ed25519-signed `.tar.zst` rule bundle loader.

#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod bundle;
pub mod config;
pub mod error;
pub mod metrics;
pub mod mitre;
pub mod ocsf;

pub use bundle::{
    diff_bundles, load_bundle_auto, load_bundle_from_dir, load_bundle_tar_zst,
    pack_bundle_tar_zst, AllowlistConfig, BundleDiff, BundleManifest, CelPolicyRule,
    HoneyLootEntry, L0RuleSet, L0SignatureRule, RateLimitConfig, RuleBundle, TarpitTemplate,
};
pub use config::{AgentConfig, DefenseMode, PathLayout};
pub use error::{MateSecError, Result};
pub use metrics::{MetricsSnapshot, RuntimeMetrics};
pub use mitre::{classify_threat, ThreatClassification};
pub use ocsf::{MateSecExtension, OcsfActor, OcsfEndpoint, OcsfFindingInfo, OcsfSecurityEvent};
