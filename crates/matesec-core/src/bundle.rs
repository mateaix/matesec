//! Rule bundle model, `.tar.zst` pack/unpack, SHA-256 digesting, and
//! Ed25519 signature verification.
//!
//! Cross-language contract with Go `matesec-hub/internal/compiler`:
//! - Archive format: Zstandard-compressed POSIX tar containing:
//!   `manifest.json`, `rules.yaml`, `policies.cel`, `honey_loot.json`, `tarpit_templates.json`.
//! - Digest (`manifest.sha256`): lowercase hex SHA-256 over canonical sorted lines
//!   `"<filename>:<file_sha256_hex>\n"` for every file listed in `BUNDLE_CONTENT_FILES`.
//! - Signature (`manifest.signature`): lowercase hex Ed25519 signature over the
//!   raw UTF-8 bytes of `manifest.sha256`.

use crate::error::{MateSecError, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Component, Path};

/// Canonical content files hashed into `BundleManifest.sha256`.
pub const BUNDLE_CONTENT_FILES: [&str; 4] = [
    "honey_loot.json",
    "policies.cel",
    "rules.yaml",
    "tarpit_templates.json",
];

/// Metadata header shipped inside every MateSec policy bundle (`manifest.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleManifest {
    /// Logical bundle identifier (e.g. `matesec-default`).
    pub bundle_id: String,
    /// Monotonic or semantic bundle version (e.g. `1.0.0`).
    pub version: String,
    /// Schema compatibility version (`v1`).
    pub schema_version: String,
    /// ISO-8601 creation timestamp.
    pub created_at: String,
    /// Author or Hub instance that built this bundle.
    pub author: String,
    /// Human-readable summary of included defenses.
    pub description: String,
    /// Optional key identifier (first 16 hex chars of Ed25519 public key).
    #[serde(default)]
    pub signing_key_id: String,
    /// Per-file SHA-256 hex digests (sorted map for deterministic verification).
    #[serde(default)]
    pub files: BTreeMap<String, String>,
    /// Canonical aggregate SHA-256 digest hex covering all `BUNDLE_CONTENT_FILES`.
    #[serde(default)]
    pub sha256: String,
    /// Ed25519 signature hex over UTF-8 bytes of `sha256`.
    #[serde(default)]
    pub signature: String,
}

impl BundleManifest {
    /// Short stable identifier suitable for HTTP/gRPC ETag caching.
    pub fn etag(&self) -> String {
        if !self.sha256.is_empty() {
            let short_len = self.sha256.len().min(16);
            format!("\"{}-{}\"", self.version, &self.sha256[..short_len])
        } else {
            format!("\"{}-{}\"", self.bundle_id, self.version)
        }
    }
}

/// Sliding-window rate-limit thresholds applied in L0 fast filter.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateLimitConfig {
    #[serde(default = "default_window_secs")]
    pub window_secs: u64,
    #[serde(default = "default_tarpit_rpm")]
    pub tarpit_rpm: u64,
    #[serde(default = "default_block_rpm")]
    pub block_rpm: u64,
}

fn default_window_secs() -> u64 {
    60
}
fn default_tarpit_rpm() -> u64 {
    15
}
fn default_block_rpm() -> u64 {
    40
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            window_secs: default_window_secs(),
            tarpit_rpm: default_tarpit_rpm(),
            block_rpm: default_block_rpm(),
        }
    }
}

/// Aho-Corasick signature rule definition inside `rules.yaml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct L0SignatureRule {
    pub id: String,
    pub tag: String,
    #[serde(default)]
    pub category: String,
    #[serde(default = "default_severity")]
    pub severity: i32,
    #[serde(default)]
    pub description: String,
    pub patterns: Vec<String>,
}

fn default_severity() -> i32 {
    3
}

/// Optional L0 allowlist entries (exact IP, IPv4/IPv6 CIDR, or request path prefix).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AllowlistConfig {
    #[serde(default)]
    pub ips: Vec<String>,
    #[serde(default)]
    pub path_prefixes: Vec<String>,
}

/// Root document parsed from `rules.yaml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct L0RuleSet {
    #[serde(default)]
    pub rate_limit: RateLimitConfig,
    #[serde(default)]
    pub allowlist: AllowlistConfig,
    #[serde(default)]
    pub rules: Vec<L0SignatureRule>,
}

/// Cross-language CEL policy rule (`policies.cel`), validated by both Go `cel-go`
/// and Rust `cel-interpreter` against the shared 14-variable schema.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CelPolicyRule {
    pub id: String,
    pub name: String,
    #[serde(default = "default_priority")]
    pub priority: i32,
    /// CEL expression that must evaluate to a boolean.
    pub expr: String,
    /// Enforcement action: `allow`, `warn`, `block`, or `tarpit`.
    pub action: String,
    /// Whether hitting this rule places the session into micro-isolation.
    #[serde(default)]
    pub isolate_session: bool,
    /// Template name inside `tarpit_templates.json` when `action == "tarpit"`.
    #[serde(default = "default_tarpit_template")]
    pub tarpit_template: String,
    /// OCSF severity ID (1..=5).
    #[serde(default = "default_policy_severity")]
    pub severity: i32,
    #[serde(default)]
    pub description: String,
}

fn default_priority() -> i32 {
    100
}
fn default_tarpit_template() -> String {
    "default_http".to_string()
}
fn default_policy_severity() -> i32 {
    4
}

/// Trackable decoy credential planted in Tarpit responses (`honey_loot.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HoneyLootEntry {
    pub id: String,
    pub kind: String,
    pub token: String,
    #[serde(default)]
    pub description: String,
}

/// Decoy HTTP/MCP response template used by the AI Tarpit (`tarpit_templates.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TarpitTemplate {
    pub name: String,
    #[serde(default = "default_delay_ms")]
    pub delay_ms: u64,
    #[serde(default = "default_status_code")]
    pub status_code: u16,
    #[serde(default = "default_content_type")]
    pub content_type: String,
    #[serde(default)]
    pub inject_honey_loot: bool,
    pub body: String,
}

fn default_delay_ms() -> u64 {
    200
}
fn default_status_code() -> u16 {
    200
}
fn default_content_type() -> String {
    "application/json".to_string()
}

/// Complete parsed rule bundle ready to compile into the decision engine.
#[derive(Debug, Clone)]
pub struct RuleBundle {
    pub manifest: BundleManifest,
    pub l0_rules: L0RuleSet,
    pub policies: Vec<CelPolicyRule>,
    pub honey_loot: Vec<HoneyLootEntry>,
    pub tarpit_templates: Vec<TarpitTemplate>,
}

/// Compute lowercase hex SHA-256 of bytes.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// Compute canonical manifest digest across all required content files.
pub fn compute_canonical_digest(
    files: &BTreeMap<String, Vec<u8>>,
) -> (BTreeMap<String, String>, String) {
    let mut file_hashes = BTreeMap::new();
    let mut canonical = String::new();
    for name in BUNDLE_CONTENT_FILES {
        if let Some(bytes) = files.get(name) {
            let digest = sha256_hex(bytes);
            canonical.push_str(name);
            canonical.push(':');
            canonical.push_str(&digest);
            canonical.push('\n');
            file_hashes.insert(name.to_string(), digest);
        }
    }
    let aggregate = sha256_hex(canonical.as_bytes());
    (file_hashes, aggregate)
}

/// Parse an Ed25519 verifying key from a 64-char hex string.
pub fn parse_verifying_key_hex(hex_str: &str) -> Result<VerifyingKey> {
    let raw = hex::decode(hex_str.trim())
        .map_err(|e| MateSecError::SignatureInvalid(format!("invalid public key hex: {e}")))?;
    let bytes: [u8; 32] = raw
        .try_into()
        .map_err(|_| MateSecError::SignatureInvalid("Ed25519 public key must be 32 bytes".into()))?;
    VerifyingKey::from_bytes(&bytes)
        .map_err(|e| MateSecError::SignatureInvalid(format!("invalid Ed25519 public key: {e}")))
}

/// Parse an Ed25519 signing key from a 64-char hex seed string.
pub fn parse_signing_key_hex(hex_str: &str) -> Result<SigningKey> {
    let raw = hex::decode(hex_str.trim())
        .map_err(|e| MateSecError::SignatureInvalid(format!("invalid signing key hex: {e}")))?;
    let bytes: [u8; 32] = raw
        .try_into()
        .map_err(|_| MateSecError::SignatureInvalid("Ed25519 seed must be 32 bytes".into()))?;
    Ok(SigningKey::from_bytes(&bytes))
}

/// Generate a fresh random Ed25519 keypair, returning `(signing_seed_hex, verifying_key_hex)`.
pub fn generate_keypair_hex() -> (String, String) {
    let mut seed = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut seed);
    let signing = SigningKey::from_bytes(&seed);
    let verifying = signing.verifying_key();
    (hex::encode(seed), hex::encode(verifying.to_bytes()))
}

fn parse_bundle_from_map(
    manifest: BundleManifest,
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<RuleBundle> {
    let rules_bytes = files
        .get("rules.yaml")
        .ok_or_else(|| MateSecError::Bundle("missing rules.yaml".into()))?;
    let policies_bytes = files
        .get("policies.cel")
        .ok_or_else(|| MateSecError::Bundle("missing policies.cel".into()))?;
    let honey_bytes = files
        .get("honey_loot.json")
        .ok_or_else(|| MateSecError::Bundle("missing honey_loot.json".into()))?;
    let tarpit_bytes = files
        .get("tarpit_templates.json")
        .ok_or_else(|| MateSecError::Bundle("missing tarpit_templates.json".into()))?;

    let l0_rules: L0RuleSet = serde_yaml::from_slice(rules_bytes)
        .map_err(|e| MateSecError::Bundle(format!("invalid rules.yaml: {e}")))?;
    let mut policies: Vec<CelPolicyRule> = serde_json::from_slice(policies_bytes)
        .map_err(|e| MateSecError::Bundle(format!("invalid policies.cel JSON: {e}")))?;
    policies.sort_by_key(|p| p.priority);
    let honey_loot: Vec<HoneyLootEntry> = serde_json::from_slice(honey_bytes)
        .map_err(|e| MateSecError::Bundle(format!("invalid honey_loot.json: {e}")))?;
    let tarpit_templates: Vec<TarpitTemplate> = serde_json::from_slice(tarpit_bytes)
        .map_err(|e| MateSecError::Bundle(format!("invalid tarpit_templates.json: {e}")))?;

    Ok(RuleBundle {
        manifest,
        l0_rules,
        policies,
        honey_loot,
        tarpit_templates,
    })
}

fn read_dir_bundle_files(dir: &Path) -> Result<(BundleManifest, BTreeMap<String, Vec<u8>>)> {
    let manifest_bytes = std::fs::read(dir.join("manifest.json"))
        .map_err(|e| MateSecError::Bundle(format!("failed to read manifest.json: {e}")))?;
    let manifest: BundleManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| MateSecError::Bundle(format!("invalid manifest.json: {e}")))?;

    let mut files = BTreeMap::new();
    for name in BUNDLE_CONTENT_FILES {
        let content = std::fs::read(dir.join(name))
            .map_err(|e| MateSecError::Bundle(format!("failed to read {name}: {e}")))?;
        files.insert(name.to_string(), content);
    }
    Ok((manifest, files))
}

/// Load a rule bundle directly from an unpacked directory (used for local dev/default bundle).
pub fn load_bundle_from_dir(dir: &Path) -> Result<RuleBundle> {
    let (mut manifest, files) = read_dir_bundle_files(dir)?;
    let (file_hashes, sha256) = compute_canonical_digest(&files);
    if manifest.files.is_empty() {
        manifest.files = file_hashes;
    }
    if manifest.sha256.is_empty() {
        manifest.sha256 = sha256;
    }
    parse_bundle_from_map(manifest, &files)
}

/// Pack a bundle directory into a deterministic `.tar.zst` archive, optionally signing with Ed25519.
pub fn pack_bundle_tar_zst(
    dir: &Path,
    out_path: &Path,
    signing_key: Option<&SigningKey>,
) -> Result<BundleManifest> {
    let (mut manifest, files) = read_dir_bundle_files(dir)?;
    let (file_hashes, aggregate_sha256) = compute_canonical_digest(&files);
    manifest.files = file_hashes;
    manifest.sha256 = aggregate_sha256;

    if let Some(sk) = signing_key {
        let pub_hex = hex::encode(sk.verifying_key().to_bytes());
        let key_id_len = pub_hex.len().min(16);
        manifest.signing_key_id = pub_hex[..key_id_len].to_string();
        let sig = sk.sign(manifest.sha256.as_bytes());
        manifest.signature = hex::encode(sig.to_bytes());
    } else {
        manifest.signing_key_id.clear();
        manifest.signature.clear();
    }

    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| MateSecError::Bundle(format!("failed to encode manifest.json: {e}")))?;

    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }

    let out_file = File::create(out_path)?;
    let encoder = zstd::stream::Encoder::new(out_file, 3)
        .map_err(|e| MateSecError::TarZst(format!("failed to initialize zstd encoder: {e}")))?;
    let mut tar_builder = tar::Builder::new(encoder);

    append_tar_bytes(&mut tar_builder, "manifest.json", &manifest_bytes)?;
    for name in BUNDLE_CONTENT_FILES {
        if let Some(bytes) = files.get(name) {
            append_tar_bytes(&mut tar_builder, name, bytes)?;
        }
    }

    let encoder = tar_builder
        .into_inner()
        .map_err(|e| MateSecError::TarZst(format!("failed to finalize tar archive: {e}")))?;
    let mut out_file = encoder
        .finish()
        .map_err(|e| MateSecError::TarZst(format!("failed to finish zstd stream: {e}")))?;
    out_file.flush()?;
    Ok(manifest)
}

fn append_tar_bytes<W: Write>(
    builder: &mut tar::Builder<W>,
    name: &str,
    data: &[u8],
) -> Result<()> {
    let mut header = tar::Header::new_gnu();
    header.set_size(data.len() as u64);
    header.set_mode(0o644);
    header.set_mtime(0);
    header.set_cksum();
    builder
        .append_data(&mut header, name, data)
        .map_err(|e| MateSecError::TarZst(format!("failed to append {name}: {e}")))
}

/// Safely reject path traversal entries inside untrusted tar archives.
fn is_safe_entry_name(path: &Path) -> bool {
    let mut has_normal = false;
    for comp in path.components() {
        match comp {
            Component::Normal(_) => has_normal = true,
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return false,
        }
    }
    has_normal
}

/// Unpack a `.tar.zst` archive, verify canonical SHA-256 digests and Ed25519 signature.
pub fn load_bundle_tar_zst(
    archive_path: &Path,
    verifying_key: Option<&VerifyingKey>,
    allow_unsigned: bool,
) -> Result<RuleBundle> {
    let file = File::open(archive_path)?;
    let decoder = zstd::stream::Decoder::new(file)
        .map_err(|e| MateSecError::TarZst(format!("failed to open zstd stream: {e}")))?;
    let mut archive = tar::Archive::new(decoder);

    let mut manifest_bytes: Option<Vec<u8>> = None;
    let mut files = BTreeMap::new();

    let entries = archive
        .entries()
        .map_err(|e| MateSecError::TarZst(format!("failed to read tar entries: {e}")))?;

    for entry_res in entries {
        let mut entry =
            entry_res.map_err(|e| MateSecError::TarZst(format!("corrupt tar entry: {e}")))?;
        let path = entry
            .path()
            .map_err(|e| MateSecError::TarZst(format!("invalid tar entry path: {e}")))?
            .into_owned();
        if !is_safe_entry_name(&path) {
            return Err(MateSecError::TarZst(format!(
                "rejected unsafe archive entry path: {}",
                path.display()
            )));
        }
        let file_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_string();
        let mut buf = Vec::new();
        entry
            .read_to_end(&mut buf)
            .map_err(|e| MateSecError::TarZst(format!("failed reading {file_name}: {e}")))?;
        if file_name == "manifest.json" {
            manifest_bytes = Some(buf);
        } else if BUNDLE_CONTENT_FILES.contains(&file_name.as_str()) {
            files.insert(file_name, buf);
        }
    }

    let manifest_raw =
        manifest_bytes.ok_or_else(|| MateSecError::Bundle("missing manifest.json in archive".into()))?;
    let manifest: BundleManifest = serde_json::from_slice(&manifest_raw)
        .map_err(|e| MateSecError::Bundle(format!("invalid manifest.json: {e}")))?;

    // Verify per-file and aggregate canonical SHA-256 digests.
    let (computed_files, computed_sha256) = compute_canonical_digest(&files);
    if !manifest.sha256.is_empty() && manifest.sha256 != computed_sha256 {
        return Err(MateSecError::SignatureInvalid(format!(
            "manifest sha256 mismatch: expected {}, got {}",
            manifest.sha256, computed_sha256
        )));
    }
    for (name, expected_hash) in &manifest.files {
        if let Some(actual_hash) = computed_files.get(name) {
            if actual_hash != expected_hash {
                return Err(MateSecError::SignatureInvalid(format!(
                    "file digest mismatch for {name}"
                )));
            }
        }
    }

    // Verify Ed25519 signature.
    match (verifying_key, manifest.signature.is_empty()) {
        (Some(vk), false) => {
            let sig_bytes = hex::decode(manifest.signature.trim()).map_err(|e| {
                MateSecError::SignatureInvalid(format!("invalid signature hex: {e}"))
            })?;
            let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
                MateSecError::SignatureInvalid("Ed25519 signature must be 64 bytes".into())
            })?;
            let signature = Signature::from_bytes(&sig_arr);
            vk.verify(computed_sha256.as_bytes(), &signature)
                .map_err(|e| {
                    MateSecError::SignatureInvalid(format!("Ed25519 verify failed: {e}"))
                })?;
        }
        (Some(_), true) if !allow_unsigned => {
            return Err(MateSecError::SignatureInvalid(
                "bundle is unsigned but verifying key is required".into(),
            ));
        }
        (None, _) if !allow_unsigned => {
            return Err(MateSecError::SignatureInvalid(
                "unsigned bundles are disabled; provide --verifying-key".into(),
            ));
        }
        _ => {}
    }

    parse_bundle_from_map(manifest, &files)
}

/// Automatically load a bundle from either a directory or a `.tar.zst` archive.
pub fn load_bundle_auto(
    path: &Path,
    verifying_key: Option<&VerifyingKey>,
    allow_unsigned: bool,
) -> Result<RuleBundle> {
    if path.is_dir() {
        load_bundle_from_dir(path)
    } else {
        load_bundle_tar_zst(path, verifying_key, allow_unsigned)
    }
}

/// Structured diff between two policy bundles (for CI audits and `policy diff`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleDiff {
    pub old_version: String,
    pub new_version: String,
    pub added_l0_rules: Vec<String>,
    pub removed_l0_rules: Vec<String>,
    pub added_policies: Vec<String>,
    pub removed_policies: Vec<String>,
    pub modified_policies: Vec<String>,
    pub added_honey_loot: Vec<String>,
    pub removed_honey_loot: Vec<String>,
}

/// Compare two [`RuleBundle`] instances by rule ID and policy expression/action.
pub fn diff_bundles(old: &RuleBundle, new: &RuleBundle) -> BundleDiff {
    let old_l0: BTreeMap<&str, &L0SignatureRule> =
        old.l0_rules.rules.iter().map(|r| (r.id.as_str(), r)).collect();
    let new_l0: BTreeMap<&str, &L0SignatureRule> =
        new.l0_rules.rules.iter().map(|r| (r.id.as_str(), r)).collect();
    let added_l0_rules = new_l0
        .keys()
        .filter(|id| !old_l0.contains_key(**id))
        .map(|id| (*id).to_string())
        .collect();
    let removed_l0_rules = old_l0
        .keys()
        .filter(|id| !new_l0.contains_key(**id))
        .map(|id| (*id).to_string())
        .collect();

    let old_pol: BTreeMap<&str, &CelPolicyRule> =
        old.policies.iter().map(|p| (p.id.as_str(), p)).collect();
    let new_pol: BTreeMap<&str, &CelPolicyRule> =
        new.policies.iter().map(|p| (p.id.as_str(), p)).collect();
    let added_policies = new_pol
        .keys()
        .filter(|id| !old_pol.contains_key(**id))
        .map(|id| (*id).to_string())
        .collect();
    let removed_policies = old_pol
        .keys()
        .filter(|id| !new_pol.contains_key(**id))
        .map(|id| (*id).to_string())
        .collect();
    let modified_policies = new_pol
        .iter()
        .filter_map(|(id, np)| {
            old_pol.get(id).and_then(|op| {
                if op.expr != np.expr || op.action != np.action || op.priority != np.priority {
                    Some((*id).to_string())
                } else {
                    None
                }
            })
        })
        .collect();

    let old_loot: BTreeMap<&str, &HoneyLootEntry> =
        old.honey_loot.iter().map(|h| (h.id.as_str(), h)).collect();
    let new_loot: BTreeMap<&str, &HoneyLootEntry> =
        new.honey_loot.iter().map(|h| (h.id.as_str(), h)).collect();
    let added_honey_loot = new_loot
        .keys()
        .filter(|id| !old_loot.contains_key(**id))
        .map(|id| (*id).to_string())
        .collect();
    let removed_honey_loot = old_loot
        .keys()
        .filter(|id| !new_loot.contains_key(**id))
        .map(|id| (*id).to_string())
        .collect();

    BundleDiff {
        old_version: old.manifest.version.clone(),
        new_version: new.manifest.version.clone(),
        added_l0_rules,
        removed_l0_rules,
        added_policies,
        removed_policies,
        modified_policies,
        added_honey_loot,
        removed_honey_loot,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use uuid::Uuid;

    fn default_bundle_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("bundles")
            .join("default")
    }

    #[test]
    fn pack_sign_verify_and_load_bundle() {
        let dir = default_bundle_dir();
        let tmp_dir = std::env::temp_dir().join(format!("matesec-core-test-{}", Uuid::new_v4()));
        let archive = tmp_dir.join("signed.tar.zst");

        let (sk_hex, vk_hex) = generate_keypair_hex();
        let sk = parse_signing_key_hex(&sk_hex).expect("valid sk");
        let vk = parse_verifying_key_hex(&vk_hex).expect("valid vk");

        let manifest = pack_bundle_tar_zst(&dir, &archive, Some(&sk)).expect("pack succeeds");
        assert!(!manifest.signature.is_empty());
        assert!(!manifest.sha256.is_empty());

        let loaded = load_bundle_tar_zst(&archive, Some(&vk), false).expect("verify succeeds");
        assert_eq!(loaded.manifest.bundle_id, "matesec-default");
        assert!(!loaded.policies.is_empty());
        assert!(!loaded.honey_loot.is_empty());

        // Wrong verifying key must fail verification.
        let (_, other_vk_hex) = generate_keypair_hex();
        let other_vk = parse_verifying_key_hex(&other_vk_hex).expect("valid vk");
        assert!(load_bundle_tar_zst(&archive, Some(&other_vk), false).is_err());

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn unsigned_bundle_rejected_when_disallowed() {
        let dir = default_bundle_dir();
        let tmp_dir = std::env::temp_dir().join(format!("matesec-core-unsigned-{}", Uuid::new_v4()));
        let archive = tmp_dir.join("unsigned.tar.zst");

        pack_bundle_tar_zst(&dir, &archive, None).expect("pack unsigned");
        assert!(load_bundle_tar_zst(&archive, None, false).is_err());
        assert!(load_bundle_tar_zst(&archive, None, true).is_ok());

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn diff_bundles_detects_added_and_modified_policies() {
        let old = load_bundle_from_dir(&default_bundle_dir()).expect("load old");
        let mut new = old.clone();
        new.manifest.version = "2.0.0".into();
        if let Some(p) = new.policies.first_mut() {
            p.action = "block".into();
        }
        new.policies.push(CelPolicyRule {
            id: "P999_NEW".into(),
            name: "New Rule".into(),
            priority: 99,
            expr: "req_path == \"/new\"".into(),
            action: "tarpit".into(),
            isolate_session: false,
            tarpit_template: "default_http".into(),
            severity: 3,
            description: "added".into(),
        });
        let diff = diff_bundles(&old, &new);
        assert_eq!(diff.old_version, "1.0.0");
        assert_eq!(diff.new_version, "2.0.0");
        assert_eq!(diff.added_policies, vec!["P999_NEW".to_string()]);
        assert_eq!(diff.modified_policies.len(), 1);
    }
}
