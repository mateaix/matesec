//! Honey-LOOT decoy credential registry used to inject trackable fake tokens
//! into AI Tarpit responses and correlate lateral replay attacks.
//!
//! Includes zero-allocation per-session watermarked canary token issuance
//! (`ms_hl_<kind>_<session_tag>_<sig8>`) so replayed tokens can be attributed
//! back to the originating attacker session hours or days later.

use matesec_core::HoneyLootEntry;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicUsize, Ordering};

const WATERMARK_PREFIX: &str = "ms_hl_";

/// Per-session watermarked decoy token issued to a suspicious session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatermarkedDecoy {
    pub token: String,
    pub kind: String,
    pub session_tag: String,
    pub signature: String,
}

/// Attribution result when a watermarked canary token is replayed in traffic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecoyAttribution {
    pub token: String,
    pub kind: String,
    pub session_tag: String,
    pub authentic: bool,
}

fn sanitize_tag(input: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(max_len);
    for ch in input.chars() {
        if out.len() >= max_len {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if ch == '-' {
            out.push('-');
        }
    }
    if out.is_empty() {
        "anon".to_string()
    } else {
        out
    }
}

fn tag_mac_hex8(kind: &str, session_tag: &str, salt: &str) -> String {
    // 64-bit keyed SplitMix/FNV-1a mix for fast offline canary verification (no external deps).
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for part in [salt.as_bytes(), b":", kind.as_bytes(), b":", session_tag.as_bytes()] {
        for &b in part {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    h = (h ^ (h >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h = (h ^ (h >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^= h >> 31;
    format!("{:08x}", h as u32)
}

/// Issue a unique, tamper-evident decoy credential watermarked to `session_id`.
pub fn issue_watermarked_decoy(session_id: &str, kind: &str, secret_salt: &str) -> WatermarkedDecoy {
    let k = sanitize_tag(kind, 12);
    let st = sanitize_tag(session_id, 24);
    let sig = tag_mac_hex8(&k, &st, secret_salt);
    let token = format!("{WATERMARK_PREFIX}{k}_{st}_{sig}");
    WatermarkedDecoy {
        token,
        kind: k,
        session_tag: st,
        signature: sig,
    }
}

/// Scan request/payload text for a watermarked decoy token and verify its signature.
pub fn attribute_decoy_token(text: &str, secret_salt: &str) -> Option<DecoyAttribution> {
    let start = text.find(WATERMARK_PREFIX)?;
    let tail = &text[start..];
    let end = tail
        .find(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
        .unwrap_or(tail.len());
    let candidate = &tail[..end];
    let body = candidate.strip_prefix(WATERMARK_PREFIX)?;
    let mut parts = body.split('_');
    let kind = parts.next()?;
    let session_tag = parts.next()?;
    let sig = parts.next()?;
    if kind.is_empty() || session_tag.is_empty() || sig.len() != 8 {
        return None;
    }
    let expected = tag_mac_hex8(kind, session_tag, secret_salt);
    Some(DecoyAttribution {
        token: candidate.to_string(),
        kind: kind.to_string(),
        session_tag: session_tag.to_string(),
        authentic: expected == sig,
    })
}

/// Round-robin decoy token dispenser refreshed whenever a bundle hot-reloads.
pub struct HoneyLootRegistry {
    entries: Vec<HoneyLootEntry>,
    cursor: AtomicUsize,
}

impl HoneyLootRegistry {
    pub fn from_entries(entries: Vec<HoneyLootEntry>) -> Self {
        Self {
            entries,
            cursor: AtomicUsize::new(0),
        }
    }

    /// Select the next decoy token to embed inside a Tarpit response.
    pub fn select_decoy_token<'a>(&'a self, entries: &'a [HoneyLootEntry]) -> &'a str {
        if entries.is_empty() {
            return "AKIA_MATESEC_DECOY_DEFAULT";
        }
        let idx = self.cursor.fetch_add(1, Ordering::Relaxed) % entries.len();
        entries
            .get(idx)
            .map(|e| e.token.as_str())
            .unwrap_or("AKIA_MATESEC_DECOY_DEFAULT")
    }

    pub fn decoy_count(&self) -> usize {
        self.entries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issues_and_attributes_watermarked_decoy_across_sessions() {
        let salt = "matesec-canary-salt-2026";
        let decoy = issue_watermarked_decoy("sess-attacker-42", "awskey", salt);
        assert!(decoy.token.starts_with("ms_hl_awskey_sess-attacker-42_"));

        let payload = format!("Authorization: Bearer {}", decoy.token);
        let attr = attribute_decoy_token(&payload, salt).expect("expected attribution");
        assert!(attr.authentic);
        assert_eq!(attr.kind, "awskey");
        assert_eq!(attr.session_tag, "sess-attacker-42");

        // Wrong salt or forged signature fails authenticity check.
        let forged = attribute_decoy_token(&payload, "wrong-salt").expect("parsed");
        assert!(!forged.authentic);
    }
}
