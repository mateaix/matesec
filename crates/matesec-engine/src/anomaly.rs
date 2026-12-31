//! L2 statistical behavioral anomaly detector.
//!
//! Zero-weight, pure-CPU scoring designed for offline/air-gapped gateways:
//! - Shannon entropy inspection (`>= 5.3` bits/byte on payloads >= 64 bytes)
//!   catches encrypted/encoded secret exfiltration blobs.
//! - Path scan diversity (`unique_paths >= 12` per window) flags automated
//!   directory/API scanner sweeps.

use crate::ml::{BehaviorFeatures, BehaviorModelL2, L2Score};

const MAX_ENTROPY_BYTES: usize = 8 * 1024;

/// Compute Shannon entropy in bits per byte (`0.0..=8.0`), bounded to 8 KiB.
pub fn shannon_entropy(data: &[u8]) -> f32 {
    if data.is_empty() {
        return 0.0;
    }
    let slice = if data.len() > MAX_ENTROPY_BYTES {
        &data[..MAX_ENTROPY_BYTES]
    } else {
        data
    };
    let mut counts = [0u32; 256];
    for &b in slice {
        counts[b as usize] += 1;
    }
    let len = slice.len() as f32;
    let mut entropy = 0.0_f32;
    for &c in &counts {
        if c > 0 {
            let p = c as f32 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Default L2 behavioral model combining velocity, secret taint, Shannon entropy,
/// and unique-path scanner sweep heuristics.
#[derive(Debug, Default)]
pub struct BehavioralAnomalyModelL2;

impl BehaviorModelL2 for BehavioralAnomalyModelL2 {
    fn model_name(&self) -> &str {
        "behavioral-entropy-l2"
    }

    fn score(&self, features: &BehaviorFeatures) -> L2Score {
        let mut s = 0.0_f32;
        let mut reasons = Vec::new();

        if features.rate_rpm >= 8 {
            s += 0.30;
            reasons.push("high_velocity");
        }
        if features.session_read_secret && features.session_tool_count >= 2 {
            s += 0.35;
            reasons.push("secret_tool_chain");
        }
        if features.l0_tag_count > 0 {
            s += 0.25;
            reasons.push("l0_tag_hit");
        }
        if features.body_len >= 64 && features.payload_entropy >= 5.3 {
            s += 0.45;
            reasons.push("high_entropy_exfil");
        }
        if features.unique_paths_count >= 12 {
            s += 0.45;
            reasons.push("scanner_sweep");
        }

        let clamped = s.min(1.0);
        L2Score {
            anomaly_score: clamped,
            escalate_to_l3: clamped >= 0.45,
            reason: if reasons.is_empty() {
                "normal baseline".to_string()
            } else {
                reasons.join(",")
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shannon_entropy_distinguishes_plain_vs_high_entropy() {
        let plain = b"hello world hello world hello world hello world";
        let e_plain = shannon_entropy(plain);
        assert!(e_plain < 3.6, "expected low entropy, got {e_plain}");

        // Pseudo-random distributed bytes covering 128 distinct symbols.
        let high: Vec<u8> = (0..256u16).map(|i| ((i * 37 + 13) % 128) as u8).collect();
        let e_high = shannon_entropy(&high);
        assert!(e_high > 6.5, "expected high entropy, got {e_high}");
    }

    #[test]
    fn behavioral_model_flags_entropy_and_scanner_sweep() {
        let model = BehavioralAnomalyModelL2;
        let sweep = model.score(&BehaviorFeatures {
            rate_rpm: 5,
            session_tool_count: 0,
            session_read_secret: false,
            session_risk_score: 0,
            l0_tag_count: 0,
            body_len: 0,
            payload_entropy: 0.0,
            unique_paths_count: 15,
        });
        assert!(sweep.escalate_to_l3);
        assert!(sweep.reason.contains("scanner_sweep"));

        let ent = model.score(&BehaviorFeatures {
            rate_rpm: 1,
            session_tool_count: 0,
            session_read_secret: false,
            session_risk_score: 0,
            l0_tag_count: 0,
            body_len: 200,
            payload_entropy: 6.1,
            unique_paths_count: 1,
        });
        assert!(ent.escalate_to_l3);
        assert!(ent.reason.contains("high_entropy_exfil"));
    }
}
