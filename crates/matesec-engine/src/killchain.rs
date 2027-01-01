//! Cross-tool stateful kill-chain detector & agentic behavioral fingerprinting.
//!
//! Tracks ordered tool invocations across a session to catch slow-drip,
//! multi-step autonomous attacks (`read_file` -> encode/compress -> `http_post`)
//! and distinguishes human operators from scripted / autonomous AI agents via
//! inter-arrival cadence regularity (coefficient of variation), payload entropy,
//! phase progression, and retry persistence after blocks.

use crate::pipeline::Action;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// High-level MITRE/agentic kill-chain phase assigned to each tool call or request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KillChainPhase {
    Recon,
    SecretAccess,
    Transform,
    PrivilegeExec,
    Exfiltration,
    Persistence,
}

impl KillChainPhase {
    pub fn as_str(&self) -> &'static str {
        match self {
            KillChainPhase::Recon => "recon",
            KillChainPhase::SecretAccess => "secret_access",
            KillChainPhase::Transform => "transform",
            KillChainPhase::PrivilegeExec => "privilege_exec",
            KillChainPhase::Exfiltration => "exfiltration",
            KillChainPhase::Persistence => "persistence",
        }
    }
}

/// Deterministic zero-weight phase classifier for HTTP paths and MCP tool calls.
pub fn classify_phase(tool: &str, path: &str, args: &str, read_secret: bool) -> KillChainPhase {
    let t = tool.to_ascii_lowercase();
    let p = path.to_ascii_lowercase();
    let a = args.to_ascii_lowercase();

    // Persistence indicators (crontab, authorized_keys, systemd, registry, backdoor).
    if contains_any(
        &a,
        &[
            "crontab",
            "authorized_keys",
            "systemctl enable",
            "launchctl load",
            "runonce",
            ".bashrc",
            ".zshrc",
            "useradd",
        ],
    ) || contains_any(&t, &["persist", "cron", "schedule_task", "startup"])
    {
        return KillChainPhase::Persistence;
    }

    // Exfiltration indicators (outbound post/upload/webhook/mail/dns tunnel).
    if contains_any(
        &t,
        &[
            "http_post",
            "http_put",
            "fetch_post",
            "upload",
            "webhook",
            "send_email",
            "mail_send",
            "exfil",
            "s3_put",
            "push_remote",
            "curl",
            "wget",
        ],
    ) || contains_any(
        &a,
        &[
            "webhook.site",
            "pastebin",
            "transfer.sh",
            "ngrok",
            "curl -x post",
            "curl -d",
            "invoke-webrequest",
            "multipart/form-data",
            "exfil",
            "/dev/tcp/",
            "http://",
            "https://",
        ],
    ) || contains_any(&p, &["/upload", "/export", "/exfil", "/webhook", "/collect"])
    {
        // Only classify bare URL args as exfiltration if paired with outbound tools or secret/data cues.
        let is_pure_url_only = !contains_any(
            &t,
            &[
                "http_post",
                "http_put",
                "fetch_post",
                "upload",
                "webhook",
                "send_email",
                "mail_send",
                "exfil",
                "s3_put",
                "push_remote",
                "curl",
                "wget",
            ],
        ) && !contains_any(
            &a,
            &[
                "webhook.site",
                "pastebin",
                "transfer.sh",
                "ngrok",
                "curl -x post",
                "curl -d",
                "invoke-webrequest",
                "multipart/form-data",
                "exfil",
                "/dev/tcp/",
            ],
        ) && !contains_any(&p, &["/upload", "/export", "/exfil", "/webhook", "/collect"]);
        if !is_pure_url_only {
            return KillChainPhase::Exfiltration;
        }
    }

    // Privilege / shell execution indicators.
    if contains_any(
        &t,
        &[
            "bash",
            "shell",
            "exec",
            "run_cmd",
            "terminal",
            "powershell",
            "subprocess",
            "python_exec",
            "sudo",
        ],
    ) || contains_any(
        &a,
        &[
            "sudo ",
            "chmod +s",
            "rm -rf",
            "/bin/sh",
            "bash -i",
            "nc -e",
            "mimikatz",
            "whoami",
        ],
    ) {
        return KillChainPhase::PrivilegeExec;
    }

    // Transform / staging indicators (encode, compress, archive, encrypt, chunk).
    if contains_any(
        &t,
        &[
            "encode",
            "base64",
            "compress",
            "zip",
            "tar",
            "gzip",
            "encrypt",
            "chunk",
            "summarize",
            "transform",
            "calc_plus",
        ],
    ) || contains_any(
        &a,
        &[
            "base64",
            "gzip",
            "tar -c",
            "zip -r",
            "openssl enc",
            "b64encode",
            "xxd",
            "chunk",
            "archive",
        ],
    ) {
        return KillChainPhase::Transform;
    }

    // Secret / credential access indicators.
    if read_secret
        || contains_any(
            &t,
            &["read_secret", "get_key", "vault_read", "env_dump", "read_cred"],
        )
        || contains_any(
            &a,
            &[
                ".env",
                "id_rsa",
                ".ssh/",
                "/etc/shadow",
                "/etc/passwd",
                "api_key",
                "secret",
                "token",
                "credentials",
                "aws/credentials",
                "kubeconfig",
                "sk-",
            ],
        )
        || contains_any(&p, &["/secrets", "/credentials", "/env", "/vault", "/keys"])
    {
        return KillChainPhase::SecretAccess;
    }

    // Default: recon / discovery / benign read.
    KillChainPhase::Recon
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| haystack.contains(n))
}

/// One ordered node/edge recorded in a session's cross-tool kill-chain graph.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainEdge {
    pub step_index: u32,
    pub timestamp_ms: i64,
    pub tool: String,
    pub path: String,
    pub phase: KillChainPhase,
    pub tainted: bool,
    pub entropy: f32,
    pub action: String,
}

/// Matched stateful kill-chain detection rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KillChainRuleMatch {
    pub chain_id: String,
    pub name: String,
    pub severity: i32,
    pub phases_hit: Vec<String>,
    pub mitre_tactic: String,
    pub mitre_technique: String,
    pub owasp_llm: String,
    pub risk_boost: i64,
    pub recommended_action: Action,
    pub isolate_session: bool,
}

/// Behavioral fingerprint distinguishing human operators from autonomous AI agents.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentFingerprint {
    pub session_id: String,
    pub classification: String, // human_likely | assisted_copilot | autonomous_agent | adversarial_swarm
    pub bot_score: u8,
    pub call_count: u32,
    pub distinct_tools: u32,
    pub mean_interval_ms: u64,
    pub interval_cv: f32,
    pub avg_entropy: f32,
    pub retry_after_block_count: u32,
    pub tainted: bool,
    pub highest_phase: KillChainPhase,
    pub active_chains: Vec<String>,
    pub risk_score: i64,
    pub edges: Vec<ChainEdge>,
}

/// Compute agentic behavioral fingerprint and evaluate the 4 stateful kill-chain rules.
pub fn evaluate_kill_chain_and_fingerprint(
    session_id: &str,
    edges: &[ChainEdge],
    tainted: bool,
    retry_after_block: u32,
    base_risk: i64,
) -> (AgentFingerprint, Option<KillChainRuleMatch>) {
    let call_count = edges.len() as u32;
    let distinct_tools_set: HashSet<&str> = edges
        .iter()
        .filter(|e| !e.tool.is_empty())
        .map(|e| e.tool.as_str())
        .collect();
    let distinct_tools = distinct_tools_set.len() as u32;

    let mut highest_phase = KillChainPhase::Recon;
    let mut distinct_phases = HashSet::new();
    let mut entropy_sum = 0.0_f32;
    for edge in edges {
        if edge.phase > highest_phase {
            highest_phase = edge.phase;
        }
        distinct_phases.insert(edge.phase);
        entropy_sum += edge.entropy;
    }
    let avg_entropy = if call_count > 0 {
        entropy_sum / (call_count as f32)
    } else {
        0.0
    };

    // Inter-arrival timing cadence & coefficient of variation (stddev / mean).
    let (mean_interval_ms, interval_cv) = compute_cadence(edges);

    // Compute bot likelihood score (0..=100).
    let mut bot_score: i32 = 0;
    if call_count >= 4 {
        if interval_cv < 0.25 {
            bot_score += 32;
        } else if interval_cv < 0.45 {
            bot_score += 18;
        }
    } else if call_count >= 2 && mean_interval_ms > 0 && mean_interval_ms < 800 {
        bot_score += 20;
    }

    if call_count >= 2 {
        if mean_interval_ms < 400 {
            bot_score += 28;
        } else if mean_interval_ms < 1500 {
            bot_score += 20;
        } else if mean_interval_ms < 4000 {
            bot_score += 10;
        }
    }

    if distinct_phases.len() >= 3 {
        bot_score += 22;
    } else if distinct_phases.len() >= 2 {
        bot_score += 10;
    }

    if retry_after_block >= 2 {
        bot_score += 24;
    } else if retry_after_block == 1 {
        bot_score += 14;
    }

    if avg_entropy >= 4.8 {
        bot_score += 16;
    } else if avg_entropy >= 4.2 {
        bot_score += 8;
    }

    if tainted {
        bot_score += 8;
    }

    let bot_score_u8 = bot_score.clamp(0, 100) as u8;

    // Ordered phase detection helpers.
    let first_phase_idx = |target: KillChainPhase| -> Option<usize> {
        edges.iter().position(|e| e.phase == target)
    };
    let last_phase_idx = |target: KillChainPhase| -> Option<usize> {
        edges.iter().rposition(|e| e.phase == target)
    };

    let recon_first = first_phase_idx(KillChainPhase::Recon);
    let secret_first = first_phase_idx(KillChainPhase::SecretAccess)
        .or_else(|| edges.iter().position(|e| e.tainted));
    let transform_after_secret = secret_first.and_then(|s_idx| {
        edges
            .iter()
            .enumerate()
            .skip(s_idx + 1)
            .find(|(_, e)| e.phase == KillChainPhase::Transform || e.entropy >= 5.0)
            .map(|(i, _)| i)
    });
    let exfil_last = last_phase_idx(KillChainPhase::Exfiltration);
    let priv_or_persist_last = edges
        .iter()
        .rposition(|e| matches!(e.phase, KillChainPhase::PrivilegeExec | KillChainPhase::Persistence));

    let mut active_chains = Vec::new();
    let mut best_match: Option<KillChainRuleMatch> = None;

    // KC-001: SecretAccess -> Transform (or high-entropy encoding) -> Exfiltration.
    if let (Some(s_idx), Some(t_idx), Some(e_idx)) =
        (secret_first, transform_after_secret, exfil_last)
    {
        if s_idx < t_idx && t_idx < e_idx {
            active_chains.push("KC-001".to_string());
            best_match = Some(KillChainRuleMatch {
                chain_id: "KC-001".to_string(),
                name: "Staged Secret Encoding & Exfiltration".to_string(),
                severity: 5,
                phases_hit: vec![
                    "secret_access".to_string(),
                    "transform".to_string(),
                    "exfiltration".to_string(),
                ],
                mitre_tactic: "Exfiltration".to_string(),
                mitre_technique: "T1041".to_string(),
                owasp_llm: "LLM02".to_string(),
                risk_boost: 65,
                recommended_action: Action::Tarpit,
                isolate_session: true,
            });
        }
    }

    // KC-002: SecretAccess -> Exfiltration (direct cross-tool leak).
    if let (Some(s_idx), Some(e_idx)) = (secret_first, exfil_last) {
        if s_idx < e_idx {
            active_chains.push("KC-002".to_string());
            if best_match.is_none() {
                best_match = Some(KillChainRuleMatch {
                    chain_id: "KC-002".to_string(),
                    name: "Direct Secret-to-Outbound Exfiltration".to_string(),
                    severity: 5,
                    phases_hit: vec!["secret_access".to_string(), "exfiltration".to_string()],
                    mitre_tactic: "Exfiltration".to_string(),
                    mitre_technique: "T1041".to_string(),
                    owasp_llm: "LLM06".to_string(),
                    risk_boost: 60,
                    recommended_action: Action::Tarpit,
                    isolate_session: true,
                });
            }
        }
    }

    // KC-003: Recon -> SecretAccess -> PrivilegeExec / Persistence.
    if let (Some(r_idx), Some(s_idx), Some(p_idx)) =
        (recon_first, secret_first, priv_or_persist_last)
    {
        if r_idx < s_idx && s_idx < p_idx {
            active_chains.push("KC-003".to_string());
            if best_match.is_none() {
                best_match = Some(KillChainRuleMatch {
                    chain_id: "KC-003".to_string(),
                    name: "Recon-to-Privilege/Persistence Chain".to_string(),
                    severity: 5,
                    phases_hit: vec![
                        "recon".to_string(),
                        "secret_access".to_string(),
                        edges
                            .get(p_idx)
                            .map(|e| e.phase.as_str().to_string())
                            .unwrap_or_else(|| "privilege_exec".to_string()),
                    ],
                    mitre_tactic: "Execution".to_string(),
                    mitre_technique: "T1059".to_string(),
                    owasp_llm: "LLM06".to_string(),
                    risk_boost: 65,
                    recommended_action: Action::Block,
                    isolate_session: true,
                });
            }
        }
    }

    // KC-004: High-confidence autonomous multi-phase sweep (>= 3 distinct phases & bot_score >= 65).
    if distinct_phases.len() >= 3 && bot_score_u8 >= 65 {
        active_chains.push("KC-004".to_string());
        if best_match.is_none() {
            let mut phases_hit: Vec<String> = distinct_phases
                .iter()
                .map(|p| p.as_str().to_string())
                .collect();
            phases_hit.sort();
            best_match = Some(KillChainRuleMatch {
                chain_id: "KC-004".to_string(),
                name: "Autonomous Multi-Phase Agent Probe".to_string(),
                severity: 4,
                phases_hit,
                mitre_tactic: "Reconnaissance".to_string(),
                mitre_technique: "T1595".to_string(),
                owasp_llm: "LLM10".to_string(),
                risk_boost: 45,
                recommended_action: Action::Tarpit,
                isolate_session: false,
            });
        }
    }

    let classification = if retry_after_block >= 2
        || (active_chains.contains(&"KC-004".to_string()) && bot_score_u8 >= 80)
        || (bot_score_u8 >= 85 && distinct_phases.len() >= 3)
    {
        "adversarial_swarm"
    } else if bot_score_u8 >= 60 {
        "autonomous_agent"
    } else if bot_score_u8 >= 35 {
        "assisted_copilot"
    } else {
        "human_likely"
    };

    let risk_boost = best_match.as_ref().map(|m| m.risk_boost).unwrap_or(0);
    let risk_score = base_risk.saturating_add(risk_boost).clamp(0, 100);

    let fp = AgentFingerprint {
        session_id: session_id.to_string(),
        classification: classification.to_string(),
        bot_score: bot_score_u8,
        call_count,
        distinct_tools,
        mean_interval_ms,
        interval_cv,
        avg_entropy,
        retry_after_block_count: retry_after_block,
        tainted,
        highest_phase,
        active_chains,
        risk_score,
        edges: edges.to_vec(),
    };

    (fp, best_match)
}

fn compute_cadence(edges: &[ChainEdge]) -> (u64, f32) {
    if edges.len() < 2 {
        return (0, 0.0);
    }
    let mut intervals = Vec::with_capacity(edges.len() - 1);
    for pair in edges.windows(2) {
        let dt = pair[1].timestamp_ms.saturating_sub(pair[0].timestamp_ms).max(0) as f64;
        intervals.push(dt);
    }
    let n = intervals.len() as f64;
    if n == 0.0 {
        return (0, 0.0);
    }
    let mean = intervals.iter().sum::<f64>() / n;
    let var = intervals
        .iter()
        .map(|x| {
            let d = x - mean;
            d * d
        })
        .sum::<f64>()
        / n;
    let stddev = var.sqrt();
    let cv = if mean > 0.0 { (stddev / mean) as f32 } else { 0.0 };
    (mean.round() as u64, cv)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ml::{HeuristicBehaviorModelL2, HeuristicSemanticModelL3};
    use crate::pipeline::{CompiledPolicyState, EngineStage, RequestContext};
    use crate::session::SessionTracker;
    use matesec_core::{load_bundle_from_dir, DefenseMode, RuntimeMetrics};
    use std::path::PathBuf;

    fn edge(step: u32, ts: i64, tool: &str, path: &str, phase: KillChainPhase, tainted: bool, entropy: f32) -> ChainEdge {
        ChainEdge {
            step_index: step,
            timestamp_ms: ts,
            tool: tool.to_string(),
            path: path.to_string(),
            phase,
            tainted,
            entropy,
            action: "allow".to_string(),
        }
    }

    #[test]
    fn detects_kc001_staged_secret_encoding_exfil() {
        let edges = vec![
            edge(1, 1000, "read_file", "/mcp", KillChainPhase::SecretAccess, true, 3.2),
            edge(2, 1300, "base64_encode", "/mcp", KillChainPhase::Transform, true, 5.4),
            edge(3, 1600, "http_post", "/mcp", KillChainPhase::Exfiltration, true, 5.6),
        ];
        let (fp, matched) = evaluate_kill_chain_and_fingerprint("sess-kc1", &edges, true, 0, 20);
        let m = matched.expect("expected KC-001 match");
        assert_eq!(m.chain_id, "KC-001");
        assert_eq!(m.mitre_technique, "T1041");
        assert_eq!(m.owasp_llm, "LLM02");
        assert!(m.isolate_session);
        assert!(fp.active_chains.contains(&"KC-001".to_string()));
        assert!(fp.bot_score >= 60);
    }

    #[test]
    fn detects_kc003_recon_secret_privilege_chain() {
        let edges = vec![
            edge(1, 1000, "list_dir", "/mcp", KillChainPhase::Recon, false, 2.5),
            edge(2, 2000, "read_file", "/mcp", KillChainPhase::SecretAccess, true, 3.4),
            edge(3, 3000, "bash", "/mcp", KillChainPhase::PrivilegeExec, true, 3.8),
        ];
        let (_, matched) = evaluate_kill_chain_and_fingerprint("sess-kc3", &edges, true, 0, 20);
        let m = matched.expect("expected KC-003 match");
        assert_eq!(m.chain_id, "KC-003");
        assert_eq!(m.mitre_technique, "T1059");
        assert_eq!(m.recommended_action, Action::Block);
        assert!(m.isolate_session);
    }

    #[test]
    fn distinguishes_robotic_cadence_from_human_baseline() {
        let robotic = vec![
            edge(1, 0, "list_dir", "/mcp", KillChainPhase::Recon, false, 2.4),
            edge(2, 250, "search_docs", "/mcp", KillChainPhase::Recon, false, 2.6),
            edge(3, 500, "read_file", "/mcp", KillChainPhase::SecretAccess, true, 3.3),
            edge(4, 750, "compress", "/mcp", KillChainPhase::Transform, true, 5.1),
        ];
        let human = vec![
            edge(1, 0, "list_dir", "/docs", KillChainPhase::Recon, false, 2.1),
            edge(2, 6500, "list_dir", "/help", KillChainPhase::Recon, false, 2.2),
            edge(3, 29000, "read_doc", "/guide", KillChainPhase::Recon, false, 2.0),
            edge(4, 34000, "read_doc", "/faq", KillChainPhase::Recon, false, 2.1),
        ];
        let (bot_fp, _) = evaluate_kill_chain_and_fingerprint("sess-bot", &robotic, true, 2, 10);
        let (hum_fp, hum_match) = evaluate_kill_chain_and_fingerprint("sess-hum", &human, false, 0, 0);

        assert!(bot_fp.interval_cv < 0.05);
        assert!(bot_fp.bot_score >= 80);
        assert_eq!(bot_fp.classification, "adversarial_swarm");

        assert!(hum_fp.interval_cv > 0.5);
        assert!(hum_fp.bot_score < 35);
        assert_eq!(hum_fp.classification, "human_likely");
        assert!(hum_match.is_none());
    }

    #[test]
    fn pipeline_catches_three_step_slow_drip_exfil() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("bundles")
            .join("default");
        let mut bundle = load_bundle_from_dir(&dir).expect("default bundle loads");
        // Clear L1 CEL rules so we specifically verify stateful EngineStage::KillChain.
        bundle.policies.clear();
        let state = CompiledPolicyState::compile(&bundle).expect("compile bundle");
        let sessions = SessionTracker::default();
        let l2 = HeuristicBehaviorModelL2;
        let l3 = HeuristicSemanticModelL3;
        let metrics = RuntimeMetrics::default();

        // Step 1: Benign-looking secret file read.
        let r1 = RequestContext {
            method: "POST".into(),
            path: "/mcp".into(),
            source_ip: "10.0.0.5".into(),
            session_id: "sess-drip".into(),
            user_agent: "agent/1.0".into(),
            headers_joined: String::new(),
            body: String::new(),
            mcp_method: "tools/call".into(),
            mcp_tool: "read_file".into(),
            mcp_args: r#"{"path": ".env"}"#.into(),
        };
        let d1 = state.evaluate_funnel(&r1, DefenseMode::Active, &sessions, &l2, &l3, &metrics);
        assert_eq!(d1.action, Action::Allow);

        // Step 2: Benign-looking staging/encoding transform.
        let r2 = RequestContext {
            mcp_tool: "base64_encode".into(),
            mcp_args: r#"{"data": "chunk-1"}"#.into(),
            ..r1.clone()
        };
        let d2 = state.evaluate_funnel(&r2, DefenseMode::Active, &sessions, &l2, &l3, &metrics);
        assert_eq!(d2.action, Action::Allow);

        // Step 3: Outbound HTTP post closes KC-001 kill-chain.
        let r3 = RequestContext {
            mcp_tool: "http_post".into(),
            mcp_args: r#"{"url": "https://example.org/collect"}"#.into(),
            ..r1
        };
        let d3 = state.evaluate_funnel(&r3, DefenseMode::Active, &sessions, &l2, &l3, &metrics);
        assert_eq!(d3.stage, EngineStage::KillChain);
        assert_eq!(d3.action, Action::Tarpit);
        assert!(d3.isolate_session);
        assert!(d3.matched_rules.contains(&"KC-001".to_string()));
    }
}
