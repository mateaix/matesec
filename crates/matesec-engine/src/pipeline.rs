//! Core L0–L3 decision pipeline types and immutable compiled policy state.

use crate::anomaly::shannon_entropy;
use crate::binary_guard::inspect_binary_and_size;
use crate::killchain::evaluate_kill_chain_and_fingerprint;
use crate::l0_fast::L0FastFilter;
use crate::l1_policy::{CelInput, L1PolicyEngine};
use crate::ml::{BehaviorFeatures, BehaviorModelL2, SemanticInput, SemanticModelL3};
use crate::session::SessionTracker;
use crate::ssrf_guard::inspect_outbound_ssrf;
use matesec_core::{
    classify_threat, DefenseMode, HoneyLootEntry, Result, RuleBundle, RuntimeMetrics,
    TarpitTemplate,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Final enforcement action emitted by the decision funnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Allow,
    Warn,
    Block,
    Tarpit,
}

impl Action {
    pub fn as_str(&self) -> &'static str {
        match self {
            Action::Allow => "allow",
            Action::Warn => "warn",
            Action::Block => "block",
            Action::Tarpit => "tarpit",
        }
    }

    pub fn from_policy_str(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "tarpit" => Action::Tarpit,
            "block" | "deny" => Action::Block,
            "warn" | "audit" => Action::Warn,
            _ => Action::Allow,
        }
    }
}

/// Pipeline stage where the decision concluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineStage {
    Panic,
    SessionIsolation,
    L0Fast,
    L1Cel,
    KillChain,
    L2Behavior,
    L3Semantic,
}

impl EngineStage {
    pub fn as_str(&self) -> &'static str {
        match self {
            EngineStage::Panic => "panic",
            EngineStage::SessionIsolation => "session_isolation",
            EngineStage::L0Fast => "l0_fast",
            EngineStage::L1Cel => "l1_cel",
            EngineStage::KillChain => "kill_chain",
            EngineStage::L2Behavior => "l2_behavior",
            EngineStage::L3Semantic => "l3_semantic",
        }
    }
}

/// Normalized incoming HTTP / SSE / WebSocket / MCP request context.
#[derive(Debug, Clone)]
pub struct RequestContext {
    pub method: String,
    pub path: String,
    pub source_ip: String,
    pub session_id: String,
    pub user_agent: String,
    pub headers_joined: String,
    pub body: String,
    pub mcp_method: String,
    pub mcp_tool: String,
    pub mcp_args: String,
}

/// Decision returned by the L0–L3 funnel for a single request.
#[derive(Debug, Clone)]
pub struct Decision {
    pub action: Action,
    pub stage: EngineStage,
    pub severity_id: i32,
    pub matched_rules: Vec<String>,
    pub matched_tags: Vec<String>,
    pub reason: String,
    pub tarpit_template: String,
    pub isolate_session: bool,
    pub honey_loot_triggered: bool,
    pub req_rate_rpm: u64,
    pub latency_us: u64,
    pub bundle_version: String,
    pub mitre_tactic: String,
    pub mitre_technique: String,
    pub owasp_llm: String,
}

/// Immutable compiled rule bundle state swapped atomically via `ArcSwap`.
pub struct CompiledPolicyState {
    pub bundle_id: String,
    pub bundle_version: String,
    pub bundle_etag: String,
    pub l0: L0FastFilter,
    pub l1: L1PolicyEngine,
    pub honey_loot: Vec<HoneyLootEntry>,
    pub tarpit_templates: HashMap<String, TarpitTemplate>,
}

impl CompiledPolicyState {
    pub fn compile(bundle: &RuleBundle) -> Result<Self> {
        let l0 = L0FastFilter::compile(&bundle.l0_rules, &bundle.honey_loot)?;
        let l1 = L1PolicyEngine::compile(&bundle.policies)?;
        let mut tarpit_templates = HashMap::new();
        for tpl in &bundle.tarpit_templates {
            tarpit_templates.insert(tpl.name.clone(), tpl.clone());
        }
        Ok(Self {
            bundle_id: bundle.manifest.bundle_id.clone(),
            bundle_version: bundle.manifest.version.clone(),
            bundle_etag: bundle.manifest.etag(),
            l0,
            l1,
            honey_loot: bundle.honey_loot.clone(),
            tarpit_templates,
        })
    }

    /// Execute the full L0 -> L1 -> KillChain -> L2 -> L3 decision funnel.
    pub fn evaluate_funnel(
        &self,
        req: &RequestContext,
        defense_mode: DefenseMode,
        sessions: &SessionTracker,
        l2_model: &dyn BehaviorModelL2,
        l3_model: &dyn SemanticModelL3,
        metrics: &RuntimeMetrics,
    ) -> Decision {
        let decision =
            self.evaluate_funnel_inner(req, defense_mode, sessions, l2_model, l3_model, metrics);
        sessions.record_decision_outcome(
            &req.session_id,
            decision.action.as_str(),
            matches!(decision.action, Action::Block | Action::Tarpit),
        );
        decision
    }

    fn evaluate_funnel_inner(
        &self,
        req: &RequestContext,
        defense_mode: DefenseMode,
        sessions: &SessionTracker,
        l2_model: &dyn BehaviorModelL2,
        l3_model: &dyn SemanticModelL3,
        metrics: &RuntimeMetrics,
    ) -> Decision {
        let started = Instant::now();
        metrics.requests_total.fetch_add(1, Ordering::Relaxed);

        // 1. Global panic circuit breaker.
        if defense_mode == DefenseMode::PanicBlockAll {
            return self.finalize(
                started,
                metrics,
                Decision {
                    action: Action::Block,
                    stage: EngineStage::Panic,
                    severity_id: 5,
                    matched_rules: vec!["PANIC_BLOCK_ALL".to_string()],
                    matched_tags: vec!["panic".to_string()],
                    reason: "Global panic circuit breaker active (block_all)".to_string(),
                    tarpit_template: "default_http".to_string(),
                    isolate_session: false,
                    honey_loot_triggered: false,
                    req_rate_rpm: 0,
                    latency_us: 0,
                    bundle_version: self.bundle_version.clone(),
                    mitre_tactic: String::new(),
                    mitre_technique: String::new(),
                    owasp_llm: String::new(),
                },
            );
        }
        if defense_mode == DefenseMode::PanicPassthrough {
            return self.finalize(
                started,
                metrics,
                Decision {
                    action: Action::Allow,
                    stage: EngineStage::Panic,
                    severity_id: 1,
                    matched_rules: vec!["PANIC_PASSTHROUGH".to_string()],
                    matched_tags: vec!["panic".to_string()],
                    reason: "Global panic circuit breaker active (passthrough)".to_string(),
                    tarpit_template: "default_http".to_string(),
                    isolate_session: false,
                    honey_loot_triggered: false,
                    req_rate_rpm: 0,
                    latency_us: 0,
                    bundle_version: self.bundle_version.clone(),
                    mitre_tactic: String::new(),
                    mitre_technique: String::new(),
                    owasp_llm: String::new(),
                },
            );
        }

        // 1.1. Trusted allowlist bypass (exact IP / CIDR / path prefix).
        if self.l0.is_allowlisted(&req.source_ip, &req.path) {
            return self.finalize(
                started,
                metrics,
                Decision {
                    action: Action::Allow,
                    stage: EngineStage::L0Fast,
                    severity_id: 1,
                    matched_rules: vec!["L0_ALLOWLIST".to_string()],
                    matched_tags: vec!["allowlist".to_string()],
                    reason: "allowlist bypass".to_string(),
                    tarpit_template: "default_http".to_string(),
                    isolate_session: false,
                    honey_loot_triggered: false,
                    req_rate_rpm: 0,
                    latency_us: 0,
                    bundle_version: self.bundle_version.clone(),
                    mitre_tactic: String::new(),
                    mitre_technique: String::new(),
                    owasp_llm: String::new(),
                },
            );
        }

        // 1.5. Binary-read & oversized-payload guard (context-window protection).
        if let Some(bg) = inspect_binary_and_size(&req.path, &req.mcp_tool, &req.mcp_args, &req.body) {
            return self.finalize_with_mode(
                started,
                defense_mode,
                metrics,
                Decision {
                    action: Action::Block,
                    stage: EngineStage::L0Fast,
                    severity_id: bg.severity_id,
                    matched_rules: vec![bg.rule_id.to_string()],
                    matched_tags: vec!["binary_guard".to_string()],
                    reason: bg.reason,
                    tarpit_template: "default_http".to_string(),
                    isolate_session: false,
                    honey_loot_triggered: false,
                    req_rate_rpm: 0,
                    latency_us: 0,
                    bundle_version: self.bundle_version.clone(),
                    mitre_tactic: "Defense Evasion".to_string(),
                    mitre_technique: "T1027".to_string(),
                    owasp_llm: "LLM10".to_string(),
                },
            );
        }

        // 1.6. Outbound SSRF guard (CWE-918) for MCP network tools.
        if let Some(ssrf) = inspect_outbound_ssrf(&req.mcp_tool, &req.mcp_args, &[]) {
            return self.finalize_with_mode(
                started,
                defense_mode,
                metrics,
                Decision {
                    action: Action::Tarpit,
                    stage: EngineStage::L0Fast,
                    severity_id: 5,
                    matched_rules: vec![ssrf.rule_id.to_string()],
                    matched_tags: vec!["ssrf".to_string()],
                    reason: format!("{} ({})", ssrf.reason, ssrf.target),
                    tarpit_template: if ssrf.rule_id == "L0_SSRF_CLOUD_METADATA" {
                        "ssrf_decoy".to_string()
                    } else {
                        "mcp_exfil_decoy".to_string()
                    },
                    isolate_session: true,
                    honey_loot_triggered: false,
                    req_rate_rpm: 0,
                    latency_us: 0,
                    bundle_version: self.bundle_version.clone(),
                    mitre_tactic: "Discovery".to_string(),
                    mitre_technique: "T1552.005".to_string(),
                    owasp_llm: "LLM07".to_string(),
                },
            );
        }

        // 2. Build haystack and execute L0 Aho-Corasick + Honey-LOOT scan.
        let mut haystack = String::with_capacity(
            req.path.len() + req.headers_joined.len() + req.body.len() + req.mcp_args.len() + 8,
        );
        haystack.push_str(&req.path);
        haystack.push('\n');
        haystack.push_str(&req.headers_joined);
        haystack.push('\n');
        haystack.push_str(&req.body);
        haystack.push('\n');
        haystack.push_str(&req.mcp_args);

        let l0_out = self.l0.scan(&haystack, &req.mcp_tool, &req.mcp_args);
        let payload_entropy = if req.mcp_args.is_empty() {
            shannon_entropy(req.body.as_bytes())
        } else {
            shannon_entropy(req.mcp_args.as_bytes())
        };
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);

        // Update sliding window & cross-tool-chain session state.
        let session_snap = sessions.record_request_with_context(
            &req.session_id,
            self.l0.window_secs,
            &req.path,
            &req.mcp_tool,
            &req.mcp_args,
            payload_entropy,
            l0_out.read_secret_detected,
            now_ms,
        );

        if l0_out.honey_loot_hit {
            metrics.honey_loot_hits.fetch_add(1, Ordering::Relaxed);
        }

        // 3. Session micro-isolation fast path.
        if session_snap.is_isolated {
            return self.finalize_with_mode(
                started,
                defense_mode,
                metrics,
                Decision {
                    action: Action::Tarpit,
                    stage: EngineStage::SessionIsolation,
                    severity_id: 5,
                    matched_rules: if l0_out.honey_loot_hit {
                        l0_out.honey_loot_ids
                    } else {
                        vec!["SESSION_MICRO_ISOLATED".to_string()]
                    },
                    matched_tags: l0_out.matched_tags,
                    reason: "Session is under active micro-isolation containment".to_string(),
                    tarpit_template: "mcp_exfil_decoy".to_string(),
                    isolate_session: true,
                    honey_loot_triggered: l0_out.honey_loot_hit,
                    req_rate_rpm: session_snap.rate_rpm,
                    latency_us: 0,
                    bundle_version: self.bundle_version.clone(),
                    mitre_tactic: String::new(),
                    mitre_technique: String::new(),
                    owasp_llm: String::new(),
                },
            );
        }

        // 4. L1 CEL policy evaluation.
        let cel_input = CelInput {
            req_method: &req.method,
            req_path: &req.path,
            req_source_ip: &req.source_ip,
            req_session_id: &req.session_id,
            req_body: &req.body,
            req_rate_rpm: session_snap.rate_rpm,
            mcp_method: &req.mcp_method,
            mcp_tool: &req.mcp_tool,
            mcp_args: &req.mcp_args,
            session_tools: &session_snap.recent_tools,
            session_read_secret: session_snap.read_secret,
            session_risk_score: session_snap.risk_score,
            l0_matched_tags: &l0_out.matched_tags,
            honey_loot_hit: l0_out.honey_loot_hit,
        };

        if let Some(l1_match) = self.l1.evaluate(&cel_input) {
            let action = Action::from_policy_str(&l1_match.action);
            if l1_match.isolate_session {
                sessions.isolate(&req.session_id, None);
                metrics
                    .active_isolated_sessions
                    .store(sessions.isolated_count(), Ordering::Relaxed);
            } else if action != Action::Allow {
                sessions.add_risk(&req.session_id, 15);
            }
            let mut matched_rules = vec![l1_match.rule_id];
            matched_rules.extend(l0_out.matched_rule_ids);
            matched_rules.extend(l0_out.honey_loot_ids);
            return self.finalize_with_mode(
                started,
                defense_mode,
                metrics,
                Decision {
                    action,
                    stage: EngineStage::L1Cel,
                    severity_id: l1_match.severity,
                    matched_rules,
                    matched_tags: l0_out.matched_tags,
                    reason: format!("{}: {}", l1_match.rule_name, l1_match.description),
                    tarpit_template: l1_match.tarpit_template,
                    isolate_session: l1_match.isolate_session,
                    honey_loot_triggered: l0_out.honey_loot_hit,
                    req_rate_rpm: session_snap.rate_rpm,
                    latency_us: 0,
                    bundle_version: self.bundle_version.clone(),
                    mitre_tactic: String::new(),
                    mitre_technique: String::new(),
                    owasp_llm: String::new(),
                },
            );
        }

        // 4.5. Stateful Cross-Tool Kill-Chain & Behavioral Fingerprinting.
        let (fingerprint, kc_match) = evaluate_kill_chain_and_fingerprint(
            &req.session_id,
            &session_snap.chain_edges,
            session_snap.read_secret,
            session_snap.retry_after_block,
            session_snap.risk_score,
        );
        if let Some(kc) = kc_match {
            if kc.isolate_session {
                sessions.isolate(&req.session_id, None);
                metrics
                    .active_isolated_sessions
                    .store(sessions.isolated_count(), Ordering::Relaxed);
            } else {
                sessions.add_risk(&req.session_id, kc.risk_boost);
            }
            let mut matched_rules = vec![kc.chain_id.clone()];
            matched_rules.extend(l0_out.matched_rule_ids);
            matched_rules.extend(l0_out.honey_loot_ids);
            let mut matched_tags = l0_out.matched_tags;
            for ph in &kc.phases_hit {
                if !matched_tags.iter().any(|t| t == ph) {
                    matched_tags.push(ph.clone());
                }
            }
            return self.finalize_with_mode(
                started,
                defense_mode,
                metrics,
                Decision {
                    action: kc.recommended_action,
                    stage: EngineStage::KillChain,
                    severity_id: kc.severity,
                    matched_rules,
                    matched_tags,
                    reason: format!(
                        "{}: {} (bot_score={}, class={})",
                        kc.chain_id, kc.name, fingerprint.bot_score, fingerprint.classification
                    ),
                    tarpit_template: "mcp_exfil_decoy".to_string(),
                    isolate_session: kc.isolate_session,
                    honey_loot_triggered: l0_out.honey_loot_hit,
                    req_rate_rpm: session_snap.rate_rpm,
                    latency_us: 0,
                    bundle_version: self.bundle_version.clone(),
                    mitre_tactic: kc.mitre_tactic,
                    mitre_technique: kc.mitre_technique,
                    owasp_llm: kc.owasp_llm,
                },
            );
        }

        // 5. L0 rate-limit fallback (if no CEL rule handled the burst).
        if session_snap.rate_rpm >= self.l0.block_rpm {
            return self.finalize_with_mode(
                started,
                defense_mode,
                metrics,
                Decision {
                    action: Action::Block,
                    stage: EngineStage::L0Fast,
                    severity_id: 4,
                    matched_rules: vec!["L0_RATE_LIMIT_BLOCK".to_string()],
                    matched_tags: l0_out.matched_tags,
                    reason: format!("Rate limit exceeded ({} rpm)", session_snap.rate_rpm),
                    tarpit_template: "login_brute_force".to_string(),
                    isolate_session: false,
                    honey_loot_triggered: l0_out.honey_loot_hit,
                    req_rate_rpm: session_snap.rate_rpm,
                    latency_us: 0,
                    bundle_version: self.bundle_version.clone(),
                    mitre_tactic: String::new(),
                    mitre_technique: String::new(),
                    owasp_llm: String::new(),
                },
            );
        }
        if session_snap.rate_rpm >= self.l0.tarpit_rpm {
            return self.finalize_with_mode(
                started,
                defense_mode,
                metrics,
                Decision {
                    action: Action::Tarpit,
                    stage: EngineStage::L0Fast,
                    severity_id: 3,
                    matched_rules: vec!["L0_RATE_LIMIT_TARPIT".to_string()],
                    matched_tags: l0_out.matched_tags,
                    reason: format!("High request velocity ({} rpm)", session_snap.rate_rpm),
                    tarpit_template: "login_brute_force".to_string(),
                    isolate_session: false,
                    honey_loot_triggered: l0_out.honey_loot_hit,
                    req_rate_rpm: session_snap.rate_rpm,
                    latency_us: 0,
                    bundle_version: self.bundle_version.clone(),
                    mitre_tactic: String::new(),
                    mitre_technique: String::new(),
                    owasp_llm: String::new(),
                },
            );
        }

        // 6. L2 Behavior & L3 Semantic micro-model escalation (gray-zone scoring).
        let l2 = l2_model.score(&BehaviorFeatures {
            rate_rpm: session_snap.rate_rpm,
            session_tool_count: session_snap.recent_tools.len(),
            session_read_secret: session_snap.read_secret,
            session_risk_score: session_snap.risk_score,
            l0_tag_count: l0_out.matched_tags.len(),
            body_len: req.body.len().max(req.mcp_args.len()),
            payload_entropy,
            unique_paths_count: session_snap.unique_paths_count,
        });
        if l2.escalate_to_l3 {
            let l3 = l3_model.analyze(&SemanticInput {
                path: &req.path,
                mcp_tool: &req.mcp_tool,
                text: if req.mcp_args.is_empty() {
                    &req.body
                } else {
                    &req.mcp_args
                },
            });
            if l3.malicious_prob >= 0.7 {
                return self.finalize_with_mode(
                    started,
                    defense_mode,
                    metrics,
                    Decision {
                        action: Action::Tarpit,
                        stage: EngineStage::L3Semantic,
                        severity_id: 4,
                        matched_rules: vec![l3.label.clone()],
                        matched_tags: l0_out.matched_tags,
                        reason: format!(
                            "L3 semantic escalation ({:.2}): {}",
                            l3.malicious_prob, l3.label
                        ),
                        tarpit_template: "mcp_prompt_injection".to_string(),
                        isolate_session: false,
                        honey_loot_triggered: false,
                        req_rate_rpm: session_snap.rate_rpm,
                        latency_us: 0,
                        bundle_version: self.bundle_version.clone(),
                        mitre_tactic: String::new(),
                        mitre_technique: String::new(),
                        owasp_llm: String::new(),
                    },
                );
            }
            let mut tags = l0_out.matched_tags.clone();
            let anomaly_flag = l2.reason.contains("scanner_sweep") || l2.reason.contains("high_entropy_exfil");
            if anomaly_flag {
                for r in l2.reason.split(',') {
                    if !tags.iter().any(|t| t == r) {
                        tags.push(r.to_string());
                    }
                }
            }
            if !tags.is_empty() {
                return self.finalize_with_mode(
                    started,
                    defense_mode,
                    metrics,
                    Decision {
                        action: Action::Warn,
                        stage: EngineStage::L2Behavior,
                        severity_id: l0_out.max_severity.max(3),
                        matched_rules: l0_out.matched_rule_ids,
                        matched_tags: tags,
                        reason: format!("L2 behavioral warning ({:.2}): {}", l2.anomaly_score, l2.reason),
                        tarpit_template: "default_http".to_string(),
                        isolate_session: false,
                        honey_loot_triggered: false,
                        req_rate_rpm: session_snap.rate_rpm,
                        latency_us: 0,
                        bundle_version: self.bundle_version.clone(),
                        mitre_tactic: String::new(),
                        mitre_technique: String::new(),
                        owasp_llm: String::new(),
                    },
                );
            }
        }

        // Default Allow.
        self.finalize(
            started,
            metrics,
            Decision {
                action: Action::Allow,
                stage: EngineStage::L0Fast,
                severity_id: 1,
                matched_rules: l0_out.matched_rule_ids,
                matched_tags: l0_out.matched_tags,
                reason: "clean".to_string(),
                tarpit_template: "default_http".to_string(),
                isolate_session: false,
                honey_loot_triggered: false,
                req_rate_rpm: session_snap.rate_rpm,
                latency_us: 0,
                bundle_version: self.bundle_version.clone(),
                mitre_tactic: String::new(),
                mitre_technique: String::new(),
                owasp_llm: String::new(),
            },
        )
    }

    fn finalize_with_mode(
        &self,
        started: Instant,
        mode: DefenseMode,
        metrics: &RuntimeMetrics,
        mut decision: Decision,
    ) -> Decision {
        if mode == DefenseMode::Monitor && matches!(decision.action, Action::Block | Action::Tarpit)
        {
            decision.reason = format!("[MONITOR] {}", decision.reason);
            decision.action = Action::Warn;
        }
        self.finalize(started, metrics, decision)
    }

    fn finalize(&self, started: Instant, metrics: &RuntimeMetrics, mut decision: Decision) -> Decision {
        let elapsed_us = started.elapsed().as_micros() as u64;
        decision.latency_us = elapsed_us;
        if decision.action != Action::Allow && decision.mitre_technique.is_empty() {
            let class = classify_threat(
                &decision.matched_rules,
                &decision.matched_tags,
                decision.honey_loot_triggered,
            );
            decision.mitre_tactic = class.mitre_tactic;
            decision.mitre_technique = class.mitre_technique;
            decision.owasp_llm = class.owasp_llm;
        }
        metrics.record_latency_us(elapsed_us);
        match decision.action {
            Action::Allow => {
                metrics.allowed_total.fetch_add(1, Ordering::Relaxed);
            }
            Action::Warn => {
                metrics.warned_total.fetch_add(1, Ordering::Relaxed);
            }
            Action::Block => {
                metrics.blocked_total.fetch_add(1, Ordering::Relaxed);
            }
            Action::Tarpit => {
                metrics.tarpitted_total.fetch_add(1, Ordering::Relaxed);
            }
        }
        decision
    }
}
