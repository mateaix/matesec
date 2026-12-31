//! L1 CEL policy engine (`cel-interpreter`).
//!
//! Compiles and evaluates the exact 14-variable flat schema shared with Go `cel-go`:
//! `req_method`, `req_path`, `req_source_ip`, `req_session_id`, `req_body`,
//! `req_rate_rpm`, `mcp_method`, `mcp_tool`, `mcp_args`, `session_tools`,
//! `session_read_secret`, `session_risk_score`, `l0_matched_tags`, `honey_loot_hit`.

use cel_interpreter::{Context, Program, Value};
use matesec_core::{CelPolicyRule, MateSecError, Result};
use std::sync::Arc;

struct CompiledRule {
    meta: CelPolicyRule,
    program: Program,
}

/// Match result returned by the highest-priority CEL policy evaluating to `true`.
#[derive(Debug, Clone)]
pub struct L1Match {
    pub rule_id: String,
    pub rule_name: String,
    pub action: String,
    pub isolate_session: bool,
    pub tarpit_template: String,
    pub severity: i32,
    pub description: String,
}

/// Immutable compiled CEL rule list stored inside `ArcSwap`.
pub struct L1PolicyEngine {
    rules: Vec<CompiledRule>,
}

/// Input variables passed to CEL evaluation.
pub struct CelInput<'a> {
    pub req_method: &'a str,
    pub req_path: &'a str,
    pub req_source_ip: &'a str,
    pub req_session_id: &'a str,
    pub req_body: &'a str,
    pub req_rate_rpm: u64,
    pub mcp_method: &'a str,
    pub mcp_tool: &'a str,
    pub mcp_args: &'a str,
    pub session_tools: &'a [String],
    pub session_read_secret: bool,
    pub session_risk_score: i64,
    pub l0_matched_tags: &'a [String],
    pub honey_loot_hit: bool,
}

impl L1PolicyEngine {
    /// Compile all policies sorted by ascending priority. Fails atomically on syntax error
    /// so hot reload never swaps in a broken rule set.
    pub fn compile(policies: &[CelPolicyRule]) -> Result<Self> {
        let mut sorted = policies.to_vec();
        sorted.sort_by_key(|p| p.priority);

        let mut compiled = Vec::with_capacity(sorted.len());
        for rule in sorted {
            let expr = rule.expr.clone();
            // Guard against upstream antlr4rust parser panics on malformed CEL inputs
            // so hot-reload can never crash the live daemon.
            let compile_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                Program::compile(&expr)
            }));
            let program = match compile_res {
                Ok(Ok(p)) => p,
                Ok(Err(e)) => {
                    return Err(MateSecError::CelCompile {
                        rule_id: rule.id.clone(),
                        message: e.to_string(),
                    });
                }
                Err(_) => {
                    return Err(MateSecError::CelCompile {
                        rule_id: rule.id.clone(),
                        message: "CEL parser panicked on malformed expression".to_string(),
                    });
                }
            };
            compiled.push(CompiledRule {
                meta: rule,
                program,
            });
        }
        Ok(Self { rules: compiled })
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Evaluate all compiled CEL policies in priority order and return the first match.
    pub fn evaluate(&self, input: &CelInput<'_>) -> Option<L1Match> {
        if self.rules.is_empty() {
            return None;
        }

        let mut ctx = Context::default();
        let _ = ctx.add_variable("req_method", input.req_method.to_string());
        let _ = ctx.add_variable("req_path", input.req_path.to_string());
        let _ = ctx.add_variable("req_source_ip", input.req_source_ip.to_string());
        let _ = ctx.add_variable("req_session_id", input.req_session_id.to_string());
        let _ = ctx.add_variable("req_body", input.req_body.to_string());
        let _ = ctx.add_variable("req_rate_rpm", input.req_rate_rpm as i64);
        let _ = ctx.add_variable("mcp_method", input.mcp_method.to_string());
        let _ = ctx.add_variable("mcp_tool", input.mcp_tool.to_string());
        let _ = ctx.add_variable("mcp_args", input.mcp_args.to_string());

        let tools_val: Vec<Value> = input
            .session_tools
            .iter()
            .map(|s| Value::String(Arc::new(s.clone())))
            .collect();
        let _ = ctx.add_variable("session_tools", Value::List(Arc::new(tools_val)));
        let _ = ctx.add_variable("session_read_secret", input.session_read_secret);
        let _ = ctx.add_variable("session_risk_score", input.session_risk_score);

        let tags_val: Vec<Value> = input
            .l0_matched_tags
            .iter()
            .map(|s| Value::String(Arc::new(s.clone())))
            .collect();
        let _ = ctx.add_variable("l0_matched_tags", Value::List(Arc::new(tags_val)));
        let _ = ctx.add_variable("honey_loot_hit", input.honey_loot_hit);

        for rule in &self.rules {
            match rule.program.execute(&ctx) {
                Ok(Value::Bool(true)) => {
                    return Some(L1Match {
                        rule_id: rule.meta.id.clone(),
                        rule_name: rule.meta.name.clone(),
                        action: rule.meta.action.clone(),
                        isolate_session: rule.meta.isolate_session,
                        tarpit_template: rule.meta.tarpit_template.clone(),
                        severity: rule.meta.severity,
                        description: rule.meta.description.clone(),
                    });
                }
                Ok(_) => continue,
                Err(err) => {
                    tracing::warn!(rule_id = %rule.meta.id, error = %err, "CEL evaluation error; skipping rule");
                }
            }
        }
        None
    }
}
