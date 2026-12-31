//! Proactive background patrol loop (benchmarked from Octop's cron/proactive runner).

use crate::memory::ThreatMemoryStore;
use crate::skills::{SkillContext, SkillRegistry};
use matesec_core::Result;
use matesec_storage::AuditStore;
use std::future::Future;
use std::time::Duration;

/// Execute one synchronous patrol cycle: hunt threats and reinforce ThreatMemory.
pub fn run_patrol_cycle(store: &AuditStore, memory: &ThreatMemoryStore) -> Result<String> {
    let reg = SkillRegistry::default_registry();
    let ctx = SkillContext {
        store,
        memory,
        bundle: None,
    };
    let report = reg.run("threat-hunt", &ctx)?;
    tracing::info!(
        skill = %report.skill_id,
        score = report.score,
        summary = %report.summary,
        "Autonomous security patrol cycle completed"
    );
    Ok(report.summary)
}

/// Spawn a graceful background patrol loop ticking every `interval_secs`.
pub async fn spawn_patrol_loop<S>(
    store: AuditStore,
    memory: ThreatMemoryStore,
    interval_secs: u64,
    shutdown: S,
) where
    S: Future<Output = ()> + Send,
{
    let secs = interval_secs.max(5);
    let mut ticker = tokio::time::interval(Duration::from_secs(secs));
    // Skip immediate tick so boot stays clean.
    ticker.tick().await;
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                tracing::info!("Autonomous patrol loop stopped");
                break;
            }
            _ = ticker.tick() => {
                if let Err(err) = run_patrol_cycle(&store, &memory) {
                    tracing::warn!(error = %err, "patrol cycle error");
                }
            }
        }
    }
}
