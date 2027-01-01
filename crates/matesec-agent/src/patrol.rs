//! Proactive background patrol loop (benchmarked from Octop's cron/proactive runner).

use crate::memory::ThreatMemoryStore;
use crate::skills::{SkillContext, SkillRegistry};
use crate::watchdog::AgentWatchdog;
use matesec_core::Result;
use matesec_storage::AuditStore;
use std::future::Future;
use std::sync::Arc;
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
    // Keep SQLite WAL bounded for 24x7 unattended deployments (retain 50k events / 7 days).
    let seven_days_ms = 7 * 24 * 3600 * 1000_i64;
    if let Ok(pruned) = store.compact_and_prune(50_000, seven_days_ms) {
        if pruned > 0 {
            tracing::info!(pruned, "Pruned expired audit rows and truncated WAL");
        }
    }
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
    let watchdog = Arc::new(AgentWatchdog::default());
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
                match run_patrol_cycle(&store, &memory) {
                    Ok(_) => {
                        watchdog.record_success();
                        if let Ok(stats) = store.storage_stats() {
                            watchdog.set_storage_pressure(stats.db_bytes + stats.wal_bytes > 256 * 1024 * 1024);
                        }
                    }
                    Err(err) => {
                        let backoff_ms = watchdog.record_failure();
                        tracing::warn!(error = %err, backoff_ms, "patrol cycle error");
                        tokio::time::sleep(Duration::from_millis(backoff_ms.min(secs * 1000))).await;
                    }
                }
            }
        }
    }
}
