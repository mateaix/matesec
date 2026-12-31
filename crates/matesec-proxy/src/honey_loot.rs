//! Honey-LOOT decoy credential registry used to inject trackable fake tokens
//! into AI Tarpit responses and correlate lateral replay attacks.

use matesec_core::HoneyLootEntry;
use std::sync::atomic::{AtomicUsize, Ordering};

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
