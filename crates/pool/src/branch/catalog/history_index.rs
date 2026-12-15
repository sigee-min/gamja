#![forbid(unsafe_code)]
//! Main-trunk change scans.

use super::BranchStore;
use branch::{ChangePage, ChangeScanStats};
use model::Result;

impl BranchStore {
    /// Enumerate main-trunk keys changed strictly after `base_generation` via `\x82branch_hgen/`.
    ///
    /// Fails closed with retryable [`branch::BranchHistoryIndexPending`] until the format marker
    /// is committed.
    pub fn changed_since(
        &self,
        key_prefix: Option<&[u8]>,
        base_generation: u64,
        cursor: Option<&[u8]>,
        limit: usize,
    ) -> Result<ChangePage> {
        let snap = self.store.snapshot()?;
        branch::changed_since(&snap, key_prefix, base_generation, cursor, limit)
    }

    /// Identical to [`Self::changed_since`], also returning seek and index-key read counters.
    pub fn changed_since_counted(
        &self,
        key_prefix: Option<&[u8]>,
        base_generation: u64,
        cursor: Option<&[u8]>,
        limit: usize,
    ) -> Result<(ChangePage, ChangeScanStats)> {
        let snap = self.store.snapshot()?;
        branch::changed_since_counted(&snap, key_prefix, base_generation, cursor, limit)
    }
}
