//! Quiescent and online epoch-deferred segment collection.

mod compact;
mod scan;

use super::*;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CollectionStats {
    /// Previously allocated extents reusable after this sweep; excludes virgin capacity.
    pub free_segments: u64,
    /// Extents retained by the traced tree and payload graph.
    pub retained_segments: u64,
    pub generation: u64,
}

/// Outcome of an online epoch-deferred physical segment reclamation swap.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct OnlineReclaimStats {
    /// Closed segments newly released to the reusable free-segment bank in this swap.
    pub reclaimed_segments: u64,
    /// Physical bytes corresponding to `reclaimed_segments`.
    pub reclaimed_bytes: u64,
    /// Published root generation after the atomic bank swap (`0` if nothing was reclaimed).
    pub generation: u64,
}

impl Group {
    /// Caller must enumerate every non-tree physical reference in the current application root.
    /// The callback cannot retain a reader: every direct reader pin must drop before publication.
    pub fn collect_segments(
        &mut self,
        visit: impl FnOnce(&SnapshotReader, &mut dyn FnMut(Address, usize) -> Result<()>) -> Result<()>,
    ) -> Result<CollectionStats> {
        self.collect_segments_checked(visit, &|| Ok(()))
    }

    pub(crate) fn collect_segments_checked(
        &mut self,
        visit: impl FnOnce(&SnapshotReader, &mut dyn FnMut(Address, usize) -> Result<()>) -> Result<()>,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<CollectionStats> {
        check()?;
        self.healthy()?;
        self.clear_reader()?;
        self.no_readers()?;
        self.rollback_uncommitted()?;
        self.pages.clear();
        let epoch = self
            .generation()
            .checked_add(1)
            .ok_or_else(|| Error::ResourceExhausted("GC epoch exhausted".into()))?;
        let mut bank2 = self.mark_live_bank2(epoch, visit, check)?;
        self.clear_reader()?;
        self.no_readers()?;
        // Once cursor retirement begins, finish publication even if the mark deadline passes.
        check()?;
        self.persist_live_bank2(epoch, &mut bank2)?;
        self.retire_dead_active_cursors(epoch, &bank2)?;
        // Both recovery slots now name this graph and the old inventory. No old graph can revive.
        self.commit(self.root())?;
        self.commit(self.root())?;
        self.rebuild_free_banks(epoch, &bank2)
    }
}
