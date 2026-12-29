//! Transactional undo-log savepoints (`with_savepoint`) for isolated [`TableWriteTx`] batching.

use super::{StagedValue, TableWriteTx};
use model::Result;

pub(super) struct SavepointUndo {
    entries: Vec<(Vec<u8>, Option<StagedValue>)>,
    estimated_bytes: usize,
    tx_ops: usize,
    hybrid_extent_added: u64,
    hybrid_extent_removed: u64,
    touched_vec_deltas_len: usize,
    payload_deltas_len: usize,
    multivec_deltas_len: usize,
    pending_slab_commits_len: usize,
    bound_len: usize,
    pending_slab_releases_len: usize,
    row_releases_len: usize,
}

impl SavepointUndo {
    fn capture(tx: &TableWriteTx) -> Self {
        Self {
            entries: Vec::new(),
            estimated_bytes: tx.estimated_bytes,
            tx_ops: tx.tx_ops,
            hybrid_extent_added: tx.hybrid_extent_added,
            hybrid_extent_removed: tx.hybrid_extent_removed,
            touched_vec_deltas_len: tx.touched_vec_deltas.len(),
            payload_deltas_len: tx.payload_deltas.len(),
            multivec_deltas_len: tx.multivec_deltas.len(),
            pending_slab_commits_len: tx.staged_extents.len(),
            bound_len: tx.bound_releases.len(),
            pending_slab_releases_len: tx.pending_slab_releases.len(),
            row_releases_len: tx.row_releases.len(),
        }
    }

    pub(super) fn record(&mut self, key: Vec<u8>, prev: Option<StagedValue>) {
        self.entries.push((key, prev));
    }
}

struct SavepointGuard<'a> {
    tx: &'a mut TableWriteTx,
    committed: bool,
}

impl<'a> SavepointGuard<'a> {
    fn enter(tx: &'a mut TableWriteTx) -> Self {
        let undo = SavepointUndo::capture(tx);
        tx.savepoints.push(undo);
        Self {
            tx,
            committed: false,
        }
    }

    fn commit(&mut self) {
        self.committed = true;
    }
}

impl Drop for SavepointGuard<'_> {
    fn drop(&mut self) {
        let Some(sp) = self.tx.savepoints.pop() else {
            return;
        };
        if self.committed {
            if let Some(parent) = self.tx.savepoints.last_mut() {
                parent.entries.extend(sp.entries);
            }
            return;
        }
        for (key, prev) in sp.entries.into_iter().rev() {
            match prev {
                Some(val) => {
                    self.tx.staged.insert(key, val);
                }
                None => {
                    self.tx.staged.remove(&key);
                }
            }
        }
        self.tx.row_releases.truncate(sp.row_releases_len);
        self.tx.bound_releases.truncate(sp.bound_len);
        self.tx.estimated_bytes = sp.estimated_bytes;
        self.tx.tx_ops = sp.tx_ops;
        self.tx.hybrid_extent_added = sp.hybrid_extent_added;
        self.tx.hybrid_extent_removed = sp.hybrid_extent_removed;
        self.tx
            .touched_vec_deltas
            .truncate(sp.touched_vec_deltas_len);
        self.tx.payload_deltas.truncate(sp.payload_deltas_len);
        self.tx.multivec_deltas.truncate(sp.multivec_deltas_len);
        self.tx
            .staged_extents
            .truncate_and_release(sp.pending_slab_commits_len);
        self.tx
            .pending_slab_releases
            .truncate(sp.pending_slab_releases_len);
    }
}

impl TableWriteTx {
    /// Executes `f` inside a transactional savepoint over `self`.
    ///
    /// On `Ok(v)`, staged mutations and accumulator deltas are retained (or folded into an
    /// enclosing savepoint). On `Err(e)` or panic unwind, `self.staged` and every accumulator
    /// field are restored to their exact pre-call state with zero contamination of sibling ops.
    pub(crate) fn with_savepoint<T>(
        &mut self,
        f: impl FnOnce(&mut TableWriteTx) -> Result<T>,
    ) -> Result<T> {
        let mut guard = SavepointGuard::enter(self);
        let res = f(guard.tx);
        if res.is_ok() {
            guard.commit();
        }
        res
    }
}
