//! Statement-level rollback checkpoints and named `SAVEPOINT` frames for [`TxState`].

use super::{ReservationMode, RollbackUndo, TxState, UniqueReservationKey};
use crate::storage::tuple::toast::Pending;
use contracts::rdb::{RdbError, RdbOutboxMessage, RdbResult};
use std::collections::BTreeMap;

// Drop detached preparations only after the manager releases its map lock.
type RollbackCleanup = (RollbackUndo, Vec<Pending>);

#[derive(Clone, Debug)]
struct StagedCheckpoint {
    writes: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    allocated_toast_len: usize,
    pending_len: usize,
    staged_vector_ops_len: usize,
    unique_reservations: BTreeMap<UniqueReservationKey, ReservationMode>,
    staged_schema_versions: BTreeMap<(u32, u32), u64>,
}

/// Snapshot of a transaction's staged state for `SAVEPOINT <name>` / `ROLLBACK TO SAVEPOINT`.
#[derive(Clone, Debug)]
pub(super) struct SavepointFrame {
    name: String,
    read_only: bool,
    effective_settings: BTreeMap<String, Vec<String>>,
    pending_session_settings: BTreeMap<String, Vec<String>>,
    outbox: Vec<RdbOutboxMessage>,
    row_lock_changes_len: usize,
    staged: StagedCheckpoint,
}

/// Internal statement-level atomicity checkpoint so a mid-statement constraint violation inside
/// an explicit `BEGIN ... COMMIT` transaction never leaves partial KV writes, TOAST extents,
/// outbox entries, staged `pgvector` mutations, or leaked unique-key reservations behind.
#[derive(Clone, Debug)]
pub struct StatementCheckpoint {
    outbox_len: usize,
    staged: StagedCheckpoint,
}

impl TxState {
    fn capture_staged(&self) -> StagedCheckpoint {
        StagedCheckpoint {
            writes: self.writes.clone(),
            allocated_toast_len: self.allocated_toast.len(),
            pending_len: self.pending.len(),
            staged_vector_ops_len: self.staged_vector_ops.len(),
            unique_reservations: self.unique_reservations.clone(),
            staged_schema_versions: self.staged_schema_versions.clone(),
        }
    }

    fn restore_staged(&mut self, cp: StagedCheckpoint, locks: Option<usize>) -> RollbackCleanup {
        self.allocated_toast
            .truncate_and_release(cp.allocated_toast_len);
        let detached = self.pending.split_off(cp.pending_len);
        self.writes = cp.writes;
        self.staged_vector_ops.truncate(cp.staged_vector_ops_len);
        let (mut released_reservations, mut downgraded_reservations) = (Vec::new(), Vec::new());
        for (k, mode) in std::mem::replace(&mut self.unique_reservations, cp.unique_reservations) {
            match self.unique_reservations.get(&k) {
                None => released_reservations.push(k),
                Some(&ReservationMode::Shared) if mode == ReservationMode::Exclusive => {
                    downgraded_reservations.push(k);
                }
                _ => {}
            }
        }
        self.staged_schema_versions = cp.staged_schema_versions;
        (
            RollbackUndo {
                released_reservations,
                downgraded_reservations,
                row_lock_undos: locks.map_or_else(Vec::new, |n| self.row_lock_changes.split_off(n)),
            },
            detached,
        )
    }

    /// Capture a statement-level rollback checkpoint before executing a DML statement.
    pub fn checkpoint_statement(&self) -> StatementCheckpoint {
        StatementCheckpoint {
            outbox_len: self.outbox.len(),
            staged: self.capture_staged(),
        }
    }

    /// Restore a statement-level checkpoint on mid-statement error, immediately releasing
    /// any TOAST extents allocated by the failed statement, discarding its staged vector ops,
    /// and returning reservation changes and detached preparations for cleanup.
    pub(in crate::mvcc) fn restore_statement(
        &mut self,
        cp: StatementCheckpoint,
    ) -> RollbackCleanup {
        let cleanup = self.restore_staged(cp.staged, None);
        self.outbox.truncate(cp.outbox_len);
        cleanup
    }

    pub fn create_savepoint(&mut self, name: &str) {
        self.savepoints.push(SavepointFrame {
            name: name.to_owned(),
            read_only: self.read_only,
            effective_settings: self.effective_settings.clone(),
            pending_session_settings: self.pending_session_settings.clone(),
            outbox: self.outbox.clone(),
            row_lock_changes_len: self.row_lock_changes.len(),
            staged: self.capture_staged(),
        });
    }

    fn savepoint_index(&self, name: &str) -> RdbResult<usize> {
        self.savepoints
            .iter()
            .rposition(|sp| sp.name == name)
            .ok_or_else(|| {
                RdbError::undefined_object(format!("savepoint \"{name}\" does not exist"))
            })
    }

    pub fn release_savepoint(&mut self, name: &str) -> RdbResult<()> {
        let pos = self.savepoint_index(name)?;
        self.savepoints.truncate(pos);
        Ok(())
    }

    /// Roll back to `name`, truncating and immediately releasing any TOAST extents allocated
    /// after that savepoint via [`contracts::slab::StagedExtents::truncate_and_release`],
    /// discarding staged `pgvector` mutations, and returning reservation changes and detached
    /// preparations.
    pub(in crate::mvcc) fn rollback_to_savepoint(
        &mut self,
        name: &str,
    ) -> RdbResult<RollbackCleanup> {
        let pos = self.savepoint_index(name)?;
        let frame = self.savepoints[pos].clone();
        let cleanup = self.restore_staged(frame.staged, Some(frame.row_lock_changes_len));
        self.read_only = frame.read_only;
        self.effective_settings = frame.effective_settings;
        self.pending_session_settings = frame.pending_session_settings;
        self.outbox = frame.outbox;
        self.savepoints.truncate(pos + 1);
        Ok(cleanup)
    }
}
