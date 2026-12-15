//! Admission and publication use the same persistent phase, even on cache hits.
use super::{
    MigrationPhase, MigrationRun, MigrationState, TableEngine, TableId, TableSchema, keys,
    specs::MIGRATION_META_SUFFIX, write_tx,
};
use contracts::table::{TableConflict, decode_persisted_table_schema};
use model::{Error, Result};
use parking_lot::{Mutex, MutexGuard};
use volume::Snapshot;

// Only competing migration drivers wait here. Ordinary traffic uses the existing
// publication barrier and the checkpoint in its own snapshot.
pub(super) fn migration_lock(engine: &TableEngine, id: TableId) -> MutexGuard<'static, ()> {
    static DRIVERS: [Mutex<()>; 256] = [const { Mutex::new(()) }; 256];
    DRIVERS[(usize::from(engine.store.id()[0])
        ^ crate::engine::registry::write_lock_shard_index(id))
        % DRIVERS.len()]
    .lock()
}

fn checkpoint(snap: &Snapshot, id: TableId) -> Result<Option<MigrationState>> {
    let key = keys::meta_key(id, MIGRATION_META_SUFFIX)?;
    if !snap.may_contain_key(&key) {
        return Ok(None);
    }
    snap.get_with(&key, MigrationState::decode_bytes)
}

pub(in crate::engine) fn check_migration(snap: &Snapshot, id: TableId, write: bool) -> Result<()> {
    if let Some(state) = checkpoint(snap, id)?
        // Decision recovery must resume a checkpoint even after schema publication,
        // when reads would succeed but every acknowledgment would still be fenced.
        && (write || state.kind == super::specs::MigrationKind::TxPendingIndex
            || matches!(
                state.phase,
                MigrationPhase::Switching | MigrationPhase::Applying
            ))
    {
        return Err(TableConflict::ItemLocked.into());
    }
    Ok(())
}

// Only a migration driver can construct a permit. Recheck it under the
// publication barrier, before either a direct commit or a bridge submission.
pub(in crate::engine) struct MigrationPermit {
    source: std::sync::Arc<TableSchema>,
    expected: Option<MigrationState>,
}

impl MigrationRun {
    pub(super) fn commit(
        &self,
        engine: &TableEngine,
        mut tx: write_tx::TableWriteTx,
    ) -> Result<write_tx::PendingSlabRelease> {
        let expected = checkpoint(
            tx.snapshot_ref().ok_or(TableConflict::SnapshotReleased)?,
            self.table_id,
        )?;
        if expected.is_some_and(|s| s.kind != self.kind) {
            return Err(Error::Conflict("migration target changed".into()));
        }
        tx.migration = Some(MigrationPermit {
            source: self.source.clone(),
            expected,
        });
        engine.commit_write_tx_locked_deferred(self.table_id, &self.ctx, tx)
    }
}

impl MigrationPermit {
    pub(in crate::engine) fn validate(
        &self,
        engine: &TableEngine,
        now: &Snapshot,
        id: TableId,
    ) -> Result<()> {
        if id != self.source.id
            || checkpoint(now, id)? != self.expected
            || now
                .get_with(
                    &keys::meta_key(id, b"schema")?,
                    decode_persisted_table_schema,
                )?
                .as_ref()
                != Some(self.source.as_ref())
        {
            return Err(Error::Conflict("migration source or phase changed".into()));
        }
        if self.expected.is_none() {
            engine.ensure_no_prepared_rows(id)?;
        }
        Ok(())
    }
}

impl TableEngine {
    pub(in crate::engine) fn validate_plan(
        &self,
        snap: &Snapshot,
        prepared: &TableSchema,
    ) -> Result<()> {
        if self.point_read_schema(snap, prepared.id)? != *prepared {
            return Err(Error::Conflict(
                "table schema changed after preparation".into(),
            ));
        }
        Ok(())
    }
}
