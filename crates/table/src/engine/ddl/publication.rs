//! Durable conflict reservations live outside the table prefix so paged drops
//! can remove the last reference in the same batch as the descriptor.
use super::*;
use contracts::table::{
    ddl_publication::{Change, DirectDdlStore, ImagePage, Plan},
    decision::{DecisionId, MAX_DECISION_PAGE, Outcome},
};
use volume::Snapshot;
use write_tx::TableWriteTx;

fn key(tag: &[u8], suffix: &[u8]) -> Result<Vec<u8>> {
    keys::global_meta_key(&[tag, suffix].concat())
}
const PENDING: &[u8] = b"ddl/pending/";
fn pending(id: DecisionId) -> Result<Vec<u8>> {
    key(PENDING, &id.key())
}
fn done(id: DecisionId) -> Result<Vec<u8>> {
    key(b"ddl/done/", &id.key())
}
pub(super) fn id_key(id: TableId) -> Result<Vec<u8>> {
    key(b"ddl/id/", &id.get().to_be_bytes())
}
fn name_key(name: &str) -> Result<Vec<u8>> {
    key(b"ddl/name/", name.as_bytes())
}
fn blocked() -> Error {
    Error::OutcomeUnknown("table publication unresolved".into())
}
fn free(snap: &Snapshot, key: &[u8]) -> Result<()> {
    if snap.may_contain_key(key) && snap.get_with(key, |_| Ok(()))?.is_some() {
        return Err(blocked());
    }
    Ok(())
}
pub(super) fn check_id(snap: &Snapshot, id: TableId) -> Result<()> {
    free(snap, &id_key(id)?)
}
pub(in crate::engine) fn check_name(snap: &Snapshot, name: &str) -> Result<()> {
    free(snap, &name_key(name)?)
}
pub(in crate::engine) fn check_list(snap: &Snapshot) -> Result<()> {
    if !snap
        .scan_prefix(&keys::global_meta_key(PENDING)?, None, 1)?
        .entries
        .is_empty()
    {
        return Err(blocked());
    }
    Ok(())
}

// Called under the cross-handle publication barrier. Check names too because
// two independent allocators may race for the same name with different ids.
pub(super) fn validate_catalog_write(
    engine: &TableEngine,
    ctx: &WriteContext,
    tx: &TableWriteTx,
    before: &Snapshot,
) -> Result<bool> {
    if !matches!(
        ctx.kind,
        WriteOpKind::CreateTable
            | WriteOpKind::UpdateTableSchema
            | WriteOpKind::UpdateTableBinding
            | WriteOpKind::SplitImport
    ) {
        return Ok(false);
    }
    let now = engine.store.snapshot()?;
    let id = id_key(ctx.table_id)?;
    // A partition may project under the fence, retaining its exact id
    // reservation until the directory is atomically activated in Raft.
    let settling = tx
        .staged_table_ops()
        .any(|(k, put)| k == id && (!put || before.may_contain_key(&id)))
        && before.get(&id)?.is_some();
    let names = keys::global_meta_key(b"table_names/")?;
    let ddl = keys::global_meta_key(b"ddl/")?;
    let reserved_names = keys::global_meta_key(b"ddl/name/")?;
    let reserved_attempts = keys::global_meta_key(PENDING)?;
    let closed_attempts = keys::global_meta_key(b"ddl/done/")?;
    let watermark = table_id_watermark_key()?;
    for (k, _) in tx.staged_table_ops() {
        if let Some(name) = k.strip_prefix(names.as_slice()) {
            if !settling {
                free(&now, &key(b"ddl/name/", name)?)?;
            }
            lifecycle::unchanged(before, &now, k)?;
        }
        if let Some(attempt) = k.strip_prefix(reserved_attempts.as_slice()) {
            lifecycle::unchanged(before, &now, &key(b"ddl/done/", attempt)?)?;
        }
        if let Some(attempt) = k.strip_prefix(closed_attempts.as_slice()) {
            lifecycle::unchanged(before, &now, &key(PENDING, attempt)?)?;
        }
        if let Some(name) = k.strip_prefix(reserved_names.as_slice()) {
            lifecycle::unchanged(before, &now, &key(b"table_names/", name)?)?;
        }
        if k.starts_with(&ddl) || k == watermark {
            lifecycle::unchanged(before, &now, k)?;
        }
    }
    Ok(settling)
}

pub(super) struct Attempt {
    decision: DecisionId,
    hash: [u8; 32],
}
impl Attempt {
    fn new(decision: DecisionId, image: &[u8]) -> Self {
        Self {
            decision,
            hash: model::ChunkId::from_bytes(image).0,
        }
    }
    fn proof(&self, outcome: Outcome) -> Vec<u8> {
        let mut proof = vec![u8::from(outcome == Outcome::Commit)];
        proof.extend_from_slice(&self.hash);
        proof
    }
    pub(super) fn verify(&self, snap: &Snapshot, s: &TableSchema) -> Result<()> {
        if snap.get_with(&pending(self.decision)?, |raw| {
            Ok(model::ChunkId::from_bytes(raw).0)
        })? != Some(self.hash)
            || snap.get(&id_key(s.id)?)?.as_deref() != Some(&self.hash)
            || snap.get(&name_key(&s.name)?)?.as_deref() != Some(&self.hash)
        {
            return Err(Error::conflict("table publication attempt mismatch"));
        }
        Ok(())
    }
    pub(super) fn release(
        &self,
        tx: &mut TableWriteTx,
        s: &TableSchema,
        outcome: Outcome,
    ) -> Result<()> {
        tx.delete(&id_key(s.id)?)?;
        tx.delete(&name_key(&s.name)?)?;
        tx.delete(&pending(self.decision)?)?;
        tx.put(&done(self.decision)?, &self.proof(outcome))
    }
}

impl TableEngine {
    fn project_ddl(&self, tx: &mut TableWriteTx, plan: &Plan) -> Result<()> {
        let s = &plan.schema;
        match plan.change {
            Change::Create | Change::CreateIndex(_) => {
                let generation = match &plan.change {
                    Change::CreateIndex(generation) => Some(generation),
                    _ => None,
                };
                self.stage_create(tx, s, generation, true, &|| plan.transition_ms)?;
                tx.put(
                    &keys::meta_key(s.id, b"split_state")?,
                    &codec::SplitFenceState::default().encode()?,
                )
            }
            Change::Stream(_) => {
                let next = plan.target()?.ok_or(Error::NotFound)?;
                self.stage_revision(tx, s, &next, plan.transition_ms)
            }
            Change::Delete | Change::RetainIndex => Ok(()),
        }
    }
    fn ddl_transaction(
        &self,
        s: &TableSchema,
        write: impl FnOnce(&mut TableWriteTx) -> Result<()>,
    ) -> Result<()> {
        let ctx = WriteContext {
            table_id: s.id,
            kind: WriteOpKind::UpdateTableSchema,
        };
        self.bridge.before_write(&ctx)?;
        let (pending, generation) = {
            let _ddl = self.schema_catalog.lock_ddl();
            let _write = self.lock_write_shard(s.id);
            self.schema_catalog.begin_delete(s.id);
            let (_, pending) = self.run_write_tx_locked_deferred(s.id, &ctx, write)?;
            let generation = self.store.generation()?;
            self.schema_catalog.finish_delete(s.id, generation);
            (pending, generation)
        };
        pending.flush();
        self.bridge.after_commit(&ctx, generation)
    }
}

impl TableEngine {
    /// The caller owns allocation across shards. The local watermark can lag
    /// the global allocator when successive ids map to different shards.
    fn reserve_ddl(
        &self,
        plan: &Plan,
        decision: DecisionId,
        image: &[u8],
        controller: bool,
    ) -> Result<()> {
        plan.target()?;
        let s = &plan.schema;
        let a = Attempt::new(decision, image);
        self.ddl_transaction(s, |tx| {
            let snap = tx.snapshot_ref().ok_or(TableConflict::SnapshotReleased)?;
            if snap.get(&done(decision)?)?.is_some() {
                return Err(Error::conflict("table attempt already closed"));
            }
            if snap.get(&pending(decision)?)?.is_some() {
                return a.verify(snap, s);
            }
            lifecycle::check_visible(snap, s.id)?;
            check_name(snap, &s.name)?;
            self.ensure_no_prepared_rows(s.id)?;
            let name = snap.get(&global_table_name_key(&s.name)?)?;
            let current = snap.get_with(
                &keys::meta_key(s.id, b"schema")?,
                decode_persisted_table_schema,
            )?;
            if plan.change.creates() {
                let watermark = snap
                    .get_with(&table_id_watermark_key()?, decode_table_id_watermark)?
                    .unwrap_or(0);
                if current.is_some()
                    || name.is_some()
                    || (!controller
                        && s.id.get() < watermark.max(contracts::table::USER_TABLE_ID_BASE))
                {
                    return Err(Error::conflict("table allocation changed"));
                }
                tx.put(
                    &table_id_watermark_key()?,
                    &TableIdCatalog::advance_watermark(watermark, s.id).to_be_bytes(),
                )?;
            } else if current.as_ref() != Some(s)
                || name.as_deref() != Some(&s.id.get().to_be_bytes())
            {
                return Err(Error::conflict("table descriptor changed"));
            }
            // Exercise stream bounds and encoding before returning a durable vote.
            let mut probe =
                TableWriteTx::new(self.store.snapshot()?, self.cold_runtime.slab_port_cloned());
            self.project_ddl(&mut probe, plan)?;
            tx.put(&pending(decision)?, image)?;
            tx.put(&id_key(s.id)?, &a.hash)?;
            tx.put(&name_key(&s.name)?, &a.hash)
        })
    }

    pub fn stage_partition_ddl(
        &self,
        plan: &Plan,
        decision: DecisionId,
        image: &[u8],
    ) -> Result<()> {
        self.reserve_ddl(plan, decision, image, true)
    }

    /// Materialize on every primary while keeping cached routes fenced.
    /// Deletes are terminal locally, since the id can never be reused.
    pub fn install_partition_ddl(
        &self,
        plan: &Plan,
        decision: DecisionId,
        image: &[u8],
    ) -> Result<()> {
        if plan.change == Change::Delete {
            return self.settle_ddl(plan, decision, image, Outcome::Commit);
        }
        let a = Attempt::new(decision, image);
        let s = &plan.schema;
        self.ddl_transaction(s, |tx| {
            let snap = tx.snapshot_ref().ok_or(TableConflict::SnapshotReleased)?;
            if snap.get(&done(decision)?)?.as_deref() == Some(a.proof(Outcome::Commit).as_slice()) {
                return Ok(());
            }
            a.verify(snap, s)?;
            let current = snap.get_with(
                &keys::meta_key(s.id, b"schema")?,
                decode_persisted_table_schema,
            )?;
            if current != plan.target()? {
                self.project_ddl(tx, plan)?;
            }
            tx.put(&id_key(s.id)?, &a.hash)
        })
    }

    pub fn release_partition_ddl(
        &self,
        plan: &Plan,
        decision: DecisionId,
        image: &[u8],
        outcome: Outcome,
    ) -> Result<()> {
        if outcome == Outcome::Abort || plan.change == Change::Delete {
            return self.settle_ddl(plan, decision, image, outcome);
        }
        let a = Attempt::new(decision, image);
        let s = &plan.schema;
        self.ddl_transaction(s, |tx| {
            let snap = tx.snapshot_ref().ok_or(TableConflict::SnapshotReleased)?;
            if snap.get(&done(decision)?)?.as_deref() == Some(a.proof(outcome).as_slice()) {
                return Ok(());
            }
            a.verify(snap, s)?;
            if snap.get_with(
                &keys::meta_key(s.id, b"schema")?,
                decode_persisted_table_schema,
            )? != plan.target()?
            {
                return Err(Error::conflict("partition not installed"));
            }
            a.release(tx, s, outcome)
        })?;
        if plan.change.creates() {
            self.initialize_created_indexes(s);
        }
        Ok(())
    }
}

impl DirectDdlStore for TableEngine {
    fn stage_ddl(&self, plan: &Plan, decision: DecisionId, image: &[u8]) -> Result<()> {
        self.reserve_ddl(plan, decision, image, false)
    }

    fn settle_ddl(
        &self,
        plan: &Plan,
        decision: DecisionId,
        image: &[u8],
        outcome: Outcome,
    ) -> Result<()> {
        let s = &plan.schema;
        let a = Attempt::new(decision, image);
        let terminal = done(decision)?;
        let proof = a.proof(outcome);
        if let Some(old) = self.store.snapshot()?.get(&terminal)? {
            return if *old == *proof {
                Ok(())
            } else {
                Err(Error::conflict("table attempt changed"))
            };
        }
        if outcome == Outcome::Commit && plan.change == Change::Delete {
            return self.delete_table_in_scope(s.id, DeleteScope::Publication(a));
        }
        self.ddl_transaction(s, |tx| {
            if let Some(old) = tx.get(&terminal)? {
                return if old == proof {
                    Ok(())
                } else {
                    Err(Error::conflict("table attempt changed"))
                };
            }
            if outcome == Outcome::Abort && tx.get(&pending(decision)?)?.is_none() {
                return tx.put(&terminal, &proof);
            }
            a.verify(tx.snapshot_ref().ok_or(TableConflict::SnapshotReleased)?, s)?;
            if outcome == Outcome::Commit {
                self.project_ddl(tx, plan)?;
            }
            a.release(tx, s, outcome)
        })?;
        if outcome == Outcome::Commit && plan.change.creates() {
            self.initialize_created_indexes(s)
        }
        Ok(())
    }
    fn ddl_image(&self, id: DecisionId) -> Result<Option<Vec<u8>>> {
        self.store
            .snapshot()?
            .get_with(&pending(id)?, |b| Ok(b.to_vec()))
    }
    fn released_ddl(&self, id: DecisionId) -> Result<bool> {
        Ok(self.store.snapshot()?.get(&done(id)?)?.is_some())
    }
    fn pending_ddl(&self, after: Option<&[u8]>, limit: usize) -> Result<ImagePage> {
        if !(1..=MAX_DECISION_PAGE).contains(&limit) {
            return Err(Error::conflict("invalid DDL page bound"));
        }
        let page =
            self.store
                .snapshot()?
                .scan_prefix(&keys::global_meta_key(PENDING)?, after, limit)?;
        Ok(ImagePage {
            images: page.entries.iter().map(|(_, v)| v.clone()).collect(),
            next: page.next_cursor.clone(),
        })
    }
}
