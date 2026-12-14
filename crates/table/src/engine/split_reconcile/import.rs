use super::*;
use crate::engine::{
    codec::{ImportProgress, SplitImport},
    write_tx::TableWriteTx,
};

fn conflict() -> Error {
    Error::Conflict("stale or conflicting split snapshot page".into())
}

pub(super) fn receipt_prefix(id: TableId) -> Result<Vec<u8>> {
    keys::meta_key(id, b"split_page/")
}

#[derive(PartialEq, Eq)]
pub(in crate::engine) enum Phase {
    Inspect,
    Bind,
    Write,
    Finish,
}

#[derive(Debug, PartialEq, Eq)]
pub(in crate::engine) enum Transition {
    Replay,
    Resume,
    Claim,
}

impl SplitReconcileWindow<'_> {
    fn receipt_key(&self, op: u64) -> Result<Vec<u8>> {
        let mut key = receipt_prefix(self.page.schema.id)?;
        key.extend_from_slice(&op.to_be_bytes());
        key.extend_from_slice(&self.page.source_owner.to_be_bytes());
        key.extend_from_slice(
            blake3::hash(self.page.after_row_key.as_deref().unwrap_or_default()).as_bytes(),
        );
        Ok(key)
    }

    pub(in crate::engine) fn target_schema(
        &self,
        tx: &TableWriteTx,
    ) -> Result<Option<contracts::table::TableSchema>> {
        use crate::engine::{ddl::lifecycle::check_visible, projection::load_schema_tx};
        use contracts::table::TableConflict;
        let schema = &self.page.schema;
        if schema.incarnation == 0 {
            return Err(TableConflict::ImportSchemaMismatch.into());
        }
        check_visible(
            tx.snapshot_ref().ok_or(TableConflict::SnapshotReleased)?,
            schema.id,
        )?;
        match load_schema_tx(tx, schema.id) {
            Ok(current) => {
                current.validate_schema_revision(schema)?;
                Ok(Some(current))
            }
            Err(Error::NotFound) => Ok(None),
            Err(err) => Err(err),
        }
    }

    // Never carry authority across transactions. In particular, a writer
    // cannot use a historical receipt or claim the next cursor.
    pub(in crate::engine) fn transition(
        &self,
        tx: &mut TableWriteTx,
        phase: Phase,
    ) -> Result<Transition> {
        use Transition::*;
        let page = self.page;
        let id = page.schema.id;
        let key = keys::meta_key(id, b"split_state")?;
        let stored = tx.with_value(&key, SplitFenceState::decode)?;
        let missing = stored.is_none();
        let mut fence = stored.unwrap_or_default();
        let writing = matches!(phase, Phase::Write | Phase::Finish);
        if writing && crate::engine::projection::load_schema_tx(tx, id)? != page.schema {
            return Err(conflict());
        }
        let Some(op) = self.op else {
            if fence.owner_token != 0 {
                return Err(conflict());
            }
            if phase == Phase::Bind && (missing || fence.epoch < page.epoch) {
                if fence.epoch < page.epoch {
                    fence.epoch = page.epoch;
                    fence.start_pk.clone_from(&page.start_pk);
                    fence.end_pk.clone_from(&page.end_pk);
                }
                tx.put(&key, &fence.encode()?)?;
            }
            return Ok(Resume);
        };
        let op = op.get();
        let decision = self.routed(tx, op, &fence, writing)?;
        if phase == Phase::Bind && decision == Claim {
            if op != fence.owner_token {
                fence.retired_op_watermark = fence.retired_op_watermark.max(fence.owner_token);
            }
            fence.role = SplitSealRole::TargetComplete;
            fence.source_end_pk = None;
            fence.owner_token = op;
            fence.start_pk.clone_from(&page.start_pk);
            fence.end_pk.clone_from(&page.end_pk);
            fence.import = Some(SplitImport {
                source_owner: page.source_owner,
                source_epoch: page.epoch,
                digest: page.digest,
                progress: ImportProgress::Applying,
            });
        } else if phase == Phase::Finish {
            let current = fence.import.as_mut().ok_or_else(conflict)?;
            current.progress = if page.is_final_page {
                ImportProgress::Finished
            } else {
                let last = self.live_row_keys.last().ok_or_else(conflict)?;
                tx.put(&self.receipt_key(op)?, &current.digest)?;
                ImportProgress::Next(*blake3::hash(last).as_bytes())
            };
        }
        if matches!(phase, Phase::Bind | Phase::Finish) && decision != Replay {
            tx.put(&key, &fence.encode()?)?;
        }
        Ok(decision)
    }

    fn routed(
        &self,
        tx: &TableWriteTx,
        op: u64,
        fence: &SplitFenceState,
        writing: bool,
    ) -> Result<Transition> {
        use Transition::*;
        let page = self.page;
        if op <= fence.retired_op_watermark || op < fence.owner_token {
            return Err(if writing {
                conflict()
            } else {
                split_fence_token_mismatch_error(
                    op,
                    fence.owner_token.max(fence.retired_op_watermark),
                )
            });
        }
        if page.epoch == 0 || (page.source_owner != 0 && page.source_owner != op) {
            return Err(conflict());
        }
        let mut expected = None;
        if fence.owner_token == op {
            if fence.role != SplitSealRole::TargetComplete
                || fence.start_pk != page.start_pk
                || fence.end_pk != page.end_pk
            {
                return Err(conflict());
            }
            let current = fence.import.as_ref().ok_or_else(conflict)?;
            if current.source_owner == page.source_owner {
                if current.source_epoch != page.epoch {
                    return Err(conflict());
                }
                if current.digest == page.digest {
                    return match current.progress {
                        ImportProgress::Applying => Ok(Resume),
                        _ if writing => Err(conflict()),
                        _ => Ok(Replay),
                    };
                }
                if writing {
                    return Err(conflict());
                }
                if let Some(previous) = tx.get(&self.receipt_key(op)?)? {
                    return if previous.as_slice() == page.digest {
                        Ok(Replay)
                    } else {
                        Err(conflict())
                    };
                }
                let ImportProgress::Next(cursor) = current.progress else {
                    return Err(conflict());
                };
                expected = Some(cursor);
            } else if current.source_owner != 0 || page.epoch <= current.source_epoch {
                return Err(conflict());
            }
        }
        let cursor = page.after_row_key.as_deref().map(blake3::hash);
        if writing || cursor != expected.map(blake3::Hash::from_bytes) {
            return Err(conflict());
        }
        Ok(Claim)
    }
}

impl TableEngine {
    /// Receipt keys sort by operation. Retired operations cannot add more.
    pub(in crate::engine) fn prune_split_receipts(
        &self,
        ctx: &WriteContext,
        retired: u64,
    ) -> Result<()> {
        let prefix = receipt_prefix(ctx.table_id)?;
        let limit = SplitWriteBudget::new(self.store.limits()).max_rows;
        loop {
            let scan = self.store.snapshot()?.scan_prefix(&prefix, None, limit)?;
            let mut keys = Vec::new();
            for (key, _) in &scan.entries {
                let mut cursor = model::binary::ByteCursor::new(&key[prefix.len()..]);
                if cursor.read_u64_be()? > retired {
                    break;
                }
                keys.push(key.clone());
            }
            drop(scan);
            if keys.is_empty() {
                return Ok(());
            }
            self.execute_write_tx(ctx.table_id, ctx, |tx| {
                if load_split_state_tx(tx, ctx.table_id)?.retired_op_watermark < retired {
                    return Err(conflict());
                }
                for key in &keys {
                    tx.delete(key)?;
                }
                Ok(())
            })?;
            self.bridge.after_commit(ctx, self.store.generation()?)?;
        }
    }
}
