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

impl SplitReconcileWindow<'_> {
    // Only non-final pages need historical receipts. The fence retains the
    // current page and its successor cursor, including across failover.
    fn receipt_key(&self) -> Result<Vec<u8>> {
        let mut key = receipt_prefix(self.table_id)?;
        key.extend_from_slice(&self.op_id.to_be_bytes());
        key.extend_from_slice(&self.page.source_owner.to_be_bytes());
        key.extend_from_slice(blake3::hash(self.after_row_key.unwrap_or_default()).as_bytes());
        Ok(key)
    }

    fn same_target(&self, fence: &SplitFenceState) -> bool {
        fence.role == SplitSealRole::TargetComplete
            && fence.owner_token == self.op_id
            && fence.start_pk == self.page.start_pk
            && fence.end_pk == self.page.end_pk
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
            self.table_id,
        )?;
        match load_schema_tx(tx, self.table_id) {
            Ok(current) => {
                current.validate_schema_revision(schema)?;
                Ok(Some(current))
            }
            Err(Error::NotFound) => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// True only for a completed retry. A partially applied page may resume
    /// from its first batch, but cannot be replaced by different bytes.
    pub(in crate::engine) fn bind(&self, tx: &mut TableWriteTx) -> Result<bool> {
        let Some(fence) = self.admit(tx)? else {
            return Ok(true);
        };
        let key = keys::meta_key(self.table_id, b"split_state")?;
        if self.op_id != 0
            || tx
                .with_value(&key, SplitFenceState::decode)?
                .is_none_or(|current| current.epoch < fence.epoch)
        {
            tx.put(&key, &fence.encode()?)?;
        }
        Ok(false)
    }

    /// Dry-run before pinning or schema synchronization, then repeat in the
    /// binding transaction. A completed retry needs no live source extents.
    pub(in crate::engine) fn admit(&self, tx: &TableWriteTx) -> Result<Option<SplitFenceState>> {
        let mut fence = load_split_state_tx(tx, self.table_id)?;

        let page = self.page;
        if self.op_id == 0 {
            if fence.owner_token != 0 {
                return Err(conflict());
            }
            if fence.epoch < page.epoch {
                fence.epoch = page.epoch;
                fence.start_pk.clone_from(&page.start_pk);
                fence.end_pk.clone_from(&page.end_pk);
            }
            return Ok(Some(fence));
        }
        if self.op_id <= fence.retired_op_watermark || self.op_id < fence.owner_token {
            return Err(split_fence_token_mismatch_error(
                self.op_id,
                fence.owner_token.max(fence.retired_op_watermark),
            ));
        }
        if page.epoch == 0 || (page.source_owner != 0 && page.source_owner != self.op_id) {
            return Err(conflict());
        }
        let mut expected = None;
        if fence.owner_token == self.op_id {
            if !self.same_target(&fence) {
                return Err(conflict());
            }
            let current = fence.import.as_ref().ok_or_else(conflict)?;
            if current.source_owner == page.source_owner {
                if current.source_epoch != page.epoch {
                    return Err(conflict());
                }
                if current.digest == page.digest {
                    return Ok((current.progress == ImportProgress::Applying).then_some(fence));
                }
                if let Some(previous) = tx.get(&self.receipt_key()?)? {
                    return if previous.as_slice() == page.digest {
                        Ok(None)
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
        } else {
            fence.retired_op_watermark = fence.retired_op_watermark.max(fence.owner_token);
        }
        if self.after_row_key.map(|raw| *blake3::hash(raw).as_bytes()) != expected {
            return Err(conflict());
        }
        fence.role = SplitSealRole::TargetComplete;
        fence.source_end_pk = None;
        fence.owner_token = self.op_id;
        fence.start_pk.clone_from(&page.start_pk);
        fence.end_pk.clone_from(&page.end_pk);
        fence.import = Some(SplitImport {
            source_owner: page.source_owner,
            source_epoch: page.epoch,
            digest: page.digest,
            progress: ImportProgress::Applying,
        });
        Ok(Some(fence))
    }

    pub(in crate::engine) fn check(&self, tx: &TableWriteTx) -> Result<SplitFenceState> {
        let fence = load_split_state_tx(tx, self.table_id)?;
        if crate::engine::projection::load_schema_tx(tx, self.table_id)? != self.page.schema {
            return Err(conflict());
        }
        if self.op_id == 0 && fence.owner_token == 0 {
            return Ok(fence);
        }
        if self.op_id <= fence.retired_op_watermark
            || !self.same_target(&fence)
            || !fence.import.as_ref().is_some_and(|current| {
                current.source_owner == self.page.source_owner
                    && current.source_epoch == self.page.epoch
                    && current.digest == self.page.digest
                    && current.progress == ImportProgress::Applying
            })
        {
            return Err(conflict());
        }
        Ok(fence)
    }

    pub(in crate::engine) fn finish(&self, tx: &mut TableWriteTx) -> Result<()> {
        let mut fence = self.check(tx)?;
        let current = fence.import.as_mut().ok_or_else(conflict)?;
        current.progress = if self.is_final_page {
            ImportProgress::Finished
        } else {
            let last = self.live_row_keys.last().ok_or_else(conflict)?;
            tx.put(&self.receipt_key()?, &current.digest)?;
            ImportProgress::Next(*blake3::hash(last).as_bytes())
        };
        tx.put(
            &keys::meta_key(self.table_id, b"split_state")?,
            &fence.encode()?,
        )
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
