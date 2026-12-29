use super::{
    NativeBlob, WRITER_WAIT,
    format::{Block, Stage},
    keys,
};
use contracts::slab::release_intent::{
    build_release_intent_entry_with_op_id, decode_release_intent_items, decode_release_intent_key,
    new_release_intent_op_id,
};
use model::{DatasetId, OperationId, PreparedReceipt, Result};
use volume::Transaction;

// One outstanding batch per dataset. Keep this index outside the native blob
// schema so that normal GC can independently finish the canonical intent.
fn pending_release_key(dataset: DatasetId) -> Vec<u8> {
    [
        b"\x80pool/retire/release/v1/".as_slice(),
        &dataset.0.to_be_bytes(),
    ]
    .concat()
}

fn transaction_stage(
    tx: &mut Transaction<'_>,
    dataset: DatasetId,
    operation: OperationId,
) -> Result<Option<Stage>> {
    tx.get(&keys::stage(dataset, operation))?
        .as_deref()
        .map(Stage::decode)
        .transpose()
}

impl NativeBlob {
    pub(super) fn reclaim_receipt_inner(&self, receipt: &PreparedReceipt) -> Result<()> {
        let _active = self.enter()?;
        let dataset = receipt.dataset_id;
        let operation = receipt.operation_id;
        let _stripe = self.stripe(dataset, operation)?;
        let prefix = keys::manifest_prefix(dataset, operation);
        let stage_key = keys::stage(dataset, operation);
        loop {
            let mut tx = self.inner.store.begin_write_wait(WRITER_WAIT)?;
            let Some(stage) = transaction_stage(&mut tx, dataset, operation)? else {
                tx.abort()?;
                return Ok(());
            };
            let canonical = stage.manifest_id(operation);
            if stage.shared.is_some()
                || tx
                    .get(&keys::shared_manifest(dataset, canonical))?
                    .is_some()
            {
                tx.abort()?;
                return Ok(());
            }
            let page = tx.scan(Some(&prefix), 17)?;
            let mut block_keys = Vec::with_capacity(16);
            let mut released_ptrs = Vec::new();
            let mut more = false;
            for (key, value) in &page.entries {
                if !key.starts_with(&prefix) {
                    break;
                }
                if block_keys.len() == 16 {
                    more = true;
                    break;
                }
                let block = Block::decode(value)?;
                released_ptrs.extend(block.ptrs);
                block_keys.push(key.clone());
            }
            drop(page);
            for key in &block_keys {
                tx.delete(key)?;
            }
            if !more {
                tx.delete(&stage_key)?;
            }
            let intent = build_release_intent_entry_with_op_id(
                b"pool-receipt-retire",
                &stage_key,
                new_release_intent_op_id()?,
                &released_ptrs,
            )?;
            if let Some((key, value)) = &intent {
                tx.put(key, value)?;
            }
            tx.commit()?;
            if let Some((key, value)) = intent {
                self.inner
                    .slab
                    .release_idempotent_batch(&decode_release_intent_items(&key, &value)?)?;
                let mut tx = self.inner.store.begin_write_wait(WRITER_WAIT)?;
                tx.delete(&key)?;
                tx.commit()?;
            }
            if !more {
                return Ok(());
            }
        }
    }

    // Replay at most one batch, without scanning other datasets' release intents.
    // The slab may need the Store writer itself, so never hold it across release.
    fn finish_dataset_release(&self, pending: &[u8]) -> Result<()> {
        let snap = self.inner.store.snapshot()?;
        let Some(key) = snap.get(pending)? else {
            return Ok(());
        };
        decode_release_intent_key(&key)?;
        let value = snap.get(&key)?;
        drop(snap);
        // A missing intent means the shared GC drainer already acknowledged it.
        if let Some(value) = value {
            let items = decode_release_intent_items(&key, &value)?;
            self.inner.slab.release_idempotent_batch(&items)?;
        }
        let mut tx = self.inner.store.begin_write_wait(WRITER_WAIT)?;
        if tx.get(pending)?.as_deref() != Some(key.as_slice()) {
            // A concurrent retry already completed this batch.
            return tx.abort();
        }
        tx.delete(&key)?;
        tx.delete(pending)?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn apply_dataset_purge(
        &self,
        dataset: DatasetId,
        limit: usize,
        acknowledge: impl FnOnce(&mut dyn volume::kv::RawKv, usize) -> Result<()>,
    ) -> Result<usize> {
        let limit = limit.clamp(1, 64);
        let _active = self.enter()?;
        let pending = pending_release_key(dataset);
        self.finish_dataset_release(&pending)?;
        let mut tx = self.inner.store.begin_write_wait(WRITER_WAIT)?;
        if tx.get(&pending)?.is_some() {
            return Err(model::Error::Conflict(
                "dataset release already in progress".into(),
            ));
        }
        let mut remaining = limit;
        let mut deleted = 0usize;
        let mut released_ptrs = Vec::new();

        let manifest_pfx = keys::dataset_prefix(keys::MANIFEST, dataset);
        let manifest_page = tx.scan(Some(&manifest_pfx), remaining)?;
        let mut del_keys = Vec::new();
        for (k, v) in &manifest_page.entries {
            if !k.starts_with(&manifest_pfx) {
                break;
            }
            let block = Block::decode(v)?;
            // A full page of delta manifests can exceed a single KV value.
            // Use the same extent budget as aborted-manifest cleanup, while
            // allowing sparse blocks to share a batch. Keep headers until all
            // their blocks have been consumed.
            if released_ptrs.len() + block.ptrs.len()
                > super::stage::MAX_CLEANUP_BLOCKS * super::format::MAX_BLOCK_CHUNKS
            {
                remaining = 0;
                break;
            }
            released_ptrs.extend(block.ptrs);
            del_keys.push(k.clone());
        }
        drop(manifest_page);
        remaining = remaining.saturating_sub(del_keys.len());

        for pfx in [
            keys::dataset_prefix(keys::SHARED_MANIFEST, dataset).as_slice(),
            keys::dataset_prefix(keys::STAGE, dataset).as_slice(),
            super::gc::retired_dataset_prefix(dataset).as_slice(),
        ] {
            if remaining == 0 {
                break;
            }
            let page = tx.scan(Some(pfx), remaining)?;
            let mut count = 0usize;
            for (k, _) in &page.entries {
                if !k.starts_with(pfx) {
                    break;
                }
                del_keys.push(k.clone());
                count += 1;
            }
            drop(page);
            remaining = remaining.saturating_sub(count);
        }

        for k in &del_keys {
            tx.delete(k)?;
            deleted += 1;
        }
        acknowledge(&mut tx, deleted)?;
        let intent = if released_ptrs.is_empty() {
            None
        } else {
            build_release_intent_entry_with_op_id(
                b"pool-dataset-retire",
                &del_keys[0],
                new_release_intent_op_id()?,
                &released_ptrs,
            )?
        };
        if let Some((key, value)) = &intent {
            tx.put(key, value)?;
            tx.put(&pending, key)?;
        }
        tx.commit()?;
        if intent.is_some() {
            self.finish_dataset_release(&pending)?;
        }
        Ok(deleted)
    }

    /// Count all remaining native blob KV entries belonging to `dataset`.
    pub fn dataset_key_count(&self, dataset: DatasetId) -> Result<usize> {
        let snap = self.inner.store.snapshot()?;
        let mut total = usize::from(snap.get(&pending_release_key(dataset))?.is_some());
        for pfx in [
            keys::dataset_prefix(keys::MANIFEST, dataset).as_slice(),
            keys::dataset_prefix(keys::SHARED_MANIFEST, dataset).as_slice(),
            keys::dataset_prefix(keys::STAGE, dataset).as_slice(),
            super::gc::retired_dataset_prefix(dataset).as_slice(),
        ] {
            let mut after: Option<Vec<u8>> = None;
            loop {
                let page = snap.scan_prefix(pfx, after.as_deref(), 128)?;
                total += page.entries.len();
                match page.next_cursor.as_ref() {
                    Some(cursor) => after = Some(cursor.clone()),
                    None => break,
                }
            }
        }
        Ok(total)
    }
}
