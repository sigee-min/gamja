//! Bounded dataset retirement storage reclamation primitives for `Bucket`, `Registry`, and `Share`.

use super::{Pool, dataset_shard};
use model::{DatasetId, Result};
use std::time::Duration;

const RETIRE_COMMIT_WAIT: Duration = Duration::from_secs(5);

/// Typed deferral reason returned when a dataset cannot purge blobs because an independent
/// root still holds a live receipt belonging to that dataset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetireDeferred {
    WormHold,
    ProjectionHold,
}

/// Outcome of one bounded blob purge step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlobPurgeBatch {
    /// Reclaimed `usize` blob manifest/stage/retired entries (`0` means no blobs remain).
    Purged(usize),
    /// Dataset blob reclamation is deferred by an independent live payload root.
    Deferred(RetireDeferred),
}

/// Exact residual key counts for a dataset across metadata, blob, filesystem, catalogue,
/// and quota counter layers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DatasetResidualCounts {
    pub metadata_keys: usize,
    pub blob_keys: usize,
    pub filesystem_keys: usize,
    pub catalogue_present: bool,
    pub quota_counter_present: bool,
}

impl DatasetResidualCounts {
    /// Returns `true` when all dataset payload/metadata/filesystem/catalogue keys are gone
    /// (excluding the durable quota counter, which is deleted atomically in the finalization batch).
    pub fn storage_is_zero(&self) -> bool {
        self.metadata_keys == 0
            && self.blob_keys == 0
            && self.filesystem_keys == 0
            && !self.catalogue_present
    }

    pub fn is_zero(&self) -> bool {
        self.storage_is_zero() && !self.quota_counter_present
    }
}

impl Pool {
    /// Evict all in-memory `Pool::files` and `MetadataStore` caches associated with `dataset`.
    pub fn evict_dataset_caches(&self, dataset: DatasetId) {
        self.files.remove(dataset_shard(dataset), &dataset);
        self.metadata.evict_dataset(dataset);
    }

    fn ensure_outbox_drained(&self, dataset: DatasetId) -> Result<()> {
        if self.metadata.has_dataset_outbox_entries(dataset)? {
            return Err(model::Error::Conflict(
                "cannot discard dataset blob state while deferred decision notifications remain in outbox"
                    .into(),
            ));
        }
        Ok(())
    }

    pub fn dataset_payload_hold(&self, dataset: DatasetId) -> Result<Option<RetireDeferred>> {
        self.ensure_outbox_drained(dataset)?;
        let snap = self.store.snapshot()?;
        let mut worm_held = false;
        crate::backup::visit_worm_live_receipts(&snap, &mut |root| {
            if root.receipt.dataset_id == dataset {
                worm_held = true;
            }
            Ok(())
        })?;
        if worm_held {
            return Ok(Some(RetireDeferred::WormHold));
        }
        let mut projection_held = false;
        crate::roots::visit_projection_live_receipts(&snap, &mut |root| {
            if root.receipt.dataset_id == dataset {
                projection_held = true;
            }
            Ok(())
        })?;
        if projection_held {
            return Ok(Some(RetireDeferred::ProjectionHold));
        }
        Ok(None)
    }

    pub fn purge_filesystem_dataset_batch(
        &self,
        dataset: DatasetId,
        limit: usize,
    ) -> Result<usize> {
        self.apply_filesystem_purge(dataset, limit, false, |_| Vec::new())
    }

    pub(crate) fn apply_filesystem_purge(
        &self,
        dataset: DatasetId,
        limit: usize,
        approved: bool,
        acknowledgement: impl FnOnce(usize) -> Vec<(Vec<u8>, Vec<u8>)>,
    ) -> Result<usize> {
        self.files.remove(dataset_shard(dataset), &dataset);
        let prefix =
            volume::kv::Database::native_namespace_prefix(&crate::filesystem::namespace(dataset))?;
        let snap = self.store.snapshot()?;
        let page = snap.scan_prefix(&prefix, None, limit.clamp(1, 128))?;
        let mut ops: Vec<_> = page
            .entries
            .iter()
            .map(|(k, _)| volume::KvOp::Delete(k.as_slice()))
            .collect();
        let cat_key = crate::filesystem::catalogue_key(dataset);
        if ops.is_empty() && snap.get(&cat_key)?.is_some() {
            ops.push(volume::KvOp::Delete(&cat_key));
        }
        let deleted = ops.len();
        let ack = acknowledgement(deleted);
        ops.extend(ack.iter().map(|(k, v)| volume::KvOp::Put(k, v)));
        if approved {
            self.store
                .commit_approved_projection(&[], &ops, RETIRE_COMMIT_WAIT)?;
        } else if !ops.is_empty() {
            self.store.commit_kv_ops(&ops, RETIRE_COMMIT_WAIT)?;
        }
        Ok(deleted)
    }

    /// Count all remaining KV keys for `dataset` across metadata, blob, filesystem, and catalogue.
    pub fn dataset_residual_counts(&self, dataset: DatasetId) -> Result<DatasetResidualCounts> {
        let metadata_keys = self.metadata.dataset_key_count(dataset)?;
        let blob_keys = self.blob.dataset_key_count(dataset)?;
        let ns = crate::filesystem::namespace(dataset);
        let prefix = volume::kv::Database::native_namespace_prefix(&ns)?;
        let snap = self.store.snapshot()?;
        let mut filesystem_keys = 0usize;
        let mut after: Option<Vec<u8>> = None;
        loop {
            let page = snap.scan_prefix(&prefix, after.as_deref(), 128)?;
            filesystem_keys += page.entries.len();
            match page.next_cursor.as_ref() {
                Some(cursor) => after = Some(cursor.clone()),
                None => break,
            }
        }
        let cat_key = crate::filesystem::catalogue_key(dataset);
        let catalogue_present = snap.get(&cat_key)?.is_some();
        let quota_key = contracts::ops::quota_dataset_bytes_key(dataset);
        let quota_counter_present = snap.get(&quota_key)?.is_some();
        Ok(DatasetResidualCounts {
            metadata_keys,
            blob_keys,
            filesystem_keys,
            catalogue_present,
            quota_counter_present,
        })
    }
}
