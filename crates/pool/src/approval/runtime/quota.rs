#![forbid(unsafe_code)]
//! Snapshot-atomic durable per-dataset byte accounting reads combining persisted
//! `QUOTA_DATASET_BYTES` counters with uncheckpointed S3 and Files approval projections.

use super::Runtime;
use crate::{approval::slot_window::ProjectedKind, files_approval, object_approval};
use contracts::ops::{
    QUOTA_DATASET_BYTES_PREFIX, apply_signed_usage_delta, decode_quota_dataset_bytes_key,
    quota_dataset_bytes_key,
};
use model::{DatasetId, Error, Result};
use std::collections::{BTreeMap, BTreeSet};
use volume::Snapshot;

fn decode_u64_be(bytes: &[u8]) -> Result<u64> {
    let raw: [u8; 8] = bytes
        .try_into()
        .map_err(|_| Error::Corruption("corrupt durable quota dataset counter length".into()))?;
    Ok(u64::from_be_bytes(raw))
}

impl Runtime {
    fn capture_pending_deltas(
        &self,
        only_dataset: Option<DatasetId>,
    ) -> Result<(Snapshot, BTreeMap<DatasetId, i64>, BTreeSet<DatasetId>)> {
        let pool = &self.bound.pool;
        let projection = &self.bound.shared.projection;
        let (snapshot, rows, _memory) = projection.snapshot_pending(
            |entry| match &entry.kind {
                ProjectedKind::Object(row) => {
                    row.object.dataset_id != DatasetId::SYSTEM
                        && only_dataset.is_none_or(|ds| row.object.dataset_id == ds)
                }
                ProjectedKind::Files(row) => only_dataset.is_none_or(|ds| row.dataset == ds),
                ProjectedKind::Block(_) | ProjectedKind::Merge(_) => false,
            },
            |entry| entry.reader,
            "quota",
        )?;
        let mut deltas = BTreeMap::new();
        let mut seen = BTreeSet::new();
        if !rows.is_empty() {
            object_approval::accumulate_pending_dataset_deltas(
                pool,
                &snapshot,
                &rows,
                &mut deltas,
                &mut seen,
            )?;
            files_approval::accumulate_pending_dataset_deltas(
                pool,
                &snapshot,
                &rows,
                &mut deltas,
                &mut seen,
            )?;
        }
        Ok((snapshot, deltas, seen))
    }

    /// Return the exact durable logical byte usage for `dataset` on this shard, combining
    /// the persisted `QUOTA_DATASET_BYTES` counter with any uncheckpointed S3/Files journal
    /// mutations at the same `Store` snapshot. Returns `Ok(None)` when neither a persisted
    /// counter key nor any pending journal entries exist for `dataset`.
    pub fn durable_dataset_bytes(&self, dataset: DatasetId) -> Result<Option<u64>> {
        self.require_healthy()?;
        let (snapshot, deltas, seen) = self.capture_pending_deltas(Some(dataset))?;
        let key = quota_dataset_bytes_key(dataset);
        let committed = snapshot.get_with(&key, decode_u64_be)?;
        let pending_delta = deltas.get(&dataset).copied().unwrap_or(0);
        match (committed, seen.contains(&dataset)) {
            (Some(base), _) => Ok(Some(apply_signed_usage_delta(base, pending_delta))),
            (None, true) => Ok(Some(apply_signed_usage_delta(0, pending_delta))),
            (None, false) => Ok(None),
        }
    }

    /// Return the exact durable logical byte usage for every dataset tracked on this shard
    /// (persisted `QUOTA_DATASET_BYTES` counters merged with uncheckpointed S3/Files entries
    /// at a single consistent `Store` snapshot).
    pub fn durable_dataset_bytes_all(&self) -> Result<BTreeMap<DatasetId, u64>> {
        self.require_healthy()?;
        let (snapshot, deltas, seen) = self.capture_pending_deltas(None)?;
        let mut totals = BTreeMap::new();
        crate::scan::scan_prefix_paged(&snapshot, QUOTA_DATASET_BYTES_PREFIX).visit(
            |key, value| {
                if let Some(dataset) = decode_quota_dataset_bytes_key(key) {
                    totals.insert(dataset, decode_u64_be(value)?);
                }
                Ok(())
            },
        )?;
        for dataset in seen {
            let base = totals.get(&dataset).copied().unwrap_or(0);
            let pending_delta = deltas.get(&dataset).copied().unwrap_or(0);
            totals.insert(dataset, apply_signed_usage_delta(base, pending_delta));
        }
        Ok(totals)
    }

    /// Delete the durable `QUOTA_DATASET_BYTES` counter key for `dataset` through this shard's
    /// replicated [`contracts::storage::KvDurabilityPort`].
    pub fn delete_dataset_quota_counter(&self, dataset: DatasetId) -> Result<()> {
        let key = quota_dataset_bytes_key(dataset);
        contracts::storage::KvDurabilityPort::commit_replicated_batch(
            self,
            dataset.0,
            &[contracts::storage::KvBatchOp::Delete(&key)],
            64,
        )
    }
}
