#![forbid(unsafe_code)]
//! Snapshot-atomic durable per-dataset byte accounting reads combining persisted
//! `QUOTA_DATASET_BYTES` counters with uncheckpointed S3 approval projections.

use super::Runtime;
use crate::approval::slot_window::{ProjectedEntry, ProjectedKind, is_dataset_retired};
use contracts::ops::{
    QUOTA_DATASET_BYTES_PREFIX, decode_quota_dataset_bytes_key, quota_dataset_bytes_key,
};
use model::{DatasetId, Error, Result};
use std::collections::BTreeMap;
use std::sync::{Arc, Weak};
use volume::{Snapshot, Store, budget::MemoryLease};

fn decode_u64_be(bytes: &[u8]) -> Result<u64> {
    let raw: [u8; 8] = bytes
        .try_into()
        .map_err(|_| Error::Corruption("corrupt durable quota dataset counter length".into()))?;
    Ok(u64::from_be_bytes(raw))
}

/// A checkpoint and the ordered decisions visible above that checkpoint.
/// The pending rows retain their projection leases until the cut is dropped.
pub struct PublicationCut {
    store: Weak<Store>,
    frontier: (u32, u64, u64, [u64; 2], u64),
    snapshot: Snapshot,
    rows: Vec<Arc<ProjectedEntry>>,
    _memory: Option<MemoryLease>,
}

impl PublicationCut {
    pub fn snapshot(&self) -> &Snapshot {
        &self.snapshot
    }

    /// Streamed bodies refer to a prepared attempt. Buffered bodies carry
    /// their physical extents directly. File and merge payloads are journal bytes.
    pub fn visit_pending(
        &self,
        mut emit: impl FnMut(
            u64,
            &model::PreparedReceipt,
            Option<model::OperationId>,
            &[contracts::slab::ExtentPtr],
        ) -> Result<()>,
    ) -> Result<()> {
        for row in &self.rows {
            if let ProjectedKind::Object(object) = &row.kind {
                let (receipt, attempt, ptrs) = object.pending_body()?;
                emit(row.order, receipt, attempt, ptrs)?;
            }
        }
        Ok(())
    }

    /// Check continuity of the pending part of a checkpoint delta. A row
    /// missing from the later window must be covered by its own lane cut.
    /// Persisted edits are visited with Snapshot::visit_prefix_changes.
    pub fn visit_suffix(
        &self,
        prior: &Self,
        mut emit: impl FnMut(u64, Option<DatasetId>) -> Result<()>,
    ) -> Result<()> {
        let store = self.store.upgrade().ok_or(Error::Unauthorized)?;
        let (shard, term, end, visible, projected) = self.frontier;
        let (old_shard, old_term, start, old_visible, old_projected) = prior.frontier;
        if !self.store.ptr_eq(&prior.store)
            || self.snapshot.is_pin_revoked()
            || prior.snapshot.is_pin_revoked()
            || self.snapshot.generation() < prior.snapshot.generation()
            || (shard, term) != (old_shard, old_term)
            || end < start
            || projected < old_projected
            || visible.into_iter().zip(old_visible).any(|(a, b)| a < b)
        {
            return Err(Error::conflict("publication cut changed"));
        }
        for row in &prior.rows {
            if row.is_pending_at(&store, &self.snapshot)?
                && !self.rows.iter().any(|next| Arc::ptr_eq(next, row))
            {
                return Err(Error::conflict(
                    "publication suffix lost a pending decision",
                ));
            }
        }
        for row in &self.rows {
            if !prior.rows.iter().any(|old| Arc::ptr_eq(old, row)) {
                emit(row.order, row.dataset()?)?;
            }
        }
        Ok(())
    }

    /// The local writer holds the group through commit. A new logical
    /// reference changes the stage epoch in the very transaction publishing
    /// that reference, so unrelated publications cannot invalidate this CAS.
    /// Physical identity check only. The collector must also prove absence
    /// from all roots at this cut, including readers and shared manifests.
    pub fn validate_stage(
        &self,
        runtime: &Runtime,
        tx: &mut volume::Transaction<'_>,
        dataset: DatasetId,
        op: model::OperationId,
    ) -> Result<bool> {
        runtime.require_healthy()?;
        if !self.store.ptr_eq(&Arc::downgrade(&runtime.pool().store))
            || !tx.belongs_to(&runtime.pool().store)
            || self.snapshot.is_pin_revoked()
            || runtime.shard_id() != self.frontier.0
            || runtime.last_term() != self.frontier.1
            || tx.generation() < self.snapshot.generation()
        {
            return Ok(false);
        }
        let key = crate::blob::keys::stage(dataset, op);
        let Some(raw) = self.snapshot.get(&key)? else {
            return Ok(false);
        };
        Ok(crate::blob::format::Stage::decode(raw.as_slice())?.kind
            == crate::blob::StageKind::Committed
            && tx
                .get(&key)?
                .is_some_and(|value| value.as_slice() == raw.as_slice())
            && tx
                .get(&crate::blob::gc::retired_key(dataset, op))?
                .is_none())
    }
}

impl Runtime {
    fn publication_frontier(&self) -> (u32, u64, u64, [u64; 2], u64) {
        (
            self.shard_id(),
            self.last_term(),
            self.last_order(),
            self.visible_sequences(),
            self.projected_order(),
        )
    }

    pub fn pin_publication(&self) -> Result<PublicationCut> {
        self.require_healthy()?;
        let frontier = self.publication_frontier();
        let (snapshot, mut rows, memory) = self
            .bound
            .shared
            .projection
            .snapshot_pending_entries(|_| true, "storage")?;
        rows.sort_unstable_by_key(|entry| entry.order);
        Ok(PublicationCut {
            store: Arc::downgrade(&self.pool().store),
            frontier,
            snapshot,
            rows,
            _memory: memory,
        })
    }

    fn usage_at_snapshot(&self, only: Option<DatasetId>) -> Result<BTreeMap<DatasetId, u64>> {
        let PublicationCut {
            snapshot,
            rows,
            _memory,
            ..
        } = self.pin_publication()?;
        let mut totals = BTreeMap::new();
        if let Some(dataset) = only {
            if let Some(value) =
                snapshot.get_with(&quota_dataset_bytes_key(dataset), decode_u64_be)?
            {
                totals.insert(dataset, value);
            }
        } else {
            crate::scan::scan_prefix_paged(&snapshot, QUOTA_DATASET_BYTES_PREFIX).visit(
                |key, value| {
                    let dataset = decode_quota_dataset_bytes_key(key)
                        .ok_or_else(|| Error::corruption("invalid contribution key"))?;
                    totals.insert(dataset, decode_u64_be(value)?);
                    Ok(())
                },
            )?;
        }
        for entry in rows {
            let Some(dataset) = entry.dataset()? else {
                continue;
            };
            if dataset == DatasetId::SYSTEM
                || only.is_some_and(|d| d != dataset)
                || is_dataset_retired(&snapshot, dataset)?
            {
                continue;
            }
            let change = entry
                .usage
                .ok_or_else(|| Error::corruption("missing contribution"))?;
            let value = totals.entry(dataset).or_default();
            *value = value
                .checked_add_signed(change.delta())
                .ok_or_else(|| Error::corruption("logical byte counter out of range"))?;
        }
        Ok(totals)
    }

    pub fn durable_dataset_bytes(&self, dataset: DatasetId) -> Result<Option<u64>> {
        Ok(self.usage_at_snapshot(Some(dataset))?.remove(&dataset))
    }

    pub fn durable_dataset_bytes_all(&self) -> Result<BTreeMap<DatasetId, u64>> {
        self.usage_at_snapshot(None)
    }
}
