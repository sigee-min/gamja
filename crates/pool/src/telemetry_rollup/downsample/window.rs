//! Fan-in window aggregation and durable pruned-child baseline helpers.

use super::{decode_checked_bucket, encode_pruned_key, parent_resolution, slots};
use crate::telemetry_rollup::{
    RollupBucket, RollupResolution, encode_rollup_key,
    storage::KvBatch,
    types::{encode_bucket, is_expired},
};
use model::{Error, Result};
use std::collections::BTreeSet;
use volume::Snapshot;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct AggregateStats {
    pub(super) visited_windows: usize,
    pub(super) visited_source_rows: usize,
    pub(super) written: usize,
}

/// A fixed-size fan-in window. A materialized parent always has a durable
/// pruned base (possibly empty), established before any child mutation.
#[derive(Clone, Copy)]
pub(in super::super) struct Window<'a> {
    pub(in super::super) source: RollupResolution,
    pub(in super::super) target: RollupResolution,
    pub(in super::super) start: u64,
    pub(in super::super) metric: &'a str,
}

impl<'a> Window<'a> {
    pub(in super::super) fn for_child(
        source: RollupResolution,
        ts: u64,
        metric: &'a str,
    ) -> Option<Self> {
        let target = parent_resolution(source)?;
        Some(Self {
            source,
            target,
            start: target.align_ts(ts),
            metric,
        })
    }

    pub(in super::super) fn parent_key(self) -> Vec<u8> {
        encode_rollup_key(self.target, self.start, self.metric)
    }

    /// An existing baseline does not establish the format of the parent
    /// being replaced. Validate the same bytes guarded by the commit.
    pub(in super::super) fn read_parent(
        self,
        snap: &Snapshot,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        snap.get_with(key, |bytes| {
            decode_checked_bucket(bytes, self.target, self.start, self.metric)?;
            Ok(bytes.to_vec())
        })
    }

    pub(in super::super) fn base_key(self) -> Result<Vec<u8>> {
        encode_pruned_key(self.target, self.start, self.metric)
            .ok_or_else(|| Error::corruption("invalid telemetry parent resolution"))
    }

    pub(in super::super) fn normalize(self, child: RollupBucket) -> RollupBucket {
        RollupBucket {
            resolution: self.target,
            bucket_start_ms: self.start,
            ..child
        }
    }

    pub(in super::super) fn empty_base(self) -> RollupBucket {
        RollupBucket {
            metric: self.metric.to_owned(),
            resolution: self.target,
            bucket_start_ms: self.start,
            count: 0,
            sum: 0,
            min: u64::MAX,
            max: 0,
            last: 0,
            last_observed_at_ms: self.start,
        }
    }

    pub(in super::super) fn read_children_guarded(
        self,
        snap: &Snapshot,
        batch: &mut KvBatch,
        visited_source_rows: &mut usize,
    ) -> Result<Option<RollupBucket>> {
        let mut live: Option<RollupBucket> = None;
        for slot in 0..slots(self.source, self.target) {
            let Some(ts) = self
                .start
                .checked_add(slot as u64 * self.source.bucket_ms())
            else {
                // The final partial window cannot contain an unrepresentable slot.
                break;
            };
            *visited_source_rows += 1;
            let key = encode_rollup_key(self.source, ts, self.metric);
            let raw = snap.get_with(&key, |bytes| Ok(bytes.to_vec()))?;
            if let Some(ref bytes) = raw {
                let child = decode_checked_bucket(bytes, self.source, ts, self.metric)?;
                match &mut live {
                    Some(acc) => acc.merge(&child),
                    None => live = Some(self.normalize(child)),
                }
            }
            batch.guard_observed(key, raw);
        }
        Ok(live)
    }

    /// Establish the accounting baseline for a pre-accounting parent in a
    /// standalone atomic pure-KV commit before changing its live children.
    pub(super) fn stage_historical_base(
        self,
        snap: &Snapshot,
        batch: &mut KvBatch,
        visited_source_rows: &mut usize,
    ) -> Result<()> {
        let base_key = self.base_key()?;
        if snap.get_with(&base_key, |_| Ok(()))?.is_some() {
            return Ok(());
        }
        let parent_key = self.parent_key();
        let Some(parent_raw) = snap.get_with(&parent_key, |bytes| Ok(bytes.to_vec()))? else {
            return Ok(());
        };
        let mut base = decode_checked_bucket(&parent_raw, self.target, self.start, self.metric)?;
        if let Some(children) = self.read_children_guarded(snap, batch, visited_source_rows)? {
            base.count = base.count.saturating_sub(children.count);
            base.sum = base.sum.saturating_sub(children.sum);
        }
        batch.guard_absent(base_key.clone());
        batch.guard_equal(parent_key, parent_raw);
        batch.put(base_key, encode_bucket(&base)?);
        Ok(())
    }

    /// Load an already-staged base or confirm no pre-accounting parent exists.
    /// Fails closed if a pre-accounting parent was not staged beforehand.
    pub(in super::super) fn load_staged_base_snap(
        self,
        snap: &Snapshot,
        batch: &mut KvBatch,
    ) -> Result<Option<RollupBucket>> {
        let base_key = self.base_key()?;
        if let Some(raw) = snap.get_with(&base_key, |bytes| Ok(bytes.to_vec()))? {
            let decoded = decode_checked_bucket(&raw, self.target, self.start, self.metric)?;
            batch.guard_equal(base_key, raw);
            return Ok(Some(decoded));
        }
        let parent_key = self.parent_key();
        if snap.get_with(&parent_key, |_| Ok(()))?.is_some() {
            return Err(Error::ResourceExhausted(
                "telemetry rollup historical baseline not staged".into(),
            ));
        }
        batch.guard_absent(base_key);
        batch.guard_absent(parent_key);
        Ok(None)
    }

    pub(super) fn stage_recompute(
        self,
        snap: &Snapshot,
        batch: &mut KvBatch,
        checked_upper: &mut BTreeSet<(u64, &'a str)>,
        dirty_upper: &mut BTreeSet<(u64, &'a str)>,
        now_ms: u64,
        visited_source_rows: &mut usize,
    ) -> Result<bool> {
        let live = self.read_children_guarded(snap, batch, visited_source_rows)?;
        let base = match self.load_staged_base_snap(snap, batch)? {
            Some(base) => base,
            None if live.is_some() => {
                // Persist even an empty base with the new parent. Its
                // presence distinguishes initialized parents from historical
                // summaries, including across restarts and concurrent handles.
                let base = self.empty_base();
                batch.put(self.base_key()?, encode_bucket(&base)?);
                base
            }
            None => return Ok(false),
        };
        let parent_key = self.parent_key();
        let old_parent_raw = self.read_parent(snap, &parent_key)?;
        let mut merged = base;
        if let Some(children) = live {
            merged.merge(&children);
        }
        let new_parent_bytes = encode_bucket(&merged)?;
        if old_parent_raw.as_deref() == Some(new_parent_bytes.as_slice()) {
            return Ok(false);
        }
        // A 5m write is itself a child mutation at the hourly tier.
        if let Some(upper) = Self::for_child(self.target, self.start, self.metric) {
            if checked_upper.insert((upper.start, upper.metric)) {
                upper.load_staged_base_snap(snap, batch)?;
            }
            if !is_expired(upper.target, upper.start, now_ms) {
                dirty_upper.insert((upper.start, upper.metric));
            }
        }
        batch.guard_observed(parent_key.clone(), old_parent_raw);
        batch.put(parent_key, new_parent_bytes);
        Ok(true)
    }
}

/// Called by both direct flush and ring replay before merging a child.
pub(in super::super) fn require_parent_base_staged_snap(
    snap: &Snapshot,
    batch: &mut KvBatch,
    bucket: &RollupBucket,
) -> Result<()> {
    if let Some(window) =
        Window::for_child(bucket.resolution, bucket.bucket_start_ms, &bucket.metric)
    {
        window.load_staged_base_snap(snap, batch)?;
    }
    Ok(())
}
