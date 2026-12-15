//! Bounded pure-KV TTL pruning with atomic pruned-child accounting.

use super::{
    RollupBucket, RollupResolution, TelemetryRollupStore,
    downsample::{
        Window, decode_checked_bucket, encode_dirty_key, encode_pruned_key, parent_resolution,
        recompute_cost, rollup_cost, slots,
    },
    encode_rollup_key,
    storage::KvBatch,
    types::{decode_rollup_key_ref, encode_bucket, is_expired},
};
use model::Result;
use std::collections::{BTreeMap, BTreeSet};
use volume::{budget::WriteCost, fault::is_transient};

/// Upper bound on expired rows pruned per resolution per `downsample_and_prune`
/// tick so pruning never monopolizes a tick even after long downtime.
pub(super) const MAX_PRUNE_ROWS_PER_TICK: usize = 256;
/// Upper bound on total keys scanned per resolution per tick so a run of
/// unrelated non-bucket keys under a resolution prefix cannot trigger an
/// unbounded scan.
pub(super) const MAX_PRUNE_SCAN_ROWS_PER_TICK: usize = MAX_PRUNE_ROWS_PER_TICK * 4;
/// Scan page size when advancing past a run of non-bucket keys under a low
/// write batch limit.
const SKIP_NON_BUCKET_SCAN_LIMIT: usize = 64;

pub(super) fn prune_cost(source: RollupResolution) -> WriteCost {
    // Source get/delete, own base delete, own dirty marker delete (for materialized parents).
    let own = rollup_cost(
        if source == RollupResolution::OneMinute {
            2
        } else {
            4
        },
        0,
    );
    parent_resolution(source).map_or(own, |target| {
        // Staged-base check, folded base put, remaining child gets, parent put,
        // and staged-base check for the upper tier.
        own + recompute_cost(source, target)
    })
}

fn cutoff_end_exclusive(resolution: RollupResolution, cutoff_ms: u64) -> Option<Vec<u8>> {
    let next_ts = cutoff_ms.checked_add(1)?;
    let prefix = resolution.prefix();
    let mut end = Vec::with_capacity(prefix.len() + 8);
    end.extend_from_slice(prefix);
    end.extend_from_slice(&next_ts.to_be_bytes());
    Some(end)
}

/// Unconditionally stage deletes for the row's auxiliary `pruned/` and `dirty/`
/// keys in the same atomic commit that removes the row. Even if an auxiliary
/// key was absent at snapshot time (for example, a pre-accounting historical
/// parent whose baseline is concurrently staged before this commit lands), the
/// unconditional delete prevents stranding orphaned accounting metadata.
fn delete_row_aux_keys(batch: &mut KvBatch, resolution: RollupResolution, ts: u64, metric: &str) {
    if let Some(own_pruned_key) = encode_pruned_key(resolution, ts, metric) {
        batch.delete(own_pruned_key);
    }
    if let Some(own_dirty_key) = encode_dirty_key(resolution, ts, metric) {
        batch.delete(own_dirty_key);
    }
}

impl TelemetryRollupStore {
    pub(super) fn prune_resolution(
        &self,
        resolution: RollupResolution,
        now_ms: u64,
    ) -> Result<usize> {
        let Some(cutoff_ms) = now_ms.checked_sub(resolution.ttl_ms()) else {
            return Ok(0);
        };
        let prune_batch_limit =
            self.rollup_batch_limit(prune_cost(resolution), WriteCost::default());
        let end_exclusive = cutoff_end_exclusive(resolution, cutoff_ms);
        let cursor_slot = resolution.to_wire_tag() as usize;
        let mut deleted = 0usize;
        let mut remaining_prune = MAX_PRUNE_ROWS_PER_TICK;
        let mut remaining_scan = MAX_PRUNE_SCAN_ROWS_PER_TICK;
        let mut cursor: Option<Vec<u8>> =
            self.prune_cursors.lock()[cursor_slot]
                .clone()
                .filter(|key| {
                    end_exclusive
                        .as_deref()
                        .is_none_or(|end| key.as_slice() < end)
                });
        let started_with_cursor = cursor.is_some();
        let mut wrapped = false;
        let mut skipping_non_buckets = false;

        while remaining_prune > 0 && remaining_scan > 0 {
            let max_chunk = prune_batch_limit.min(remaining_prune);
            let page_limit = if skipping_non_buckets {
                max_chunk
                    .clamp(SKIP_NON_BUCKET_SCAN_LIMIT, volume::tree::MAX_SCAN)
                    .min(remaining_scan)
            } else {
                max_chunk.min(remaining_scan)
            };
            let page = match self.store.snapshot().and_then(|snap| {
                snap.scan_prefix_until(
                    resolution.prefix(),
                    cursor.as_deref(),
                    end_exclusive.as_deref(),
                    page_limit,
                )
            }) {
                Ok(page) => page,
                Err(err) if is_transient(&err) => break,
                Err(err) => return Err(err),
            };
            if page.entries.is_empty() {
                cursor = None;
                if started_with_cursor && !wrapped {
                    wrapped = true;
                    skipping_non_buckets = false;
                    continue;
                }
                break;
            }
            let mut chunk: Vec<(u64, &str, &[u8])> = Vec::with_capacity(max_chunk);
            let mut scanned = 0usize;
            let mut truncated_cursor: Option<Vec<u8>> = None;
            for (key, _) in &page.entries {
                scanned += 1;
                if let Some((ts, metric)) = decode_rollup_key_ref(resolution, key)
                    && ts <= cutoff_ms
                {
                    chunk.push((ts, metric, key.as_slice()));
                    if chunk.len() == max_chunk {
                        if scanned < page.entries.len() {
                            truncated_cursor = Some(key.clone());
                        }
                        break;
                    }
                }
            }
            remaining_scan = remaining_scan.saturating_sub(scanned);
            let next_cursor = truncated_cursor.or_else(|| page.next_cursor.clone());
            if chunk.is_empty() {
                // Preserve unrelated/non-bucket keys and advance past empty
                // decoded pages within the bounded per-tick scan budget.
                cursor = next_cursor;
                if cursor.is_none() {
                    if started_with_cursor && !wrapped {
                        wrapped = true;
                        skipping_non_buckets = false;
                        continue;
                    }
                    break;
                }
                skipping_non_buckets = true;
                continue;
            }
            skipping_non_buckets = false;
            if let Some(parent_target) = parent_resolution(resolution) {
                let live_parents = chunk
                    .iter()
                    .filter(|(ts, _, _)| {
                        !is_expired(parent_target, parent_target.align_ts(*ts), now_ms)
                    })
                    .map(|(ts, metric, _)| (*ts, *metric));
                match self
                    .stage_historical_bases(resolution, live_parents.clone())
                    .and_then(|()| self.stage_historical_bases(parent_target, live_parents))
                {
                    Ok(()) => {}
                    Err(err) if is_transient(&err) => break,
                    Err(err) => return Err(err),
                }
            }
            match self.commit_prune_chunk(resolution, now_ms, &chunk) {
                Ok(chunk_deleted) => deleted += chunk_deleted,
                Err(err) if is_transient(&err) => break,
                Err(err) => return Err(err),
            }
            remaining_prune = remaining_prune.saturating_sub(chunk.len());
            cursor = next_cursor;
            if cursor.is_none() {
                if started_with_cursor && !wrapped {
                    wrapped = true;
                    skipping_non_buckets = false;
                    continue;
                }
                break;
            }
        }
        self.prune_cursors.lock()[cursor_slot] = cursor;
        Ok(deleted)
    }

    fn commit_prune_chunk(
        &self,
        resolution: RollupResolution,
        now_ms: u64,
        chunk: &[(u64, &str, &[u8])],
    ) -> Result<usize> {
        let Some(parent_target) = parent_resolution(resolution) else {
            // Top-tier (1h) expiry has no parent accumulator: route deletes
            // through the unconditional pure-KV WAL commit path.
            let (batch, count) = {
                let snap = self.store.snapshot()?;
                let mut batch = KvBatch::default();
                let mut count = 0usize;
                for &(ts, metric, source_key) in chunk {
                    if snap
                        .get_with(source_key, |bytes| {
                            decode_checked_bucket(bytes, resolution, ts, metric)
                        })?
                        .is_none()
                    {
                        continue;
                    }
                    batch.delete(source_key.to_vec());
                    delete_row_aux_keys(&mut batch, resolution, ts, metric);
                    count += 1;
                }
                (batch, count)
            };
            #[cfg(test)]
            if let Some(hook) = self.test_before_prune_commit.lock().take() {
                hook();
            }
            let _ = self.commit_kv_batch(&batch)?;
            return Ok(count);
        };

        self.run_kv_cas_with_before_commit(
            |snap| {
                let mut batch = KvBatch::default();
                let mut deleted = 0usize;
                let mut live_groups: BTreeMap<(u64, &str), BTreeSet<u64>> = BTreeMap::new();
                let mut expired_parent_rows: Vec<(u64, &str, &[u8])> = Vec::new();

                for &(ts, metric, source_key) in chunk {
                    let parent_start = parent_target.align_ts(ts);
                    if is_expired(parent_target, parent_start, now_ms) {
                        expired_parent_rows.push((ts, metric, source_key));
                    } else {
                        live_groups
                            .entry((parent_start, metric))
                            .or_default()
                            .insert(ts);
                    }
                }

                for (ts, metric, source_key) in expired_parent_rows {
                    if snap
                        .get_with(source_key, |bytes| {
                            decode_checked_bucket(bytes, resolution, ts, metric)
                        })?
                        .is_none()
                    {
                        continue;
                    }
                    batch.delete(source_key.to_vec());
                    delete_row_aux_keys(&mut batch, resolution, ts, metric);
                    deleted += 1;
                }

                let mut checked_upper = BTreeSet::new();
                let mut dirty_upper = BTreeSet::new();
                for ((parent_start, metric), expiring_ts) in live_groups {
                    let window = Window {
                        source: resolution,
                        target: parent_target,
                        start: parent_start,
                        metric,
                    };
                    let base = window.load_staged_base_snap(snap, &mut batch)?;
                    let mut folded = base.unwrap_or_else(|| window.empty_base());
                    let mut live: Option<RollupBucket> = None;
                    let mut group_deleted = 0usize;

                    for slot in 0..slots(window.source, window.target) {
                        let Some(ts) = window
                            .start
                            .checked_add(slot as u64 * window.source.bucket_ms())
                        else {
                            break;
                        };
                        let key = encode_rollup_key(window.source, ts, metric);
                        let raw = snap.get_with(&key, |bytes| Ok(bytes.to_vec()))?;
                        if let Some(ref bytes) = raw {
                            let child = decode_checked_bucket(bytes, window.source, ts, metric)?;
                            if expiring_ts.contains(&ts) {
                                folded.merge(&child);
                                batch.delete(key.clone());
                                delete_row_aux_keys(&mut batch, resolution, ts, metric);
                                group_deleted += 1;
                            } else {
                                match &mut live {
                                    Some(acc) => acc.merge(&child),
                                    None => live = Some(window.normalize(child)),
                                }
                            }
                        }
                        batch.guard_observed(key, raw);
                    }

                    if group_deleted == 0 {
                        continue;
                    }
                    deleted += group_deleted;

                    batch.put(window.base_key()?, encode_bucket(&folded)?);
                    let parent_key = window.parent_key();
                    let old_parent_raw = window.read_parent(snap, &parent_key)?;
                    let mut merged = folded;
                    if let Some(children) = live {
                        merged.merge(&children);
                    }
                    let new_parent_bytes = encode_bucket(&merged)?;
                    if old_parent_raw.as_deref() != Some(new_parent_bytes.as_slice()) {
                        if let Some(upper) = Window::for_child(window.target, window.start, metric)
                        {
                            if checked_upper.insert((upper.start, upper.metric)) {
                                upper.load_staged_base_snap(snap, &mut batch)?;
                            }
                            if !is_expired(upper.target, upper.start, now_ms) {
                                dirty_upper.insert((upper.start, upper.metric));
                            }
                        }
                        batch.guard_observed(parent_key.clone(), old_parent_raw);
                        batch.put(parent_key, new_parent_bytes);
                    }
                }

                if let Some(upper_target) = parent_resolution(parent_target) {
                    for (upper_ts, metric) in dirty_upper {
                        if let Some(dirty_key) = encode_dirty_key(upper_target, upper_ts, metric) {
                            batch.put(dirty_key, Vec::new());
                        }
                    }
                }
                Ok((batch, deleted))
            },
            || {
                #[cfg(test)]
                if let Some(hook) = self.test_before_prune_commit.lock().take() {
                    hook();
                }
            },
        )
    }
}
