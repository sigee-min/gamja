//! `TelemetryRollupStore` downsampling and historical baseline staging methods.

use super::{
    MAX_DOWNSAMPLE_WINDOWS_PER_TICK, Window,
    cost::{base_init_cost, recompute_cost},
    dirty_prefix, encode_dirty_key, parent_resolution,
    window::AggregateStats,
};
use crate::telemetry_rollup::{
    DownsampleReport, RollupResolution, TelemetryRollupStore,
    storage::KvBatch,
    types::{decode_prefixed_key, is_expired},
};
use model::Result;
use std::collections::BTreeSet;
use volume::{budget::WriteCost, fault::is_transient};

impl TelemetryRollupStore {
    pub(in super::super) fn downsample_and_prune_inner(
        &self,
        now_ms: u64,
    ) -> Result<DownsampleReport> {
        let mut report = DownsampleReport::default();
        let flush = self.flush_pending_inner()?;
        report.flushed_1m = flush.flushed_to_store;
        report.spilled_to_ring = flush.spilled_to_ring;
        report.dropped_indeterminate = flush.dropped_indeterminate;
        report.corrupt_ring_envelopes = flush.corrupt_ring_envelopes;

        if self.store.is_fenced() || self.store.is_draining() {
            return Ok(report);
        }

        let Some(stats_5m) = self.aggregate_dirty_windows(
            RollupResolution::OneMinute,
            RollupResolution::FiveMinutes,
            now_ms,
        )?
        else {
            return Ok(report);
        };
        report.visited_5m_windows = stats_5m.visited_windows;
        report.visited_source_rows += stats_5m.visited_source_rows;
        report.written_5m = stats_5m.written;

        let Some(stats_1h) = self.aggregate_dirty_windows(
            RollupResolution::FiveMinutes,
            RollupResolution::OneHour,
            now_ms,
        )?
        else {
            return Ok(report);
        };
        report.visited_1h_windows = stats_1h.visited_windows;
        report.visited_source_rows += stats_1h.visited_source_rows;
        report.written_1h = stats_1h.written;

        #[cfg(test)]
        if let Some(hook) = self.test_before_prune.lock().take() {
            hook();
        }

        report.pruned_1m = self.prune_resolution(RollupResolution::OneMinute, now_ms)?;
        report.pruned_5m = self.prune_resolution(RollupResolution::FiveMinutes, now_ms)?;
        report.pruned_1h = self.prune_resolution(RollupResolution::OneHour, now_ms)?;
        Ok(report)
    }

    /// Stage missing historical baselines for `source -> parent` windows in
    /// individually affordable atomic pure-KV commits before mutating children.
    /// Drops the scanning snapshot before committing so `max_read_views == 1`
    /// is always respected.
    pub(in super::super) fn stage_historical_bases<'a>(
        &self,
        source: RollupResolution,
        windows: impl IntoIterator<Item = (u64, &'a str)>,
    ) -> Result<()> {
        self.stage_historical_bases_counted(source, windows, &mut 0)
    }

    fn stage_historical_bases_counted<'a>(
        &self,
        source: RollupResolution,
        windows: impl IntoIterator<Item = (u64, &'a str)>,
        visited_source_rows: &mut usize,
    ) -> Result<()> {
        let Some(target) = parent_resolution(source) else {
            return Ok(());
        };
        let mut unique: BTreeSet<(u64, &'a str)> = BTreeSet::new();
        for (ts, metric) in windows {
            unique.insert((target.align_ts(ts), metric));
        }
        if unique.is_empty() {
            return Ok(());
        }
        let missing: Vec<(u64, &'a str)> = {
            let snap = self.store.snapshot()?;
            let mut missing = Vec::new();
            for (start, metric) in unique {
                let window = Window {
                    source,
                    target,
                    start,
                    metric,
                };
                let has_base = snap.get_with(&window.base_key()?, |_| Ok(()))?.is_some();
                if !has_base && snap.get_with(&window.parent_key(), |_| Ok(()))?.is_some() {
                    missing.push((start, metric));
                }
            }
            missing
        };
        if missing.is_empty() {
            return Ok(());
        }
        let batch_limit =
            self.rollup_batch_limit(base_init_cost(source, target), WriteCost::default());
        for chunk in missing.chunks(batch_limit) {
            self.run_kv_cas(|snap| {
                let mut batch = KvBatch::default();
                for &(start, metric) in chunk {
                    let window = Window {
                        source,
                        target,
                        start,
                        metric,
                    };
                    window.stage_historical_base(snap, &mut batch, visited_source_rows)?;
                }
                Ok((batch, ()))
            })?;
        }
        Ok(())
    }

    /// Stream only newly changed windows from `dirty/{5m,1h}/`, bounded by
    /// [`MAX_DOWNSAMPLE_WINDOWS_PER_TICK`] and batch write limits.
    /// Returns `Ok(None)` when a transient store outage/congestion aborts background work.
    fn aggregate_dirty_windows(
        &self,
        source: RollupResolution,
        target: RollupResolution,
        now_ms: u64,
    ) -> Result<Option<AggregateStats>> {
        let Some(prefix) = dirty_prefix(target) else {
            return Ok(Some(AggregateStats::default()));
        };
        let batch_limit =
            self.rollup_batch_limit(recompute_cost(source, target), WriteCost::default());
        let mut stats = AggregateStats::default();
        let mut remaining = MAX_DOWNSAMPLE_WINDOWS_PER_TICK;
        let mut cursor: Option<Vec<u8>> = None;

        while remaining > 0 {
            let page_limit = batch_limit.min(remaining);
            let page = match self
                .store
                .snapshot()
                .and_then(|snap| snap.scan_prefix(prefix, cursor.as_deref(), page_limit))
            {
                Ok(page) => page,
                Err(err) if is_transient(&err) => return Ok(None),
                Err(err) => return Err(err),
            };
            if page.entries.is_empty() {
                break;
            }
            let page_len = page.entries.len();
            let mut live_targets: Vec<(u64, &str, &[u8])> = Vec::with_capacity(page_len);
            let mut expired_keys: Vec<&[u8]> = Vec::new();
            for (key, _) in &page.entries {
                if let Some((target_ts, metric)) = decode_prefixed_key(prefix, key) {
                    if is_expired(target, target_ts, now_ms) {
                        expired_keys.push(key.as_slice());
                    } else {
                        live_targets.push((target_ts, metric, key.as_slice()));
                    }
                } else {
                    expired_keys.push(key.as_slice());
                }
            }
            let result =
                self.recompute_dirty_page(source, target, now_ms, &live_targets, &expired_keys);
            match result {
                Ok(page_stats) => {
                    stats.visited_windows += page_stats.visited_windows;
                    stats.visited_source_rows += page_stats.visited_source_rows;
                    stats.written += page_stats.written;
                }
                Err(err) if is_transient(&err) => return Ok(None),
                Err(err) => return Err(err),
            }
            remaining = remaining.saturating_sub(page_len);
            cursor = page.next_cursor.clone();
            if cursor.is_none() {
                break;
            }
        }
        Ok(Some(stats))
    }

    fn recompute_dirty_page(
        &self,
        source: RollupResolution,
        target: RollupResolution,
        now_ms: u64,
        live_targets: &[(u64, &str, &[u8])],
        expired_keys: &[&[u8]],
    ) -> Result<AggregateStats> {
        if live_targets.is_empty() {
            if !expired_keys.is_empty() {
                let mut batch = KvBatch::default();
                for key in expired_keys {
                    batch.delete((*key).to_vec());
                }
                let _ = self.commit_kv_batch(&batch)?;
            }
            return Ok(AggregateStats::default());
        }
        let mut visited_source_rows = 0usize;
        self.stage_historical_bases_counted(
            source,
            live_targets.iter().map(|(ts, metric, _)| (*ts, *metric)),
            &mut visited_source_rows,
        )?;
        self.stage_historical_bases_counted(
            target,
            live_targets.iter().map(|(ts, metric, _)| (*ts, *metric)),
            &mut visited_source_rows,
        )?;
        let mut visited_windows = 0usize;
        let written = self.run_kv_cas(|snap| {
            let mut batch = KvBatch::default();
            let mut checked_upper = BTreeSet::new();
            let mut dirty_upper = BTreeSet::new();
            let mut count = 0usize;
            for &(target_ts, metric, dirty_key) in live_targets {
                visited_windows += 1;
                let window = Window {
                    source,
                    target,
                    start: target_ts,
                    metric,
                };
                if window.stage_recompute(
                    snap,
                    &mut batch,
                    &mut checked_upper,
                    &mut dirty_upper,
                    now_ms,
                    &mut visited_source_rows,
                )? {
                    count += 1;
                }
                batch.delete(dirty_key.to_vec());
            }
            for &(upper_ts, metric) in &dirty_upper {
                if let Some(upper_target) = parent_resolution(target)
                    && let Some(dirty_key) = encode_dirty_key(upper_target, upper_ts, metric)
                {
                    batch.put(dirty_key, Vec::new());
                }
            }
            for key in expired_keys {
                batch.delete((*key).to_vec());
            }
            Ok((batch, count))
        })?;
        Ok(AggregateStats {
            visited_windows,
            visited_source_rows,
            written,
        })
    }
}
