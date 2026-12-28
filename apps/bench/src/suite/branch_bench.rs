//! Branch history change-index drift discovery benchmark (`--suite --filter branch`).
//!
//! Compares discovering `10_000` post-base changes over `1_000_000` retained pre-base history
//! rows against discovering the same `10_000` changes on a `0`-pre-base baseline store (#1582).

use super::{BenchMetric, summarize_metric};
use crate::{Result, metrics::Series, settings::Args, vector::data::nanos};
use branch::keys::{
    HIST_GEN_MARKER, HIST_GEN_MARKER_VALUE, HistoryChangeKind, branch_hist_gen_key,
};
use std::{path::Path, time::Instant};
use volume::{DEFAULT_KV_COMMIT_TIMEOUT, KvOp, Limits, Store, device::Group};

const PRE_BASE_HISTORY_ROWS: usize = 1_000_000;
const POST_BASE_CHANGES: usize = 10_000;
const WRITE_BATCH_SIZE: usize = 4_000;
const SCAN_PAGE_LIMIT: usize = branch::MAX_CHANGE_SCAN_LIMIT;

fn open_bench_store(path: &Path, image_bytes: u64) -> Result<Store> {
    let group = Group::create_image(path, image_bytes)?;
    let limits = Limits {
        max_write_operations: WRITE_BATCH_SIZE + 16,
        max_write_bytes: 16 << 20,
        ..Limits::default()
    };
    Ok(Store::new(group, limits)?)
}

fn populate_hist_gen_entries(
    store: &Store,
    pre_base_rows: usize,
    post_base_rows: usize,
) -> Result<u64> {
    let put_val = HistoryChangeKind::Put.encode();
    let del_val = HistoryChangeKind::Delete.encode();
    let mut keys_buf = Vec::with_capacity(WRITE_BATCH_SIZE);
    let mut marker_written = false;
    let mut current_gen = 0u64;
    let mut write_phase = |mut remaining: usize, include_deletes: bool| -> Result<u64> {
        let mut row_id = 0u64;
        while remaining > 0 {
            let count = remaining.min(WRITE_BATCH_SIZE);
            current_gen += 1;
            keys_buf.clear();
            for _ in 0..count {
                let mut uk = [0u8; 12];
                uk[..4].copy_from_slice(b"row/");
                uk[4..].copy_from_slice(&row_id.to_be_bytes());
                keys_buf.push(branch_hist_gen_key(current_gen, &uk)?);
                row_id += 1;
            }
            let mut ops: Vec<KvOp<'_>> = Vec::with_capacity(count + 1);
            for (idx, k) in keys_buf.iter().enumerate() {
                let val = if include_deletes && idx % 5 == 0 {
                    &del_val
                } else {
                    &put_val
                };
                ops.push(KvOp::Put(k.as_slice(), val));
            }
            if !marker_written {
                ops.push(KvOp::Put(HIST_GEN_MARKER, &HIST_GEN_MARKER_VALUE));
                marker_written = true;
            }
            store.commit_kv_ops(&ops, DEFAULT_KV_COMMIT_TIMEOUT)?;
            remaining -= count;
        }
        Ok(current_gen)
    };
    let base_gen = write_phase(pre_base_rows, false)?;
    write_phase(post_base_rows, true)?;
    Ok(base_gen)
}

fn scan_all_post_base(store: &Store, base_gen: u64) -> Result<(usize, u64)> {
    let snap = store.snapshot()?;
    let mut discovered = 0usize;
    let mut keys_read = 0u64;
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let (page, stats) = branch::changed_since_counted(
            &snap,
            None,
            base_gen,
            cursor.as_deref(),
            SCAN_PAGE_LIMIT,
        )?;
        discovered += page.keys.len();
        keys_read += stats.index_keys_read;
        let Some(next) = page.next_cursor else {
            break;
        };
        cursor = Some(next);
    }
    Ok((discovered, keys_read))
}

fn measure_drift(
    name: &'static str,
    store: &Store,
    base_gen: u64,
    samples: usize,
) -> Result<BenchMetric> {
    for _ in 0..2 {
        let (discovered, keys_read) = scan_all_post_base(store, base_gen)?;
        if discovered != POST_BASE_CHANGES || keys_read != POST_BASE_CHANGES as u64 {
            return Err(format!(
                "{name}: unexpected warmup count discovered={discovered} keys_read={keys_read}"
            )
            .into());
        }
    }

    let mut series = Series::new(samples);
    let bytes_per_sample = (POST_BASE_CHANGES as u64).saturating_mul(29);
    let started = Instant::now();
    for _ in 0..samples {
        let t0 = Instant::now();
        let (discovered, keys_read) = scan_all_post_base(store, base_gen)?;
        let elapsed_ns = nanos(t0);
        let ok = discovered == POST_BASE_CHANGES && keys_read == POST_BASE_CHANGES as u64;
        series.push(elapsed_ns, bytes_per_sample, ok);
    }
    let elapsed_ns = nanos(started);
    Ok(summarize_metric(
        "branch",
        name,
        series,
        elapsed_ns,
        1,
        Some((POST_BASE_CHANGES as u64).saturating_mul(29)),
    ))
}

pub fn run(args: &Args) -> Result<Vec<BenchMetric>> {
    let samples = args.settings.iterations.clamp(5, 50);

    let baseline_path = args.directory.join("branch-drift-baseline.img");
    let baseline_store = open_bench_store(&baseline_path, 64 << 20)?;
    let baseline_base = populate_hist_gen_entries(&baseline_store, 0, POST_BASE_CHANGES)?;
    let baseline_metric = measure_drift(
        "drift_10k_baseline",
        &baseline_store,
        baseline_base,
        samples,
    )?;
    drop(baseline_store);
    let _ = std::fs::remove_file(&baseline_path);

    let million_path = args.directory.join("branch-drift-1m.img");
    let million_store = open_bench_store(&million_path, 512 << 20)?;
    let million_base =
        populate_hist_gen_entries(&million_store, PRE_BASE_HISTORY_ROWS, POST_BASE_CHANGES)?;
    let mut million_metric = measure_drift(
        "drift_10k_over_1m_history",
        &million_store,
        million_base,
        samples,
    )?;
    drop(million_store);
    let _ = std::fs::remove_file(&million_path);

    // Enforce the #1485 2x latency budget against the 0-pre-base baseline (with 1us floor).
    let budget_us = (baseline_metric.p50_us.max(1.0)) * 2.0;
    if million_metric.p50_us > budget_us {
        million_metric.errors = million_metric.errors.saturating_add(1);
    }

    Ok(vec![baseline_metric, million_metric])
}
