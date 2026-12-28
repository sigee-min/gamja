use crate::{
    Result,
    metrics::Series,
    settings::Args,
    vector::data::{LatencySummary, fill_bytes, nanos, summarize_series},
};
use serde::Serialize;
use std::{fs, sync::Arc, time::Instant};
use volume::{KvOp, Store, device::Group};

#[derive(Serialize)]
pub struct KvPhaseReport {
    pub count: usize,
    pub latency: LatencySummary,
}

#[derive(Serialize)]
pub struct NegativeLookupReport {
    pub count: usize,
    pub prefix_filter_false_positives: u64,
    pub latency: LatencySummary,
}

#[derive(Serialize)]
pub struct GroupCommitReport {
    pub threads: usize,
    pub ops_per_thread: usize,
    pub total_ops: usize,
    pub elapsed_ns: u64,
    pub ops_per_sec: f64,
    pub latency: LatencySummary,
}

#[derive(Serialize)]
pub struct KvBenchReport {
    pub format_version: u32,
    pub seed: u64,
    pub errors: u64,
    pub point_reads: KvPhaseReport,
    pub negative_lookups: NegativeLookupReport,
    pub overlay_group_commit: GroupCommitReport,
    pub reopen_verified_keys: usize,
}

fn fill_pattern(seed: u64, tag: u64, len: usize) -> Vec<u8> {
    fill_bytes(seed ^ tag.wrapping_mul(model::hash::SPLITMIX_GAMMA), len)
}

pub fn run(args: &Args) -> Result<KvBenchReport> {
    args.settings.validate()?;
    fs::create_dir(&args.directory)?;
    let store_dir = args.directory.join("store");
    fs::create_dir(&store_dir)?;
    let img_path = store_dir.join("kv.img");

    let group = Group::create_image(&img_path, args.settings.capacity_bytes)?;
    let store = Arc::new(Store::new(group, args.settings.native_limits()?)?);

    let n_keys = args.settings.iterations.clamp(200, 5000);
    let hot_keys: Vec<Vec<u8>> = (0..n_keys)
        .map(|i| format!("kv/hot/{i:08}").into_bytes())
        .collect();
    let hot_vals: Vec<Vec<u8>> = (0..n_keys)
        .map(|i| fill_pattern(args.settings.seed, i as u64, 256))
        .collect();

    for chunk_start in (0..n_keys).step_by(64) {
        let chunk_end = (chunk_start + 64).min(n_keys);
        let ops: Vec<KvOp<'_>> = (chunk_start..chunk_end)
            .map(|i| KvOp::Put(&hot_keys[i], &hot_vals[i]))
            .collect();
        store.commit_kv_ops(&ops, volume::DEFAULT_KV_COMMIT_TIMEOUT)?;
    }
    store.flush_delta_overlay()?;

    let mut errors = 0u64;
    let snap = store.snapshot()?;

    // Warm one lookup to prime caches
    let _ = snap.get(&hot_keys[0])?;

    let mut read_series = Series::new(n_keys);
    let read_wall = Instant::now();
    for i in 0..n_keys {
        let t0 = Instant::now();
        let res = snap.get(&hot_keys[i]);
        let dt = nanos(t0);
        match res {
            Ok(Some(val)) if val.as_slice() == hot_vals[i].as_slice() => {
                read_series.push(dt, hot_vals[i].len() as u64, true);
            }
            _ => {
                errors += 1;
                read_series.push(dt, 0, false);
            }
        }
    }
    let read_elapsed = nanos(read_wall);

    let miss_keys: Vec<Vec<u8>> = (0..n_keys)
        .map(|i| format!("kv/miss/{i:08}").into_bytes())
        .collect();
    let mut neg_series = Series::new(n_keys);
    let mut prefix_fp = 0u64;
    if snap.may_contain_prefix(b"kv/miss/") {
        prefix_fp += 1;
    }
    let neg_wall = Instant::now();
    for mk in &miss_keys {
        let t0 = Instant::now();
        let res = snap.get(mk);
        let dt = nanos(t0);
        match res {
            Ok(None) => neg_series.push(dt, 0, true),
            _ => {
                errors += 1;
                neg_series.push(dt, 0, false);
            }
        }
    }
    let neg_elapsed = nanos(neg_wall);
    drop(snap);

    let threads = 4usize;
    let ops_per_thread = args.settings.iterations.clamp(100, 1000);
    let gc_wall = Instant::now();
    let thread_results: Vec<(Vec<(u64, bool)>, u64)> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(threads);
        for tid in 0..threads {
            let store_ref = Arc::clone(&store);
            let seed = args.settings.seed;
            handles.push(scope.spawn(move || {
                let mut samples = Vec::with_capacity(ops_per_thread);
                let mut local_errs = 0u64;
                for op in 0..ops_per_thread {
                    let key = format!("kv/gc/{tid:02}/{op:08}").into_bytes();
                    let val = fill_pattern(seed, ((tid as u64) << 32) | (op as u64), 128);
                    let t0 = Instant::now();
                    let ok = store_ref.put_kv(&key, &val).is_ok();
                    let dt = nanos(t0);
                    if !ok {
                        local_errs += 1;
                    }
                    samples.push((dt, ok));
                }
                (samples, local_errs)
            }));
        }
        let mut out = Vec::with_capacity(threads);
        for h in handles {
            match h.join() {
                Ok(r) => out.push(r),
                Err(_) => out.push((Vec::new(), 1)),
            }
        }
        out
    });
    let gc_elapsed = nanos(gc_wall);

    let total_gc_ops = threads * ops_per_thread;
    let mut gc_series = Series::new(total_gc_ops);
    for (samples, local_errs) in thread_results {
        errors += local_errs;
        for (dt, ok) in samples {
            gc_series.push(dt, if ok { 128 } else { 0 }, ok);
        }
    }

    drop(store);
    let reopened = Store::open(&[img_path], args.settings.native_limits()?)?;
    let r_snap = reopened.snapshot()?;
    let mut reopen_verified_keys = 0usize;
    for i in 0..n_keys {
        match r_snap.get(&hot_keys[i])? {
            Some(v) if v.as_slice() == hot_vals[i].as_slice() => reopen_verified_keys += 1,
            _ => errors += 1,
        }
    }
    for tid in 0..threads {
        for op in 0..ops_per_thread {
            let key = format!("kv/gc/{tid:02}/{op:08}").into_bytes();
            let expected =
                fill_pattern(args.settings.seed, ((tid as u64) << 32) | (op as u64), 128);
            match r_snap.get(&key)? {
                Some(v) if v.as_slice() == expected.as_slice() => reopen_verified_keys += 1,
                _ => errors += 1,
            }
        }
    }

    let gc_secs = (gc_elapsed as f64) / 1e9;
    let gc_ops_per_sec = if gc_secs > 0.0 {
        (total_gc_ops as f64) / gc_secs
    } else {
        0.0
    };

    let report = KvBenchReport {
        format_version: 1,
        seed: args.settings.seed,
        errors,
        point_reads: KvPhaseReport {
            count: n_keys,
            latency: summarize_series(read_series, read_elapsed),
        },
        negative_lookups: NegativeLookupReport {
            count: n_keys,
            prefix_filter_false_positives: prefix_fp,
            latency: summarize_series(neg_series, neg_elapsed),
        },
        overlay_group_commit: GroupCommitReport {
            threads,
            ops_per_thread,
            total_ops: total_gc_ops,
            elapsed_ns: gc_elapsed,
            ops_per_sec: gc_ops_per_sec,
            latency: summarize_series(gc_series, gc_elapsed),
        },
        reopen_verified_keys,
    };

    let out_bytes = serde_json::to_vec_pretty(&report)?;
    model::fs::atomic_write(&args.directory.join("kv_result.json"), &out_bytes, None)?;
    Ok(report)
}

pub fn human(report: &KvBenchReport) {
    let pr = &report.point_reads.latency;
    println!(
        "[1] KV Point Reads (n={}): p50={:.3} us p99={:.3} us QPS={:.1}",
        report.point_reads.count,
        pr.p50_ns as f64 / 1e3,
        pr.p99_ns as f64 / 1e3,
        pr.qps
    );
    let nl = &report.negative_lookups.latency;
    println!(
        "[2] KV Negative Lookups (PrefixFilter, n={}, prefix_fp={}): p50={:.3} us p99={:.3} us QPS={:.1}",
        report.negative_lookups.count,
        report.negative_lookups.prefix_filter_false_positives,
        nl.p50_ns as f64 / 1e3,
        nl.p99_ns as f64 / 1e3,
        nl.qps
    );
    let gc = &report.overlay_group_commit;
    println!(
        "[3] OverlayWal Group Commit ({}T x {} ops = {}): {:.1} ops/s p50={:.3} ms p99={:.3} ms | reopen_verified={}",
        gc.threads,
        gc.ops_per_thread,
        gc.total_ops,
        gc.ops_per_sec,
        gc.latency.p50_ns as f64 / 1e6,
        gc.latency.p99_ns as f64 / 1e6,
        report.reopen_verified_keys
    );
}
