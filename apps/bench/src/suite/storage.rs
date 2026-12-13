//! `crates/volume` + `crates/pool` concurrent small-object, large-blob, and write-approval coalescing benchmarks.

use super::{BenchMetric, summarize_metric};
use crate::{
    Result,
    metrics::Series,
    settings::Args,
    vector::data::{Rng, nanos},
};
use model::{DatasetId, Error, ObjectCondition};
use std::{
    fs,
    io::Cursor,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use volume::{Store, device::Group};

const DATASET: DatasetId = DatasetId(1);
const SMALL_BYTES: usize = 4 * 1024;
const LARGE_BYTES: usize = 256 * 1024;
const THREADS: usize = 4;

fn fill_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut rng = Rng::new(seed);
    let mut out = vec![0u8; len];
    for chunk in out.chunks_mut(8) {
        let b = rng.next_u64().to_le_bytes();
        let n = chunk.len();
        chunk.copy_from_slice(&b[..n]);
    }
    out
}

pub(super) fn run(
    args: &Args,
    branch_frame_format: contracts::branch::BranchFrameFormatSource,
) -> Result<Vec<BenchMetric>> {
    let dir = args.directory.join("storage");
    fs::create_dir(&dir)?;

    let mut out = Vec::with_capacity(8);
    out.extend(bench_pool_objects(args, &dir)?);
    out.push(bench_write_approval_coalescing(args, &dir)?);
    out.extend(super::table_concurrent::table_concurrent_put_get(
        args,
        &dir,
        branch_frame_format,
    )?);
    Ok(out)
}

struct ApprovalWorkers {
    runtime: Arc<pool::approval::Runtime>,
    stopping: Arc<AtomicBool>,
    handles: Vec<thread::JoinHandle<()>>,
}

impl ApprovalWorkers {
    fn start(runtime: &Arc<pool::approval::Runtime>, count: usize) -> Self {
        let stopping = Arc::new(AtomicBool::new(false));
        let mut handles: Vec<thread::JoinHandle<()>> = (0..count)
            .map(|_| {
                let rt = Arc::clone(runtime);
                thread::spawn(move || {
                    while !rt.is_closed_and_idle().unwrap_or(true) {
                        match rt.dispatch_batch(Duration::from_millis(10)) {
                            Ok(n) if n > 0 => {
                                if rt
                                    .pending_status()
                                    .is_ok_and(|s| s.max_occupied() >= s.max_lane / 2)
                                {
                                    rt.notify_checkpoint();
                                }
                            }
                            Ok(_) => {
                                if rt
                                    .pending_status()
                                    .is_ok_and(|s| s.max_occupied() >= s.max_lane / 2)
                                {
                                    rt.notify_checkpoint();
                                }
                            }
                            Err(Error::OutcomeUnknown(_)) => break,
                            Err(_) => break,
                        }
                    }
                })
            })
            .collect();
        let ck_rt = Arc::clone(runtime);
        let ck_stop = Arc::clone(&stopping);
        handles.push(thread::spawn(move || {
            let batch = ck_rt.checkpoint_batch_limit();
            loop {
                let pending = ck_rt.pending_status().map(|s| s.total).unwrap_or(0);
                if pending > 0 {
                    if matches!(ck_rt.checkpoint(batch), Ok(n) if n > 0) {
                        continue;
                    }
                } else if ck_stop.load(Ordering::Acquire) {
                    break;
                }
                let _ = ck_rt.wait_checkpoint(Duration::from_millis(10));
            }
        }));
        Self {
            runtime: Arc::clone(runtime),
            stopping,
            handles,
        }
    }

    fn stop(self) {
        let _ = self.runtime.close_admission();
        self.stopping.store(true, Ordering::Release);
        self.runtime.notify_checkpoint();
        for h in self.handles {
            let _ = h.join();
        }
    }
}

fn bench_pool_objects(args: &Args, dir: &std::path::Path) -> Result<Vec<BenchMetric>> {
    let img = dir.join("pool.img");
    let mut limits = args.settings.native_limits()?;
    limits.max_read_views = limits.max_read_views.max(32);
    limits.max_write_waiters = limits.max_write_waiters.max(32);
    drop(pool::Pool::create_image(
        &img,
        args.settings.capacity_bytes,
        limits.clone(),
    )?);
    let runtime = pool::approval::Owner::open_for_serving(&[img], limits)?.into_runtime();
    let workers = ApprovalWorkers::start(&runtime, 2);
    let objects = runtime.user_objects();

    let small_per_thread = (args.settings.iterations / 2).clamp(16, 128);
    let small_payload = Arc::new(fill_bytes(args.settings.seed ^ 0x534D_414C, SMALL_BYTES));

    // 1) Concurrent small-object PUT (exercises SharedPool write-approval coalescing)
    let wall = Instant::now();
    let put_samples: Vec<Vec<(u64, bool)>> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(THREADS);
        for tid in 0..THREADS {
            let svc = Arc::clone(&objects);
            let payload = Arc::clone(&small_payload);
            handles.push(scope.spawn(move || {
                let mut local = Vec::with_capacity(small_per_thread);
                for op in 0..small_per_thread {
                    let key = format!("small/{tid:02}/{op:06}");
                    let t0 = Instant::now();
                    let ok = svc
                        .put_object_bytes(DATASET, &key, &payload, ObjectCondition::Any, b"meta")
                        .is_ok();
                    local.push((nanos(t0), ok));
                }
                local
            }));
        }
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_default())
            .collect()
    });
    let small_put_elapsed = nanos(wall);
    let mut small_put_series = Series::new(THREADS * small_per_thread);
    for local in put_samples {
        for (dt, ok) in local {
            small_put_series.push(dt, if ok { SMALL_BYTES as u64 } else { 0 }, ok);
        }
    }

    // 2) Concurrent small-object GET
    let wall = Instant::now();
    let get_samples: Vec<Vec<(u64, bool)>> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(THREADS);
        for tid in 0..THREADS {
            let svc = Arc::clone(&objects);
            handles.push(scope.spawn(move || {
                let mut local = Vec::with_capacity(small_per_thread);
                let mut buf = Vec::with_capacity(SMALL_BYTES);
                for op in 0..small_per_thread {
                    let key = format!("small/{tid:02}/{op:06}");
                    buf.clear();
                    let t0 = Instant::now();
                    let ok = svc
                        .head_object(DATASET, &key)
                        .and_then(|info| svc.get_range(&info, 0, info.size, &mut buf))
                        .is_ok()
                        && buf.len() == SMALL_BYTES;
                    local.push((nanos(t0), ok));
                }
                local
            }));
        }
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_default())
            .collect()
    });
    let small_get_elapsed = nanos(wall);
    let mut small_get_series = Series::new(THREADS * small_per_thread);
    for local in get_samples {
        for (dt, ok) in local {
            small_get_series.push(dt, if ok { SMALL_BYTES as u64 } else { 0 }, ok);
        }
    }

    // 3) Large-blob PUT (256 KiB)
    let large_iters = (args.settings.iterations / 4).clamp(8, 64);
    let large_payload = fill_bytes(args.settings.seed ^ 0x4C41_5247, LARGE_BYTES);
    let mut large_put_series = Series::new(large_iters);
    let wall = Instant::now();
    for i in 0..large_iters {
        let key = format!("large/{i:06}");
        let mut cursor = Cursor::new(large_payload.as_slice());
        let t0 = Instant::now();
        let ok = objects
            .put_object(DATASET, &key, &mut cursor, ObjectCondition::Any, b"meta")
            .is_ok();
        large_put_series.push(nanos(t0), if ok { LARGE_BYTES as u64 } else { 0 }, ok);
    }
    let large_put_elapsed = nanos(wall);

    // 4) Large-blob GET (256 KiB)
    let mut large_get_series = Series::new(large_iters);
    let mut read_buf = Vec::with_capacity(LARGE_BYTES);
    let wall = Instant::now();
    for i in 0..large_iters {
        let key = format!("large/{i:06}");
        read_buf.clear();
        let t0 = Instant::now();
        let ok = objects
            .head_object(DATASET, &key)
            .and_then(|info| objects.get_range(&info, 0, info.size, &mut read_buf))
            .is_ok()
            && read_buf.len() == LARGE_BYTES;
        large_get_series.push(nanos(t0), if ok { LARGE_BYTES as u64 } else { 0 }, ok);
    }
    let large_get_elapsed = nanos(wall);
    workers.stop();

    Ok(vec![
        summarize_metric(
            "storage",
            "pool_small_put_4k_4t_approval",
            small_put_series,
            small_put_elapsed,
            1,
            Some(SMALL_BYTES as u64),
        ),
        summarize_metric(
            "storage",
            "pool_small_get_4k_4t",
            small_get_series,
            small_get_elapsed,
            1,
            Some(SMALL_BYTES as u64),
        ),
        summarize_metric(
            "storage",
            "pool_large_put_256k",
            large_put_series,
            large_put_elapsed,
            1,
            Some(LARGE_BYTES as u64),
        ),
        summarize_metric(
            "storage",
            "pool_large_get_256k",
            large_get_series,
            large_get_elapsed,
            1,
            Some(LARGE_BYTES as u64),
        ),
    ])
}

fn bench_write_approval_coalescing(args: &Args, dir: &std::path::Path) -> Result<BenchMetric> {
    let img = dir.join("overlay_coalesce.img");
    let group = Group::create_image(&img, args.settings.capacity_bytes)?;
    let store = Arc::new(Store::new(group, args.settings.native_limits()?)?);
    let ops_per_thread = args.settings.iterations.clamp(32, 256);
    let val = Arc::new(fill_bytes(args.settings.seed ^ 0xC0A1_E5CE, 128));

    let wall = Instant::now();
    let results: Vec<Vec<(u64, bool)>> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(THREADS);
        for tid in 0..THREADS {
            let s = Arc::clone(&store);
            let v = Arc::clone(&val);
            handles.push(scope.spawn(move || {
                let mut local = Vec::with_capacity(ops_per_thread);
                for op in 0..ops_per_thread {
                    let key = format!("coalesce/{tid:02}/{op:08}").into_bytes();
                    let t0 = Instant::now();
                    let ok = s.put_kv(&key, &v).is_ok();
                    local.push((nanos(t0), ok));
                }
                local
            }));
        }
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_default())
            .collect()
    });
    let elapsed = nanos(wall);
    let mut series = Series::new(THREADS * ops_per_thread);
    for local in results {
        for (dt, ok) in local {
            series.push(dt, if ok { 128 } else { 0 }, ok);
        }
    }
    Ok(summarize_metric(
        "storage",
        "volume_overlay_coalesce_4t",
        series,
        elapsed,
        1,
        Some(128),
    ))
}
