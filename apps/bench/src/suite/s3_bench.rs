//! `crates/s3` in-process `PutObject` and `GetObject` throughput & P99 benchmarks.

use super::{BenchMetric, summarize_metric};
use crate::{
    Result,
    metrics::Series,
    settings::Args,
    vector::data::{Rng, nanos},
};
use bytes::Bytes;
use model::{DatasetId, Error};
use std::{
    collections::HashMap as ObjectMap,
    fs,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Instant,
};
#[path = "../s3_fixture.rs"]
mod fixture;
const DIRECTORY_ERROR: &str = "bench static directory";
const BUCKET: &str = "bench-bucket";
const DATASET: DatasetId = DatasetId(7);
const ACCESS_KEY: &str = "AKBENCH0001";
const SECRET_KEY: &str = "SKBENCH0001SECRET";
const SMALL_BYTES: usize = 4 * 1024;
const MEDIUM_BYTES: usize = 64 * 1024;
const CONCURRENT_TASKS: usize = 8;

fn fill_payload(seed: u64, len: usize) -> Bytes {
    let mut rng = Rng::new(seed);
    let mut buf = vec![0u8; len];
    for chunk in buf.chunks_mut(8) {
        let b = rng.next_u64().to_le_bytes();
        let n = chunk.len();
        chunk.copy_from_slice(&b[..n]);
    }
    Bytes::from(buf)
}

struct BudgetCharge {
    used: Arc<AtomicUsize>,
    bytes: usize,
}

impl Drop for BudgetCharge {
    fn drop(&mut self) {
        self.used.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

fn bounded_memory_reserve(limit_bytes: usize) -> Arc<s3::MemoryReserve> {
    let used = Arc::new(AtomicUsize::new(0));
    Arc::new(move |bytes: usize| {
        let mut cur = used.load(Ordering::Acquire);
        loop {
            let next = cur
                .checked_add(bytes)
                .filter(|&n| n <= limit_bytes)
                .ok_or_else(|| Error::ResourceExhausted("bench memory budget exhausted".into()))?;
            match used.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    return Ok(Box::new(BudgetCharge {
                        used: Arc::clone(&used),
                        bytes,
                    }) as Box<dyn Send>);
                }
                Err(actual) => cur = actual,
            }
        }
    })
}

pub(super) fn run(args: &Args) -> Result<Vec<BenchMetric>> {
    let dir = args.directory.join("s3");
    fs::create_dir(&dir)?;

    let gateway = fixture::gateway(16, 64, Some(bounded_memory_reserve(64 * 1024 * 1024)))?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()?;

    let iters = args.settings.iterations.clamp(128, 1024);
    let payload_4k = fill_payload(args.settings.seed ^ 0x5333_0004, SMALL_BYTES);
    let payload_64k = fill_payload(args.settings.seed ^ 0x5333_0064, MEDIUM_BYTES);

    runtime.block_on(async {
        // Warmup
        for i in 0..8 {
            let k = format!("warm/{i}");
            let _ = fixture::put(&gateway, &k, payload_4k.clone()).await;
            let _ = fixture::drain(&gateway, &k, SMALL_BYTES).await;
        }

        // 1) In-process PutObject 4 KiB
        let mut put4k = Series::new(iters);
        let wall = Instant::now();
        for i in 0..iters {
            let key = format!("obj4k/{i:06}");
            let t0 = Instant::now();
            let ok = fixture::put(&gateway, &key, payload_4k.clone())
                .await
                .is_ok();
            put4k.push(nanos(t0), if ok { SMALL_BYTES as u64 } else { 0 }, ok);
        }
        let put4k_elapsed = nanos(wall);

        // 2) In-process GetObject 4 KiB (serial)
        let mut get4k = Series::new(iters);
        let wall = Instant::now();
        for i in 0..iters {
            let key = format!("obj4k/{:06}", i % iters);
            let t0 = Instant::now();
            let ok = fixture::drain(&gateway, &key, SMALL_BYTES).await.is_ok();
            get4k.push(nanos(t0), if ok { SMALL_BYTES as u64 } else { 0 }, ok);
        }
        let get4k_elapsed = nanos(wall);

        // 3) In-process GetObject 4 KiB (8 concurrent async tasks)
        let per_task = (iters / 2).clamp(32, 256);
        let wall = Instant::now();
        let mut tasks = Vec::with_capacity(CONCURRENT_TASKS);
        for tid in 0..CONCURRENT_TASKS {
            let gw = gateway.clone();
            tasks.push(tokio::spawn(async move {
                let mut local = Vec::with_capacity(per_task);
                for op in 0..per_task {
                    let key = format!("obj4k/{:06}", (tid * per_task + op) % iters);
                    let t0 = Instant::now();
                    let ok = fixture::drain(&gw, &key, SMALL_BYTES).await.is_ok();
                    local.push((nanos(t0), ok));
                }
                local
            }));
        }
        let mut get4k_conc = Series::new(CONCURRENT_TASKS * per_task);
        for handle in tasks {
            let local = handle.await.unwrap_or_default();
            for (dt, ok) in local {
                get4k_conc.push(dt, if ok { SMALL_BYTES as u64 } else { 0 }, ok);
            }
        }
        let get4k_conc_elapsed = nanos(wall);

        // 4) In-process PutObject 64 KiB
        let med_iters = (iters / 2).clamp(64, 512);
        let mut put64k = Series::new(med_iters);
        let wall = Instant::now();
        for i in 0..med_iters {
            let key = format!("obj64k/{i:06}");
            let t0 = Instant::now();
            let ok = fixture::put(&gateway, &key, payload_64k.clone())
                .await
                .is_ok();
            put64k.push(nanos(t0), if ok { MEDIUM_BYTES as u64 } else { 0 }, ok);
        }
        let put64k_elapsed = nanos(wall);

        // 5) In-process GetObject 64 KiB
        let mut get64k = Series::new(med_iters);
        let wall = Instant::now();
        for i in 0..med_iters {
            let key = format!("obj64k/{:06}", i % med_iters);
            let t0 = Instant::now();
            let ok = fixture::drain(&gateway, &key, MEDIUM_BYTES).await.is_ok();
            get64k.push(nanos(t0), if ok { MEDIUM_BYTES as u64 } else { 0 }, ok);
        }
        let get64k_elapsed = nanos(wall);

        Ok(vec![
            summarize_metric(
                "s3",
                "put_object_4k",
                put4k,
                put4k_elapsed,
                1,
                Some(SMALL_BYTES as u64),
            ),
            summarize_metric(
                "s3",
                "get_object_4k",
                get4k,
                get4k_elapsed,
                1,
                Some(SMALL_BYTES as u64),
            ),
            summarize_metric(
                "s3",
                "get_object_4k_8c",
                get4k_conc,
                get4k_conc_elapsed,
                1,
                Some(SMALL_BYTES as u64),
            ),
            summarize_metric(
                "s3",
                "put_object_64k",
                put64k,
                put64k_elapsed,
                1,
                Some(MEDIUM_BYTES as u64),
            ),
            summarize_metric(
                "s3",
                "get_object_64k",
                get64k,
                get64k_elapsed,
                1,
                Some(MEDIUM_BYTES as u64),
            ),
        ])
    })
}

#[test]
fn partial_read_releases_budget_on_drop() -> Result<()> {
    use futures_util::StreamExt;
    let limit = 64 * 1024 * 1024;
    let reserve = bounded_memory_reserve(limit);
    let gw = fixture::gateway(1, 8, Some(reserve.clone()))?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let len = 32 * MEDIUM_BYTES;
            fixture::put(&gw, "partial", fill_payload(1, len)).await?;
            let mut body = fixture::get(&gw, "partial").await?;
            let first = body.next().await.ok_or("empty body")??;
            assert!(first.len() < len);
            assert!(matches!(reserve(limit), Err(Error::ResourceExhausted(_))));
            drop(first);
            drop(body);
            gw.quiesce(std::time::Duration::from_secs(2)).await?;
            drop(reserve(limit)?);
            Ok(())
        })
}
