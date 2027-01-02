//! Deterministic allocation-bound coverage for parallel RS and LRC stripe fanout.
//!
//! Uses a dedicated counting `#[global_allocator]` and explicit worker-count entry
//! points (`FORCED_WORKERS = 4`) so that even on a 1-CPU host, the test deterministically
//! exercises multi-worker remote fanout on `model::exec::global_fanout_pool()` and proves
//! per-call heap allocations stay strictly bounded by
//! `O(worker_count * active_shards * STRIPE_CHUNK_BYTES)` independent of full stripe length.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::atomic::{AtomicUsize, Ordering},
};

use erasure::{ErasureCodec, LocalReconstructionCode, ReedSolomon};
use model::{Result, STRIPE_CHUNK_BYTES};

const FORCED_WORKERS: usize = 4;
const REMOTE_WORKERS: usize = FORCED_WORKERS - 1;
/// Fixed overhead allowance for Vec headers and `FanoutPool` per-window task dispatch.
const DISPATCH_OVERHEAD_BUDGET: usize = 256 * 1024;

struct CountingAlloc;

static ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);
static LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);
static PEAK_LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);

#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Delegates directly to the standard System allocator.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            let size = layout.size();
            ALLOC_BYTES.fetch_add(size, Ordering::Relaxed);
            let live = LIVE_BYTES.fetch_add(size, Ordering::Relaxed) + size;
            PEAK_LIVE_BYTES.fetch_max(live, Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE_BYTES.fetch_sub(layout.size(), Ordering::Relaxed);
        // SAFETY: Delegates directly to the standard System allocator.
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: Delegates directly to the standard System allocator.
        let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !new_ptr.is_null() {
            let old_size = layout.size();
            if new_size >= old_size {
                let delta = new_size - old_size;
                ALLOC_BYTES.fetch_add(delta, Ordering::Relaxed);
                let live = LIVE_BYTES.fetch_add(delta, Ordering::Relaxed) + delta;
                PEAK_LIVE_BYTES.fetch_max(live, Ordering::Relaxed);
            } else {
                LIVE_BYTES.fetch_sub(old_size - new_size, Ordering::Relaxed);
            }
        }
        new_ptr
    }
}

#[global_allocator]
static GLOBAL_ALLOC: CountingAlloc = CountingAlloc;

#[derive(Debug, Clone, Copy)]
struct AllocStats {
    allocated_bytes: usize,
    peak_delta_bytes: usize,
}

fn measure_alloc<T>(f: impl FnOnce() -> T) -> (T, AllocStats) {
    let start_alloc = ALLOC_BYTES.load(Ordering::SeqCst);
    let start_live = LIVE_BYTES.load(Ordering::SeqCst);
    PEAK_LIVE_BYTES.store(start_live, Ordering::SeqCst);
    let out = f();
    let end_alloc = ALLOC_BYTES.load(Ordering::SeqCst);
    let peak_live = PEAK_LIVE_BYTES.load(Ordering::SeqCst);
    (
        out,
        AllocStats {
            allocated_bytes: end_alloc.saturating_sub(start_alloc),
            peak_delta_bytes: peak_live.saturating_sub(start_live),
        },
    )
}

fn test_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut s = seed ^ 0x9E37_79B9_7F4A_7C15;
    let mut out = vec![0u8; len];
    for chunk in out.chunks_mut(8) {
        s ^= s >> 12;
        s ^= s << 25;
        s ^= s >> 27;
        let bytes = s.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
    out
}

fn min_remote_scratch_bytes(active_shards: usize) -> usize {
    REMOTE_WORKERS * active_shards * STRIPE_CHUNK_BYTES
}

fn bounded_scratch_budget(active_shards: usize) -> usize {
    min_remote_scratch_bytes(active_shards) + DISPATCH_OVERHEAD_BUDGET
}

fn assert_remote_fanout_bounded(label: &str, active_shards: usize, stats: AllocStats) {
    let min_scratch = min_remote_scratch_bytes(active_shards);
    let max_budget = bounded_scratch_budget(active_shards);
    assert!(
        stats.peak_delta_bytes >= min_scratch,
        "{label}: expected remote fanout scratch >= {min_scratch} B (proving {REMOTE_WORKERS} remote worker scratch sets ran), got {stats:?}"
    );
    assert!(
        stats.allocated_bytes > min_scratch,
        "{label}: expected per-window fanout dispatch allocations above {min_scratch} B, got {stats:?}"
    );
    assert!(
        stats.allocated_bytes <= max_budget && stats.peak_delta_bytes <= max_budget,
        "{label}: exceeded bounded scratch budget ({max_budget} B): {stats:?}"
    );
}

fn warm_up_fanout_pool() -> Result<()> {
    let rs = ReedSolomon::new(2, 1)?;
    let data = vec![vec![0x11u8; 256 * 1024]; 2];
    let mut parity = vec![vec![0u8; 256 * 1024]; 1];
    rs.encode_with_workers(&data, &mut parity, Some(FORCED_WORKERS))
}

fn measure_rs_pair(shard_len: usize) -> Result<(AllocStats, AllocStats)> {
    let rs = ReedSolomon::new(6, 3)?;
    let data: Vec<Vec<u8>> = (0..rs.data_shards())
        .map(|i| test_bytes(0x5253_A000 + i as u64, shard_len))
        .collect();
    let mut parity = vec![vec![0u8; shard_len]; rs.parity_shards()];
    let mut serial_parity = vec![vec![0u8; shard_len]; rs.parity_shards()];

    let (ser_res, ser_stats) =
        measure_alloc(|| rs.encode_with_workers(&data, &mut serial_parity, Some(1)));
    ser_res?;
    assert_eq!(
        ser_stats.allocated_bytes, 0,
        "serial RS encode must not allocate"
    );

    let (enc_res, enc_stats) =
        measure_alloc(|| rs.encode_with_workers(&data, &mut parity, Some(FORCED_WORKERS)));
    enc_res?;
    assert_eq!(parity, serial_parity);

    let mut present = vec![true; rs.total_shards()];
    present[0] = false;
    present[3] = false;
    present[6] = false;
    let plan = rs.plan_reconstruct(&present)?;
    let (_, c) = measure_alloc(|| std::hint::black_box((rs.clone(), plan.clone())));
    assert_eq!(c.allocated_bytes, 0);

    let mut shards = data.clone();
    shards.extend(parity.clone());
    shards[0].fill(0x5A);
    shards[3].fill(0x5A);
    shards[6].fill(0x5A);

    let (rec_res, rec_stats) = measure_alloc(|| {
        rs.reconstruct_with_plan_workers(&plan, &mut shards, Some(FORCED_WORKERS))
    });
    rec_res?;

    assert_eq!(shards[0], data[0]);
    assert_eq!(shards[3], data[3]);
    assert_eq!(shards[6], parity[0]);

    Ok((enc_stats, rec_stats))
}

fn measure_lrc_triple(shard_len: usize) -> Result<(AllocStats, AllocStats, AllocStats)> {
    let lrc = LocalReconstructionCode::new(6, 2, 2)?;
    let data: Vec<Vec<u8>> = (0..lrc.data_shards())
        .map(|i| test_bytes(0x4C52_A000 + i as u64, shard_len))
        .collect();
    let mut parity = vec![vec![0u8; shard_len]; lrc.parity_shards()];
    let mut serial_parity = vec![vec![0u8; shard_len]; lrc.parity_shards()];

    let (ser_res, ser_stats) =
        measure_alloc(|| lrc.encode_with_workers(&data, &mut serial_parity, Some(1)));
    ser_res?;
    assert_eq!(
        ser_stats.allocated_bytes, 0,
        "serial LRC encode must not allocate"
    );

    let (enc_res, enc_stats) =
        measure_alloc(|| lrc.encode_with_workers(&data, &mut parity, Some(FORCED_WORKERS)));
    enc_res?;
    assert_eq!(parity, serial_parity);

    let mut all_shards = data;
    all_shards.extend(parity);

    let peer_indices = lrc.local_repair_inputs(2)?;
    let peers: Vec<&[u8]> = peer_indices
        .iter()
        .map(|&idx| all_shards[idx].as_slice())
        .collect();
    let mut local_dst = vec![0u8; shard_len];
    let (local_res, local_stats) = measure_alloc(|| {
        lrc.reconstruct_local_with_workers(2, &peers, &mut local_dst, Some(FORCED_WORKERS))
    });
    local_res?;
    assert_eq!(local_dst, all_shards[2]);

    let mut present = vec![true; lrc.total_shards()];
    present[0] = false;
    present[3] = false;
    present[6] = false;
    present[8] = false;
    let plan = lrc.plan_reconstruct(&present)?;
    let (_, c) = measure_alloc(|| std::hint::black_box((lrc.clone(), plan.clone())));
    assert_eq!(c.allocated_bytes, 0);

    let mut shards = all_shards.clone();
    for &idx in &[0usize, 3, 6, 8] {
        shards[idx].fill(0x3C);
    }
    let (rec_res, rec_stats) = measure_alloc(|| {
        lrc.reconstruct_with_plan_workers(&plan, &mut shards, Some(FORCED_WORKERS))
    });
    rec_res?;
    assert_eq!(shards, all_shards);

    Ok((enc_stats, local_stats, rec_stats))
}

#[test]
fn large_stripe_fanout_allocations_are_bounded_and_length_independent() -> Result<()> {
    // Warm up the global fanout pool once before taking allocation measurements.
    warm_up_fanout_pool()?;

    let small_len = 1024 * 1024 + 137;
    let large_len = 4 * 1024 * 1024 + 137;

    let (rs_enc_1m, rs_rec_1m) = measure_rs_pair(small_len)?;
    let (rs_enc_4m, rs_rec_4m) = measure_rs_pair(large_len)?;

    assert_remote_fanout_bounded("RS(6,3) 1 MiB encode", 9, rs_enc_1m);
    assert_remote_fanout_bounded("RS(6,3) 4 MiB encode", 9, rs_enc_4m);
    assert_remote_fanout_bounded("RS(6,3) 1 MiB reconstruct", 9, rs_rec_1m);
    assert_remote_fanout_bounded("RS(6,3) 4 MiB reconstruct", 9, rs_rec_4m);
    assert!(
        rs_enc_4m.peak_delta_bytes <= rs_enc_1m.peak_delta_bytes + 64 * 1024,
        "RS encode peak scratch grew with stripe length: 1 MiB={rs_enc_1m:?}, 4 MiB={rs_enc_4m:?}"
    );
    assert!(
        rs_rec_4m.peak_delta_bytes <= rs_rec_1m.peak_delta_bytes + 64 * 1024,
        "RS reconstruct peak scratch grew with stripe length: 1 MiB={rs_rec_1m:?}, 4 MiB={rs_rec_4m:?}"
    );

    let (lrc_enc_1m, lrc_local_1m, lrc_rec_1m) = measure_lrc_triple(small_len)?;
    let (lrc_enc_4m, lrc_local_4m, lrc_rec_4m) = measure_lrc_triple(large_len)?;

    assert_remote_fanout_bounded("LRC(6,2,2) 1 MiB encode", 10, lrc_enc_1m);
    assert_remote_fanout_bounded("LRC(6,2,2) 4 MiB encode", 10, lrc_enc_4m);
    assert_remote_fanout_bounded("LRC(6,2,2) 1 MiB local XOR", 4, lrc_local_1m);
    assert_remote_fanout_bounded("LRC(6,2,2) 4 MiB local XOR", 4, lrc_local_4m);
    assert_remote_fanout_bounded("LRC(6,2,2) 1 MiB reconstruct", 10, lrc_rec_1m);
    assert_remote_fanout_bounded("LRC(6,2,2) 4 MiB reconstruct", 10, lrc_rec_4m);
    assert!(
        lrc_enc_4m.peak_delta_bytes <= lrc_enc_1m.peak_delta_bytes + 64 * 1024,
        "LRC encode peak scratch grew with stripe length: 1 MiB={lrc_enc_1m:?}, 4 MiB={lrc_enc_4m:?}"
    );
    assert!(
        lrc_local_4m.peak_delta_bytes <= lrc_local_1m.peak_delta_bytes + 64 * 1024,
        "LRC local XOR peak scratch grew with stripe length: 1 MiB={lrc_local_1m:?}, 4 MiB={lrc_local_4m:?}"
    );
    assert!(
        lrc_rec_4m.peak_delta_bytes <= lrc_rec_1m.peak_delta_bytes + 64 * 1024,
        "LRC reconstruct peak scratch grew with stripe length: 1 MiB={lrc_rec_1m:?}, 4 MiB={lrc_rec_4m:?}"
    );
    Ok(())
}
