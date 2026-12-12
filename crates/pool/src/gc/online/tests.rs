use super::*;
use model::BandwidthBucket as TokenBucket;
use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

#[test]
fn adaptive_threshold_tiers_and_bandwidth_scaling_match_pressure_bands() {
    assert_eq!(
        AdaptiveThresholdTier::for_disk_usage_pct(0),
        AdaptiveThresholdTier::Normal
    );
    assert_eq!(
        AdaptiveThresholdTier::for_disk_usage_pct(74),
        AdaptiveThresholdTier::Normal
    );
    assert_eq!(AdaptiveThresholdTier::Normal.live_ratio_threshold_pct(), 50);
    assert_eq!(
        AdaptiveThresholdTier::for_disk_usage_pct(75),
        AdaptiveThresholdTier::Elevated
    );
    assert_eq!(
        AdaptiveThresholdTier::for_disk_usage_pct(84),
        AdaptiveThresholdTier::Elevated
    );
    assert_eq!(
        AdaptiveThresholdTier::Elevated.live_ratio_threshold_pct(),
        70
    );
    assert_eq!(
        AdaptiveThresholdTier::for_disk_usage_pct(85),
        AdaptiveThresholdTier::High
    );
    assert_eq!(
        AdaptiveThresholdTier::for_disk_usage_pct(100),
        AdaptiveThresholdTier::High
    );
    assert_eq!(AdaptiveThresholdTier::High.live_ratio_threshold_pct(), 85);

    // Normal uses lower background rate than Elevated/High while still throttled.
    let max_bw = 64 * 1024 * 1024;
    let normal_bw = AdaptiveThresholdTier::Normal.effective_bandwidth_bytes_per_sec(max_bw);
    let elevated_bw = AdaptiveThresholdTier::Elevated.effective_bandwidth_bytes_per_sec(max_bw);
    let high_bw = AdaptiveThresholdTier::High.effective_bandwidth_bytes_per_sec(max_bw);
    assert!(normal_bw < elevated_bw && elevated_bw < high_bw);
    assert_eq!(high_bw, max_bw);
}

#[test]
fn token_bucket_enforces_bandwidth_ceiling_and_respects_stop() -> Result<()> {
    let stop = AtomicBool::new(false);
    // 1 MiB/s rate with 64 KiB burst: consuming 192 KiB (burst + 128 KiB) must sleep >= 80ms.
    let mut bucket = TokenBucket::new(1024 * 1024, 64 * 1024);
    let deadline = Instant::now() + Duration::from_secs(5);
    let burst_sleep = bucket.acquire(64 * 1024, deadline, &stop)?;
    assert_eq!(burst_sleep, Duration::ZERO);
    let throttled_sleep = bucket.acquire(128 * 1024, deadline, &stop)?;
    assert!(
        throttled_sleep >= Duration::from_millis(80),
        "expected throttle sleep >= 80ms for 128 KiB @ 1 MiB/s, got {throttled_sleep:?}"
    );

    stop.store(true, Ordering::Release);
    assert!(matches!(
        bucket.acquire(4096, deadline, &stop),
        Err(Error::ResourceExhausted(_))
    ));
    Ok(())
}

#[test]
fn online_gc_prunes_multi_batch_partial_manifests_without_leaking_blocks_or_extents() -> Result<()>
{
    use crate::{Pool, blob::keys as blob_keys};
    use contracts::slab::Codec;
    use model::{DatasetId, OperationId};
    use volume::Limits;

    let dir = tempfile::tempdir()?;
    let img = dir.path().join("sf34-partial-manifest.img");
    let limits = Limits {
        max_write_operations: 20,
        ..Limits::default()
    };
    let pool = Pool::create_image(&img, 128 << 20, limits)?;
    let blob = pool.blob();
    let ds = DatasetId(1);

    // Stage and commit a dead 12-block manifest (> max_write_operations / 2 = 10) directly
    // so `retire_dead_stage_batch` must split deletion across multiple micro-batches.
    let mut synthetic_ptrs = Vec::new();
    for i in 0..192u16 {
        let mut data = vec![((i % 250) + 1) as u8; 512];
        data[..2].copy_from_slice(&i.to_le_bytes());
        let ptr = blob.slab().put(&data)?;
        assert_ne!(ptr.codec, Codec::Zero);
        synthetic_ptrs.push(ptr);
    }
    let op = OperationId(99_001);
    let stage = crate::blob::format::Stage {
        kind: crate::blob::format::StageKind::Committed,
        merkle_digest: false,
        epoch: 1,
        logical: (synthetic_ptrs.len() * 512) as u64,
        chunks: synthetic_ptrs.len() as u64,
        hash: model::ChunkId([0x55; 32]),
        shared: Some(op.into()),
    };
    pool.raw_store().transaction(|tx| {
        tx.put(&blob_keys::stage(ds, op), &stage.encode())?;
        tx.put(
            &blob_keys::shared_manifest(ds, op.into()),
            &crate::blob::format::SharedManifest::from_stage(&stage).encode(),
        )
    })?;
    let mut offset = 0u64;
    for slice in synthetic_ptrs.chunks(crate::blob::format::MAX_BLOCK_CHUNKS) {
        pool.raw_store().transaction(|tx| {
            let gen_num = tx.generation();
            let encoded = crate::blob::format::Block::encode_extents(gen_num, slice)?;
            tx.put(&blob_keys::manifest_key(ds, op, offset), &encoded)
        })?;
        offset += slice.iter().map(|p| u64::from(p.raw_len)).sum::<u64>();
    }

    let engine = OnlineGcEngine::for_pool(&pool, OnlineGcConfig::default())?;
    let report = engine.run_once(contracts::agent::OnlineGcRequest {
        dry_run: false,
        mark_timeout_ms: 10_000,
    })?;
    assert!(report.ran);

    // Every dead manifest block and shared manifest header must be gone (0 orphan leaks!).
    let snap_after = pool.raw_store().snapshot()?;
    let m_prefix = blob_keys::kind_prefix(blob_keys::MANIFEST);
    let scan_m = snap_after.scan_prefix(&m_prefix, None, 16)?;
    assert!(
        scan_m.entries.is_empty(),
        "expected 0 leaked ManifestBlock rows after multi-batch prune, found {}",
        scan_m.entries.len()
    );
    let s_prefix = blob_keys::kind_prefix(blob_keys::SHARED_MANIFEST);
    let scan_s = snap_after.scan_prefix(&s_prefix, None, 16)?;
    assert!(
        scan_s.entries.is_empty(),
        "expected 0 leaked SharedManifest rows"
    );
    assert_eq!(blob.stats()?.unique_chunks, 0);
    Ok(())
}

#[test]
fn online_gc_recovers_persisted_durable_release_intents_on_next_cycle() -> Result<()> {
    use crate::Pool;
    use volume::Limits;

    let dir = tempfile::tempdir()?;
    let img = dir.path().join("p2-gc-release-intents.img");
    let pool = Pool::create_image(&img, 128 << 20, Limits::default())?;
    let blob = pool.blob();
    let ptr = blob.slab().put(&vec![0xCDu8; 8 * 1024])?;
    let (intent_key, intent_val) = contracts::slab::release_intent::build_release_intent_entry(
        b"pool-gc-prune",
        b"interrupted-manifest-block",
        &[ptr],
    )?
    .expect("live extent produces release intent");
    pool.raw_store().commit_kv_ops(
        &[volume::KvOp::Put(&intent_key, &intent_val)],
        volume::DEFAULT_KV_COMMIT_TIMEOUT,
    )?;

    // Running an online GC cycle must replay the persisted release intent via
    // `release_idempotent_batch` and delete the intent key with 0 residual intents.
    let engine = OnlineGcEngine::for_pool(&pool, OnlineGcConfig::default())?;
    let report = engine.run_once(contracts::agent::OnlineGcRequest {
        dry_run: false,
        mark_timeout_ms: 10_000,
    })?;
    assert!(report.ran);
    assert!(
        pool.raw_store()
            .snapshot()?
            .scan_prefix(
                contracts::slab::release_intent::RELEASE_INTENT_PREFIX,
                None,
                16,
            )?
            .entries
            .is_empty(),
        "0 leftover durable release intent keys after GC recovery"
    );
    Ok(())
}

#[test]
fn online_gc_closed_segment_reclaim_bounds_scratch_memory_and_classifies_live_vs_unreachable()
-> Result<()> {
    use crate::Pool;
    use crate::gc::online::plan::{ClosedSegmentScratch, MAX_CLOSED_SEGMENT_BATCH};
    use volume::{ClosedSegmentCursor, Limits, SEGMENT_BYTES, SegmentRef, format};

    // Documented fixed scratch bound: <= 256 KiB independent of volume segment count.
    let default_scratch_bytes = MAX_CLOSED_SEGMENT_BATCH
        * (2 * std::mem::size_of::<SegmentRef>() + std::mem::size_of::<bool>());
    assert!(
        default_scratch_bytes <= 256 * 1024,
        "default Phase 3 scratch bound must stay <= 256 KiB, got {default_scratch_bytes} bytes"
    );
    assert!(matches!(
        ClosedSegmentScratch::new(0),
        Err(Error::InvalidArgument(_))
    ));

    let dir = tempfile::tempdir()?;
    let img = dir.path().join("bounded-closed-seg-gc.img");
    let pool = Pool::create_image(
        &img,
        8 * (format::DATA_START + 64 * SEGMENT_BYTES),
        Limits::default(),
    )?;
    let store = pool.raw_store();

    // Allocate 4 closed data segments + live KV rows, then pin them with a COW branch so
    // `PinBounds::max_generation` retains all 4 closed segments while post-branch segments stay eligible.
    let mut live_keys = Vec::new();
    for i in 0..4u8 {
        let key = format!("live-key-{i}").into_bytes();
        let val = vec![0xA0 + i; 16 * 1024];
        store.transaction(|tx| {
            tx.append_bytes(&[0x90 + i; 128])?;
            tx.put(&key, &val)
        })?;
        store.seal_active_data_segments()?;
        live_keys.push((key, val));
    }
    let branches = crate::branch::BranchStore::new(
        store.clone(),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    branches.create_branch(&contracts::branch::CreateBranchReq {
        branch_id: contracts::branch::BranchId::parse("gc-pin-branch")?,
        parent_branch: None,
        scope: contracts::branch::BranchScope::Bucket("gc-pin-bucket".into()),
        as_of: None,
        owner: None,
    })?;

    // Allocate 25 unreachable closed segments (unreferenced appended bytes).
    for i in 0..25u8 {
        store.transaction(|tx| {
            tx.append_bytes(&[0xB0 + i; 128])?;
            tx.put(b"unreachable-marker", &[i])
        })?;
        store.seal_active_data_segments()?;
    }

    // Commit one more tx so g_mark is strictly greater than all 29 closed segments above.
    store.transaction(|tx| tx.put(b"cutoff-marker", b"v1"))?;
    let g_mark = store.generation()?;

    // Allocate 2 newer closed segments at generation >= g_mark that must NOT be retired.
    for i in 0..2u8 {
        store.transaction(|tx| {
            tx.append_bytes(&[0xC0 + i; 128])?;
            tx.put(b"post-mark-marker", &[i])
        })?;
        store.seal_active_data_segments()?;
    }

    // Verify bounded multi-batch classification keeps scratch capacity strictly fixed.
    let batch_limit = 4usize;
    let expected_cap_bytes =
        batch_limit * (2 * std::mem::size_of::<SegmentRef>() + std::mem::size_of::<bool>());
    let snap_verify = store.snapshot()?;
    let mut cursor = ClosedSegmentCursor::default();
    let mut scratch = ClosedSegmentScratch::new(batch_limit)?;
    let mut total_unreachable = 0usize;
    let mut total_retained = 0u64;
    let mut batch_count = 0usize;
    loop {
        let has_more = snap_verify.allocated_closed_segments_batch(
            g_mark,
            &mut cursor,
            scratch.max_batch(),
            &mut scratch.candidates,
        )?;
        assert!(scratch.candidates.len() <= batch_limit);
        let retained = scratch.classify_batch(&snap_verify, &|| Ok(()))?;
        assert!(scratch.unreachable.len() <= batch_limit);
        assert_eq!(
            scratch.peak_capacity_bytes(),
            expected_cap_bytes,
            "scratch buffers must never reallocate beyond fixed batch bound"
        );
        total_unreachable += scratch.unreachable.len();
        total_retained += retained;
        batch_count += 1;
        if !has_more {
            break;
        }
    }
    drop(snap_verify);
    assert!(
        batch_count >= 7,
        "expected >= 7 bounded batches, got {batch_count}"
    );
    assert_eq!(total_unreachable, 25);
    assert!(total_retained >= 4);

    // Run bounded multi-batch Phase 3 reclaim: must retire & immediately reclaim all 25
    // unreachable segments without self-pinning from snap_verify.
    let engine = OnlineGcEngine::for_pool(&pool, OnlineGcConfig::default())?;
    let summary =
        engine.reclaim_unreachable_segments_bounded(g_mark, 0, batch_limit, &|| Ok(()))?;
    assert_eq!(summary.newly_retired, 25);
    assert_eq!(summary.reclaimed_segments, 25);
    assert_eq!(store.queued_pending_free_segments(), 0);
    assert!(store.reusable_free_segments() >= 25);

    // Every live key must still read back with exact byte equality.
    let snap_after = store.snapshot()?;
    for (key, expected) in &live_keys {
        let got = snap_after.get(key)?.expect("live key must survive reclaim");
        assert_eq!(got.as_ref(), expected.as_slice());
    }
    drop(snap_after);

    // Dry-run report also uses bounded closed-segment streaming cleanly.
    let dry = engine.run_once(contracts::agent::OnlineGcRequest {
        dry_run: true,
        mark_timeout_ms: 10_000,
    })?;
    assert!(!dry.ran);
    assert!(dry.retained_segments >= 4);
    Ok(())
}

#[test]
fn online_gc_bounded_reclaim_preserves_reader_snapshot_pin_without_self_pinning() -> Result<()> {
    use crate::Pool;
    use volume::{Limits, SEGMENT_BYTES, format};

    let dir = tempfile::tempdir()?;
    let img = dir.path().join("bounded-gc-reader-pin.img");
    let pool = Pool::create_image(
        &img,
        8 * (format::DATA_START + 32 * SEGMENT_BYTES),
        Limits::default(),
    )?;
    let store = pool.raw_store();

    let live_key = b"pinned-live-key";
    let live_val = vec![0x5Au8; 16 * 1024];
    store.transaction(|tx| tx.put(live_key, &live_val))?;
    store.flush_delta_overlay()?;
    store.seal_active_data_segments()?;

    for i in 0..10u8 {
        store.transaction(|tx| {
            tx.append_bytes(&[0xD0 + i; 128])?;
            tx.put(b"dead-seg", &[i])
        })?;
        store.seal_active_data_segments()?;
    }
    store.transaction(|tx| tx.put(b"advance", b"1"))?;
    let g_mark = store.generation()?;

    // Hold an external reader snapshot: bounded multi-batch reclaim must retire the 10 segments
    // into pending_free but MUST NOT reclaim them while the reader snapshot pins <= g_retire.
    let pinned_reader = store.snapshot()?;
    let engine = OnlineGcEngine::for_pool(&pool, OnlineGcConfig::default())?;
    let pinned_summary = engine.reclaim_unreachable_segments_bounded(g_mark, 0, 3, &|| Ok(()))?;
    assert_eq!(pinned_summary.newly_retired, 10);
    assert_eq!(pinned_summary.reclaimed_segments, 0);
    assert_eq!(store.queued_pending_free_segments(), 10);
    assert_eq!(
        pinned_reader
            .get(live_key)?
            .expect("pinned reader sees live key")
            .as_ref(),
        live_val.as_slice()
    );

    // Dropping the external reader immediately unblocks reclamation on the next pass.
    drop(pinned_reader);
    let unpinned_summary = engine.reclaim_unreachable_segments_bounded(g_mark, 0, 3, &|| Ok(()))?;
    assert_eq!(unpinned_summary.reclaimed_segments, 10);
    assert_eq!(store.queued_pending_free_segments(), 0);
    assert!(store.reusable_free_segments() >= 10);
    assert_eq!(
        store
            .snapshot()?
            .get(live_key)?
            .expect("live key survives after unpin")
            .as_ref(),
        live_val.as_slice()
    );
    Ok(())
}

#[test]
fn online_gc_phase3_resumes_past_retained_prefix_under_limited_budget() -> Result<()> {
    use crate::Pool;
    use std::cell::Cell;
    use volume::{Limits, SEGMENT_BYTES, format};

    let dir = tempfile::tempdir()?;
    let img = dir.path().join("phase3-resume-retained-prefix.img");
    let pool = Pool::create_image(
        &img,
        8 * (format::DATA_START + 64 * SEGMENT_BYTES),
        Limits::default(),
    )?;
    let store = pool.raw_store();

    // Build a stable live retained prefix (12 closed segments referenced by live KV rows,
    // spanning 4 batches at `batch_limit = 3`), NOT branch-pinned so each batch must perform
    // real tree/payload verification walks.
    let mut live_keys = Vec::new();
    for i in 0..12u8 {
        let key = format!("retained-prefix-key-{i:02}").into_bytes();
        let val = vec![0x40 + i; 24 * 1024];
        store.transaction(|tx| tx.put(&key, &val))?;
        store.flush_delta_overlay()?;
        store.seal_active_data_segments()?;
        live_keys.push((key, val));
    }

    // Follow the retained prefix with 9 unreachable closed segments later in physical order.
    for i in 0..9u8 {
        store.transaction(|tx| {
            tx.append_bytes(&[0xE0 + i; 128])?;
            tx.put(b"tail-dead-seg", &[i])
        })?;
        store.seal_active_data_segments()?;
    }
    store.transaction(|tx| tx.put(b"resume-cutoff", b"1"))?;
    let g_mark = store.generation()?;

    let batch_limit = 3usize;
    let engine = OnlineGcEngine::for_pool(&pool, OnlineGcConfig::default())?;

    // Measure exact `check()` calls required for a single live prefix batch so our per-cycle
    // work budget can finish at least 1 batch but NEVER the entire 12-segment prefix in one run.
    let single_batch_checks = {
        let probe_calls = Cell::new(0usize);
        let snap = store.snapshot()?;
        let mut cursor = volume::ClosedSegmentCursor::default();
        let mut scratch = crate::gc::online::plan::ClosedSegmentScratch::new(batch_limit)?;
        let has_more = snap.allocated_closed_segments_batch(
            g_mark,
            &mut cursor,
            batch_limit,
            &mut scratch.candidates,
        )?;
        assert!(has_more);
        let _ = scratch.classify_batch(&snap, &|| {
            probe_calls.set(probe_calls.get() + 1);
            Ok(())
        })?;
        drop(snap);
        probe_calls.get()
    };
    assert!(single_batch_checks > 0);
    // Allow enough work for ~1.5 batches per cycle (1 loop check + 1 full batch + partial next).
    let per_cycle_budget = single_batch_checks + (single_batch_checks / 2).max(2);
    let reusable_before = store.reusable_free_segments();

    let mut deadline_hits = 0usize;
    let mut completed_sweep = false;
    for _cycle in 0..16 {
        let used = Cell::new(0usize);
        let check = || -> Result<()> {
            let next = used.get() + 1;
            used.set(next);
            if next > per_cycle_budget {
                return Err(Error::ResourceExhausted(
                    "deterministic Phase 3 work budget exhausted".into(),
                ));
            }
            Ok(())
        };
        match engine.reclaim_unreachable_segments_bounded(g_mark, 0, batch_limit, &check) {
            Ok(_summary) => {
                completed_sweep = true;
                break;
            }
            Err(Error::ResourceExhausted(_)) => {
                deadline_hits += 1;
            }
            Err(other) => return Err(other),
        }
    }

    assert!(
        deadline_hits >= 2,
        "expected limited per-cycle budget to interrupt the retained prefix across multiple cycles, got {deadline_hits} interrupts"
    );
    assert!(
        completed_sweep,
        "Phase 3 must resume past the retained prefix and complete within bounded cycles"
    );
    // Any segments retired in interrupted cycles plus the final cycle must all be reclaimed.
    let _ = store.reclaim_eligible_segments()?;
    let newly_reusable = store
        .reusable_free_segments()
        .saturating_sub(reusable_before);
    assert!(
        newly_reusable >= 9,
        "expected >= 9 unreachable tail segments reclaimed behind retained prefix, got {newly_reusable}"
    );
    assert_eq!(store.queued_pending_free_segments(), 0);

    // Every live key in the retained prefix must survive intact.
    let snap_after = store.snapshot()?;
    for (key, expected) in &live_keys {
        let got = snap_after
            .get(key)?
            .expect("retained prefix key must survive resumed Phase 3 sweep");
        assert_eq!(got.as_ref(), expected.as_slice());
    }
    Ok(())
}

#[test]
fn online_gc_pinned_multi_batch_backlog_bounds_reclaim_calls() -> Result<()> {
    use crate::Pool;
    use volume::{Limits, SEGMENT_BYTES, format};

    let dir = tempfile::tempdir()?;
    let img = dir.path().join("pinned-multi-batch-gc.img");
    let pool = Pool::create_image(
        &img,
        8 * (format::DATA_START + 64 * SEGMENT_BYTES),
        Limits::default(),
    )?;
    let store = pool.raw_store();

    for i in 0..24u8 {
        store.transaction(|tx| {
            tx.append_bytes(&[0xF0 + (i % 16); 128])?;
            tx.put(b"pinned-dead-seg", &[i])
        })?;
        store.seal_active_data_segments()?;
    }
    store.transaction(|tx| tx.put(b"pinned-cutoff", b"1"))?;
    let g_mark = store.generation()?;

    let pinned_reader = store.snapshot()?;
    let engine = OnlineGcEngine::for_pool(&pool, OnlineGcConfig::default())?;
    let summary = engine.reclaim_unreachable_segments_bounded(g_mark, 0, 3, &|| Ok(()))?;
    assert_eq!(summary.newly_retired, 24);
    assert_eq!(summary.reclaimed_segments, 0);
    assert_eq!(store.queued_pending_free_segments(), 24);
    assert!(
        summary.reclaim_calls <= 2,
        "pinned 8-batch backlog must amortize reclaim calls to O(1) (<= 2), got {}",
        summary.reclaim_calls
    );

    drop(pinned_reader);
    let after_unpin = engine.reclaim_unreachable_segments_bounded(g_mark, 0, 3, &|| Ok(()))?;
    assert_eq!(after_unpin.reclaimed_segments, 24);
    assert_eq!(store.queued_pending_free_segments(), 0);
    assert!(store.reusable_free_segments() >= 24);
    Ok(())
}
