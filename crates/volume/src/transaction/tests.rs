use super::{
    epoch::ReadViewShard,
    pins::{EPOCH_SLOT_COUNT, EpochSlot, PinHandle},
    *,
};
use crate::{
    Address, Error, PAGE_BYTES, Result, SegmentRef,
    budget::{Budget, Limits},
    test_support::{create_store, open_store},
};
use std::{
    sync::{
        Arc, Barrier,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

#[test]
fn observability_hooks_track_snapshot_age_free_segments_and_memory_telemetry() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let limits = Limits::for_memory_budget(8 * 1024 * 1024)?;
    let store = create_store(dir.path(), "obs.img", 768 * 1024 * 1024, limits.clone());

    assert_eq!(store.oldest_pinned_snapshot_age_secs(), 0);
    assert_eq!(store.pending_free_segments(), 0);
    let snap1 = store.snapshot()?;
    let snap2 = snap1.try_clone()?;
    assert!(matches!(snap1.pin.handle, PinHandle::EpochSlot { .. }));
    assert!(matches!(snap2.pin.handle, PinHandle::Overflow(_)));
    assert_eq!(store.inner.reads.views.active_epoch_slot_count(), 1);
    assert_eq!(store.inner.reads.views.active_overflow_view_count(), 1);
    assert_eq!(store.activity().read_views, 2);
    let aged_at = Instant::now() + Duration::from_secs(7);
    assert!(store.inner.reads.views.oldest_pinned_age_secs(aged_at) >= 7);
    drop(snap1);
    assert!(store.inner.reads.views.oldest_pinned_age_secs(aged_at) >= 7);
    drop(snap2);
    assert_eq!(store.oldest_pinned_snapshot_age_secs(), 0);

    for i in 0..20u32 {
        store.transaction(|tx| tx.put(format!("k{i:04}").as_bytes(), &vec![i as u8; 1024]))?;
    }
    assert!(store.get(b"k0000")?.is_some());
    let after_first = store.memory_telemetry();
    assert!(
        after_first.cache.misses_total > 0
            && after_first.cache.small_entries + after_first.cache.main_entries > 0
    );
    assert!(store.get(b"k0000")?.is_some());
    assert!(store.memory_telemetry().cache.hits_total > after_first.cache.hits_total);

    assert!(store.reserve_memory(limits.memory_bytes + 4096).is_err());
    assert!(store.memory_telemetry().budget.memory_denials_total >= 1);

    let payload = vec![0xABu8; limits.max_transfer_bytes];
    for _ in 0..270 {
        store.transaction(|tx| {
            let _ = tx.append_bytes(&payload)?;
            tx.put(b"ephemeral", b"v")
        })?;
    }
    let sweep = store
        .try_collect_segments(Duration::from_secs(5), |_, _, _| Ok(()))?
        .expect("idle store completes sweep");
    assert!(sweep.free_segments > 0);
    assert_eq!(store.pending_free_segments(), sweep.free_segments);

    let budget = Budget::new(limits.clone())?;
    let _ = cache::Cache::new(&budget)?.telemetry();
    assert_eq!(budget.telemetry().budget_bytes, limits.memory_bytes as u64);
    Ok(())
}

#[test]
fn snapshot_pin_expiry_revokes_live_slot_and_overflow_views() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let limits = Limits::for_memory_budget(8 * 1024 * 1024)?;
    let store = create_store(dir.path(), "pin-expiry.img", 64 * 1024 * 1024, limits);
    store.transaction(|tx| tx.put(b"doc", b"value"))?;

    let before_open = Instant::now();
    let slot = store.snapshot()?;
    let overflow = store.snapshot()?;
    assert!(matches!(slot.pin.handle, PinHandle::EpochSlot { .. }));
    assert!(matches!(overflow.pin.handle, PinHandle::Overflow(_)));
    assert_eq!(overflow.get(b"doc")?.unwrap().as_ref(), b"value");
    assert_eq!(store.min_active_reader_gen(), Some(overflow.generation()));

    let ttl = store.snapshot_pin_policy().snapshot_pin_ttl;
    let expiry = Instant::now() + ttl;
    let normal_usage = 0;
    assert_eq!(
        store.snapshot_pin_pressure_expired(before_open, normal_usage),
        0
    );
    assert_eq!(store.snapshot_pin_pressure_expired(expiry, normal_usage), 2);
    assert_eq!(store.expire_stale_snapshot_pins_at(expiry, normal_usage), 2);
    assert!(slot.is_pin_revoked());
    assert!(matches!(slot.get(b"doc"), Err(Error::Conflict(_))));
    drop(slot);

    assert_eq!(store.min_active_reader_gen(), None);
    assert!(overflow.is_pin_revoked());
    assert!(matches!(overflow.get(b"doc"), Err(Error::Conflict(_))));
    assert_eq!(store.expire_stale_snapshot_pins_at(expiry, normal_usage), 0);
    drop(overflow);
    assert_eq!(store.activity().read_views, 0);
    Ok(())
}

#[test]
fn high_concurrency_lock_free_reads_hot_cache_writes_and_elastic_reclaim() -> Result<()> {
    assert_eq!(
        std::mem::align_of::<PaddedEpochShard>(),
        model::CACHE_LINE_ALIGN
    );

    let dir = tempfile::tempdir()?;
    let mut limits = Limits::for_memory_budget(4 * 1024 * 1024)?;
    limits.max_read_views = 64;
    let store = create_store(dir.path(), "stress.img", 64 << 20, limits.clone());

    // Seed enough keys to create a multi-level B+Tree with hot branch/root pages.
    for chunk in 0..15u32 {
        store.transaction(|tx| {
            for i in 0..100u32 {
                let idx = chunk * 100 + i;
                let key = format!("hot/{idx:06}");
                let val = vec![(idx % 251) as u8; 128];
                tx.put(key.as_bytes(), &val)?;
            }
            Ok(())
        })?;
    }
    for idx in 0..32u32 {
        let key = format!("hot/{idx:06}");
        assert!(store.get(key.as_bytes())?.is_some());
    }

    let stop = Arc::new(AtomicBool::new(false));
    let reader_threads = 6usize;
    let writer_threads = 2usize;
    let pressure_threads = 2usize;
    let barrier = Arc::new(Barrier::new(
        reader_threads + writer_threads + pressure_threads,
    ));
    let mut handles = Vec::new();

    for tid in 0..reader_threads {
        let store = store.clone();
        let limits = limits.clone();
        let barrier = barrier.clone();
        handles.push(thread::spawn(move || {
            barrier.wait();
            let mut seen_gen = 0u64;
            for step in 0..250usize {
                let idx = (tid * 37 + step) % 64;
                let key = format!("hot/{idx:06}");
                let snap = store.snapshot().unwrap();
                let cloned = snap.try_clone().unwrap();
                assert!(cloned.get(key.as_bytes()).unwrap().is_some());
                let _ = cloned.cached_key_absent(b"missing/key");
                drop(cloned);
                drop(snap);

                if let Some((gen_now, val)) =
                    store.get_if_gen_changed(key.as_bytes(), seen_gen).unwrap()
                {
                    assert!(val.is_some());
                    seen_gen = gen_now;
                }
                let stats = store.budget_stats();
                assert!(stats.used_bytes <= limits.memory_bytes);
                assert!(stats.cache_bytes <= limits.cache_bytes);
            }
        }));
    }

    for tid in 0..writer_threads {
        let store = store.clone();
        let limits = limits.clone();
        let barrier = barrier.clone();
        let stop = stop.clone();
        handles.push(thread::spawn(move || {
            barrier.wait();
            for step in 0..40usize {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let key = format!("write/{tid}/{step:04}");
                let val = vec![(step % 251) as u8; 256];
                store
                    .transaction_wait(Duration::from_secs(5), |tx| tx.put(key.as_bytes(), &val))
                    .unwrap();
                if step % 10 == 0 {
                    let _ = store.reclaim_eligible_segments();
                }
                let stats = store.budget_stats();
                assert!(stats.used_bytes <= limits.memory_bytes);
                assert!(stats.cache_bytes <= limits.cache_bytes);
            }
        }));
    }

    for tid in 0..pressure_threads {
        let store = store.clone();
        let limits = limits.clone();
        let barrier = barrier.clone();
        let stop = stop.clone();
        handles.push(thread::spawn(move || {
            barrier.wait();
            let chunk = 512 * 1024 + tid * 128 * 1024;
            for _ in 0..200usize {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                if let Ok(lease) = store.reserve_memory(chunk) {
                    thread::yield_now();
                    drop(lease);
                }
                let stats = store.budget_stats();
                assert!(stats.used_bytes <= limits.memory_bytes);
                assert!(stats.cache_bytes <= limits.cache_bytes);
            }
        }));
    }

    for (idx, handle) in handles.into_iter().enumerate() {
        handle.join().unwrap();
        if idx + 1 == reader_threads {
            stop.store(true, Ordering::Relaxed);
        }
    }

    let telemetry = store.memory_telemetry();
    assert!(telemetry.cache.hits_total > 0);
    store.inner.cache.clear();
    let final_stats = store.budget_stats();
    assert!(final_stats.used_bytes <= limits.memory_bytes);
    assert!(final_stats.cache_bytes <= limits.cache_bytes);
    assert!(final_stats.used_bytes >= final_stats.cache_bytes);
    assert!(!store.is_fenced());
    Ok(())
}

#[test]
fn store_lock_poison_fences_fail_closed() -> Result<()> {
    fn poison_lock(
        dir: &std::path::Path,
        name: &'static str,
        poison: impl FnOnce(Arc<Store>) + Send + 'static,
        check: impl FnOnce(&Arc<Store>),
    ) {
        let store = create_store(dir, name, 32 << 20, Limits::default());
        let s = store.clone();
        let res = thread::spawn(move || poison(s)).join();
        assert!(res.is_err());
        check(&store);
        assert!(store.is_fenced());
    }

    let dir = tempfile::tempdir()?;
    poison_lock(
        dir.path(),
        "poison-group.img",
        |s| {
            let _g = s.inner.group.lock().unwrap();
            panic!("poison group");
        },
        |store| {
            assert!(
                store.generation().is_err()
                    && store.root().is_err()
                    && store.begin_write().is_err()
                    && store.snapshot().is_err()
            );
        },
    );
    poison_lock(
        dir.path(),
        "poison-admission.img",
        |s| {
            let _a = s.inner.admission.lock().unwrap();
            panic!("poison admission");
        },
        |store| {
            assert!(
                store.snapshot().is_err()
                    && store.begin_write().is_err()
                    && store.reserve_memory(1024).is_err()
                    && store.is_draining()
            );
            assert_eq!(store.min_active_reader_gen(), Some(0));
        },
    );
    poison_lock(
        dir.path(),
        "poison-pending.img",
        |s| {
            let _p = s.inner.reclaim.pending_free.lock().unwrap();
            panic!("poison pending");
        },
        |store| {
            let seg = SegmentRef {
                device: 0,
                segment: 0,
                generation: 1,
            };
            assert!(store.retire_closed_segments(&[seg], 1).is_err());
        },
    );
    poison_lock(
        dir.path(),
        "poison-pin.img",
        |s| {
            let _p = s.inner.reads.pin_policy.lock().unwrap();
            panic!("poison pin");
        },
        |store| {
            assert!(
                store
                    .set_snapshot_pin_policy(SnapshotPinPolicy::default())
                    .is_err()
            );
        },
    );
    Ok(())
}

#[test]
fn snapshot_read_bytes_batch_handles_aligned_unaligned_multichunk_and_bounds() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = create_store(dir.path(), "batch.img", 32 << 20, Limits::default());

    let mut records = Vec::new();
    store.transaction(|tx| {
        for i in 0..135usize {
            let len = if i % 7 == 0 {
                crate::PAGE_BYTES
            } else if i % 5 == 0 {
                crate::PAGE_BYTES + 333
            } else {
                37 + (i % 191)
            };
            let data: Vec<u8> = (0..len).map(|j| ((i * 31 + j) % 251) as u8).collect();
            records.push((tx.append_bytes(&data)?, data));
        }
        Ok(())
    })?;

    let snap = store.snapshot()?;
    let mut buffers: Vec<Vec<u8>> = records.iter().map(|(_, d)| vec![0u8; d.len()]).collect();
    {
        let mut reqs: Vec<(Address, &mut [u8])> = records
            .iter()
            .zip(buffers.iter_mut())
            .map(|((a, _), b)| (*a, b.as_mut_slice()))
            .collect();
        snap.read_bytes_batch(&mut reqs)?;
    }
    for (idx, ((_, expected), actual)) in records.iter().zip(buffers.iter()).enumerate() {
        assert_eq!(actual, expected, "mismatch at batch index {idx}");
    }

    snap.read_bytes_batch(&mut [])?;
    let mut empty_out = [];
    snap.read_bytes_batch(&mut [(records[0].0, &mut empty_out[..])])?;

    let mut small = [0u8; 16];
    let bad_addr = Address {
        offset: (crate::SEGMENT_BYTES as u32) - 8,
        ..records[0].0
    };
    assert!(matches!(
        snap.read_bytes_batch(&mut [(bad_addr, &mut small[..])]),
        Err(Error::Corruption(_))
    ));
    let future_addr = Address {
        generation: snap.generation() + 1,
        ..records[0].0
    };
    assert!(matches!(
        snap.read_bytes_batch(&mut [(future_addr, &mut small[..])]),
        Err(Error::Corruption(_))
    ));
    let mut oversized = vec![0u8; store.limits().max_transfer_bytes + 1];
    assert!(matches!(
        snap.read_bytes_batch(&mut [(records[0].0, oversized.as_mut_slice())]),
        Err(Error::InvalidArgument(_))
    ));

    let shuffled_idx: Vec<usize> = (0..records.len()).rev().collect();
    let ranges: Vec<(Address, u32)> = shuffled_idx
        .iter()
        .map(|&i| (records[i].0, records[i].1.len() as u32))
        .collect();
    let fetched = snap.read_physical_ranges_batch(&ranges)?;
    assert_eq!(fetched.len(), shuffled_idx.len());
    for (pos, &orig_idx) in shuffled_idx.iter().enumerate() {
        assert_eq!(
            fetched[pos], records[orig_idx].1,
            "range batch mismatch at {pos}"
        );
    }

    let mut into_bufs: Vec<Vec<u8>> = shuffled_idx
        .iter()
        .map(|&i| vec![0u8; records[i].1.len()])
        .collect();
    {
        let mut into_reqs: Vec<(Address, &mut [u8])> = shuffled_idx
            .iter()
            .zip(into_bufs.iter_mut())
            .map(|(&i, b)| (records[i].0, b.as_mut_slice()))
            .collect();
        snap.read_batch_into(&mut into_reqs)?;
    }
    for (pos, &orig_idx) in shuffled_idx.iter().enumerate() {
        assert_eq!(into_bufs[pos], records[orig_idx].1);
    }
    Ok(())
}

#[test]
fn physical_range_batches_hold_budget_until_dropped() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut limits = Limits::for_memory_budget(Limits::min_memory_bytes())?;
    limits.cache_bytes = 0;
    let store = create_store(dir.path(), "retained-batches.img", 32 << 20, limits);
    let payload = vec![0xA5; 128 * 1024];
    let address = store.transaction(|tx| tx.append_bytes(&payload))?;
    let ranges = [(address, payload.len() as u32); 4];
    let batch_bytes = payload.len() * ranges.len();
    let snap = store.snapshot()?;
    let baseline = store.budget_stats().used_bytes;

    let first = store.read_physical_ranges_batch(&ranges)?;
    assert_eq!(first.len(), ranges.len());
    assert!(first.iter().all(|output| output == &payload));
    let retained_bytes = store.budget_stats().used_bytes - baseline;
    assert!(retained_bytes >= batch_bytes);

    let mut batches = vec![first];
    // More than this many live payloads cannot fit, even before metadata and scratch.
    let max_batches = store.limits().memory_bytes / batch_bytes;
    loop {
        match snap.read_physical_ranges_batch(&ranges) {
            Ok(batch) => {
                batches.push(batch);
                assert!(batches.len() <= max_batches, "live batches exceeded budget");
            }
            Err(Error::ResourceExhausted(_)) => break,
            Err(err) => return Err(err),
        }
    }
    assert!(batches.len() >= 2);
    assert_eq!(
        store.budget_stats().used_bytes,
        baseline + batches.len() * retained_bytes
    );

    drop(batches.pop());
    let retried = snap.read_physical_ranges_batch(&ranges)?;
    assert_eq!(retried[0], payload);
    drop(retried);
    drop(batches);
    assert_eq!(store.budget_stats().used_bytes, baseline);
    Ok(())
}

#[test]
fn snapshot_batch_reads_bound_request_count_metadata_and_preserve_order() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut tight_limits = Limits::for_memory_budget(Limits::min_memory_bytes())?;
    tight_limits.max_result_bytes = 8 * 1024;
    tight_limits.validate()?;
    let store = create_store(
        dir.path(),
        "batch-bounds.img",
        32 << 20,
        tight_limits.clone(),
    );

    let mut one_byte_records = Vec::new();
    store.transaction(|tx| {
        for i in 0..32u8 {
            let payload = [i.wrapping_mul(7).wrapping_add(13)];
            let addr = tx.append_bytes(&payload)?;
            one_byte_records.push((addr, payload[0]));
        }
        Ok(())
    })?;

    let snap = store.snapshot()?;
    let valid_addr = one_byte_records[0].0;

    // 1. High-cardinality zero-length `read_physical_ranges_batch` must fail closed
    // before allocating outputs/reqs when per-request metadata exceeds `max_result_bytes`.
    let too_many_empty = vec![(valid_addr, 0u32); 512];
    assert!(matches!(
        snap.read_physical_ranges_batch(&too_many_empty),
        Err(Error::ResourceExhausted(_))
    ));
    let fits_empty = vec![(valid_addr, 0u32); 64];
    let empty_outputs = snap.read_physical_ranges_batch(&fits_empty)?;
    assert_eq!(empty_outputs.len(), 64);
    assert!(empty_outputs.iter().all(|buf| buf.is_empty()));

    // 2. High-cardinality 1-byte `read_physical_ranges_batch` must budget metadata +
    // allocator overhead per entry, rejecting batches whose payload alone is tiny (120 B).
    let too_many_tiny: Vec<(Address, u32)> = (0..120usize)
        .map(|i| (one_byte_records[i % one_byte_records.len()].0, 1u32))
        .collect();
    assert!(matches!(
        snap.read_physical_ranges_batch(&too_many_tiny),
        Err(Error::ResourceExhausted(_))
    ));
    let fits_tiny: Vec<(Address, u32)> = (0..40usize)
        .map(|i| {
            (
                one_byte_records[(40 - 1 - i) % one_byte_records.len()].0,
                1u32,
            )
        })
        .collect();
    let tiny_outputs = snap.read_physical_ranges_batch(&fits_tiny)?;
    assert_eq!(tiny_outputs.len(), 40);
    for (i, buf) in tiny_outputs.iter().enumerate() {
        let expected = one_byte_records[(40 - 1 - i) % one_byte_records.len()].1;
        assert_eq!(
            buf.as_slice(),
            &[expected],
            "tiny range order mismatch at {i}"
        );
    }

    // 3. High-cardinality zero-length `read_bytes_batch` (4x chunk request ceiling)
    // chunks by request count, stays within `Limits`, and still validates later chunks.
    let mut empty_bufs = vec![Vec::<u8>::new(); 1024];
    crate::device::reset_batch_read_stats();
    {
        let mut reqs: Vec<(Address, &mut [u8])> = empty_bufs
            .iter_mut()
            .enumerate()
            .map(|(i, buf)| {
                (
                    one_byte_records[i % one_byte_records.len()].0,
                    buf.as_mut_slice(),
                )
            })
            .collect();
        snap.read_bytes_batch(&mut reqs)?;
    }
    let (empty_flushes, empty_max_reqs) = crate::device::batch_read_stats();
    assert!(
        empty_max_reqs > 0 && empty_max_reqs <= read::MAX_BATCH_CHUNK_REQUESTS,
        "device flush delivered {empty_max_reqs} requests, exceeding ceiling {}",
        read::MAX_BATCH_CHUNK_REQUESTS
    );
    assert!(
        empty_flushes >= 1024 / read::MAX_BATCH_CHUNK_REQUESTS,
        "expected at least {} device flushes for 1024 empty requests, observed {empty_flushes}",
        1024 / read::MAX_BATCH_CHUNK_REQUESTS
    );
    assert!(
        store.budget_stats().peak_bytes <= tight_limits.memory_bytes,
        "peak budget exceeded limits during 1024 zero-length batch reads"
    );

    // Corrupt address in a later request-count chunk must still fail closed.
    let bad_addr = Address {
        generation: snap.generation() + 1,
        ..valid_addr
    };
    {
        let mut reqs: Vec<(Address, &mut [u8])> = empty_bufs
            .iter_mut()
            .enumerate()
            .map(|(i, buf)| {
                let addr = if i == 600 { bad_addr } else { valid_addr };
                (addr, buf.as_mut_slice())
            })
            .collect();
        assert!(matches!(
            snap.read_bytes_batch(&mut reqs),
            Err(Error::Corruption(_))
        ));
    }

    // 4. High-cardinality mixed 0-byte and 1-byte `read_bytes_batch` across multiple
    // request-count chunks preserves exact output ordering under tight `min_memory_bytes`.
    let total_mixed = 1024usize;
    let mut mixed_bufs: Vec<Vec<u8>> = (0..total_mixed)
        .map(|i| if i % 3 == 0 { Vec::new() } else { vec![0u8; 1] })
        .collect();
    crate::device::reset_batch_read_stats();
    {
        let mut reqs: Vec<(Address, &mut [u8])> = mixed_bufs
            .iter_mut()
            .enumerate()
            .map(|(i, buf)| {
                let rec_idx = (total_mixed - 1 - i) % one_byte_records.len();
                (one_byte_records[rec_idx].0, buf.as_mut_slice())
            })
            .collect();
        snap.read_bytes_batch(&mut reqs)?;
    }
    let (mixed_flushes, mixed_max_reqs) = crate::device::batch_read_stats();
    assert!(
        mixed_max_reqs > 0 && mixed_max_reqs <= read::MAX_BATCH_CHUNK_REQUESTS,
        "mixed device flush delivered {mixed_max_reqs} requests, exceeding ceiling {}",
        read::MAX_BATCH_CHUNK_REQUESTS
    );
    assert!(
        mixed_flushes >= total_mixed / read::MAX_BATCH_CHUNK_REQUESTS,
        "expected at least {} device flushes for {total_mixed} mixed requests, observed {mixed_flushes}",
        total_mixed / read::MAX_BATCH_CHUNK_REQUESTS
    );
    for (i, buf) in mixed_bufs.iter().enumerate() {
        if i % 3 == 0 {
            assert!(buf.is_empty(), "expected empty output at {i}");
        } else {
            let rec_idx = (total_mixed - 1 - i) % one_byte_records.len();
            assert_eq!(
                buf.as_slice(),
                &[one_byte_records[rec_idx].1],
                "mixed chunked batch order mismatch at {i}"
            );
        }
    }
    assert!(
        store.budget_stats().peak_bytes <= tight_limits.memory_bytes,
        "peak budget exceeded limits during 1024 mixed batch reads"
    );
    Ok(())
}

#[test]
fn snapshot_batch_reads_reserve_full_disjoint_span_workspace() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let limits = Limits::for_memory_budget(4 << 20)?;
    let store = create_store(
        dir.path(),
        "batch-disjoint-spans.img",
        32 << 20,
        limits.clone(),
    );

    // Append 128 distinct one-page records so even-indexed pages are separated by
    // a full page and cannot coalesce into fewer than 64 live spans.
    let span_count = crate::device::direct_io::MAX_BATCH_OPS;
    let mut disjoint_pages = Vec::with_capacity(span_count);
    store.transaction(|tx| {
        for i in 0..(span_count * 2) {
            let fill = (i as u8).wrapping_mul(11).wrapping_add(3);
            let mut page = vec![fill; PAGE_BYTES];
            page[0] = (i & 0xff) as u8;
            page[PAGE_BYTES - 1] = ((i >> 8) & 0xff) as u8;
            let addr = tx.append_bytes(&page)?;
            if i % 2 == 0 {
                assert_eq!(
                    (addr.offset as usize) & (PAGE_BYTES - 1),
                    0,
                    "expected page-aligned disjoint span at index {i}"
                );
                disjoint_pages.push((addr, page));
            }
        }
        Ok(())
    })?;
    drop(store);

    // Reopen cleanly so page cache usage is zero and remaining budget is exact.
    let store = open_store(dir.path(), "batch-disjoint-spans.img", limits.clone());
    let snap = store.snapshot()?;
    // Drain all evictable page-cache entries so remaining budget headroom is exact.
    let _ = store
        .inner
        .budget
        .reserve(limits.memory_bytes, crate::budget::Class::General);
    let stats = store.budget_stats();

    let payload_bytes = span_count * PAGE_BYTES;
    let queue_bytes = span_count * read::BATCH_QUEUE_ENTRY_BYTES + read::ALLOCATION_OVERHEAD;
    let full_workspace = crate::device::batch_workspace_bytes(span_count, payload_bytes)
        .expect("workspace bound must not overflow");
    let undercounted_workspace = payload_bytes
        + span_count * crate::device::BATCH_VALIDATED_REQ_BYTES
        + PAGE_BYTES
        + read::ALLOCATION_OVERHEAD;
    assert!(
        full_workspace > undercounted_workspace,
        "full device batch workspace ({full_workspace}) must exceed payload + ValidatedReq + fixed slack ({undercounted_workspace})"
    );

    let available = limits.memory_bytes.saturating_sub(stats.used_bytes);
    assert!(
        available >= queue_bytes + full_workspace,
        "test budget too small for 64 disjoint one-page spans"
    );

    // Pin remaining budget to the old undercounted reservation: must fail closed
    // before issuing any device read because live CoalescedSpan/DirectOp/submit
    // vectors would exceed the remaining budget.
    let mut outputs = vec![vec![0u8; PAGE_BYTES]; span_count];
    {
        let _filler = store.inner.budget.reserve(
            available - (queue_bytes + undercounted_workspace),
            crate::budget::Class::General,
        )?;
        crate::device::reset_batch_read_stats();
        let mut reqs: Vec<(Address, &mut [u8])> = disjoint_pages
            .iter()
            .zip(outputs.iter_mut())
            .map(|((addr, _), buf)| (*addr, buf.as_mut_slice()))
            .collect();
        assert!(matches!(
            snap.read_bytes_batch(&mut reqs),
            Err(Error::ResourceExhausted(_))
        ));
        assert_eq!(
            crate::device::batch_read_stats(),
            (0, 0),
            "rejected batch must not issue any device read"
        );
    }

    // Pin remaining budget to the exact full workspace bound: must succeed in a
    // single 64-span flush and preserve every page's bytes.
    {
        let _filler = store.inner.budget.reserve(
            available - (queue_bytes + full_workspace),
            crate::budget::Class::General,
        )?;
        crate::device::reset_batch_read_stats();
        let mut reqs: Vec<(Address, &mut [u8])> = disjoint_pages
            .iter()
            .zip(outputs.iter_mut())
            .map(|((addr, _), buf)| (*addr, buf.as_mut_slice()))
            .collect();
        snap.read_bytes_batch(&mut reqs)?;
        assert_eq!(
            crate::device::batch_read_stats(),
            (1, span_count),
            "expected a single 64-span device flush"
        );
    }
    for (i, ((_, expected), actual)) in disjoint_pages.iter().zip(outputs.iter()).enumerate() {
        assert_eq!(actual, expected, "disjoint page mismatch at span {i}");
    }
    assert!(
        store.budget_stats().peak_bytes <= limits.memory_bytes,
        "peak budget exceeded limits during tight-budget 64-span batch read"
    );
    Ok(())
}

#[test]
fn prefix_filter_zero_false_negatives_and_zero_page_read_empty_lookups() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = create_store(dir.path(), "prefix-filter.img", 32 << 20, Limits::default());

    let assert_zero_read_absent =
        |s: &Store, snap: &Snapshot, prefix: &[u8], key: Option<&[u8]>| -> Result<()> {
            if let Some(k) = key {
                assert!(!snap.may_contain_key(k));
            }
            assert!(!snap.may_contain_prefix(prefix));
            let (reads_before, cache_before) =
                (crate::device::read_syscalls(), s.inner.cache.page_reads());
            if let Some(k) = key {
                assert!(snap.get(k)?.is_none());
            }
            assert!(snap.scan_prefix(prefix, None, 32)?.entries.is_empty());
            assert_eq!(crate::device::read_syscalls(), reads_before);
            assert_eq!(s.inner.cache.page_reads(), cache_before);
            Ok(())
        };

    assert_zero_read_absent(
        &store,
        &store.snapshot()?,
        b"\x82tbl/vec_delta/",
        Some(b"missing/key"),
    )?;

    let mut long_key = vec![b'L'; 300];
    long_key[..12].copy_from_slice(b"long/prefix/");
    store.transaction(|tx| {
        for i in 0..80u32 {
            tx.put(format!("row/{i:04}").as_bytes(), b"row-val")?;
        }
        for i in 0..20u32 {
            tx.put(format!("vec_delta/{i:04}").as_bytes(), b"vd-val")?;
        }
        tx.put(&long_key, b"ext-val")
    })?;

    {
        let snap = store.snapshot()?;
        for i in 0..80u32 {
            let key = format!("row/{i:04}");
            assert!(snap.may_contain_key(key.as_bytes()));
            for plen in 1..=key.len() {
                assert!(snap.may_contain_prefix(&key.as_bytes()[..plen]));
            }
        }
        assert!(snap.may_contain_key(&long_key));
        for plen in [1, 5, 12, 64, 128, 300] {
            assert!(snap.may_contain_prefix(&long_key[..plen]));
        }
        assert!(snap.may_contain_prefix(b"vec_delta/"));
        assert_eq!(snap.scan_prefix(b"vec_delta/", None, 64)?.entries.len(), 20);
        assert_zero_read_absent(
            &store,
            &snap,
            b"absent_vec_delta/",
            Some(b"absent/exact/key"),
        )?;
    }

    store.put_kv(b"ovl/item1", b"v1")?;
    store.delete_kv(b"row/0001")?;
    {
        let snap = store.snapshot()?;
        assert!(snap.may_contain_key(b"ovl/item1") && snap.may_contain_prefix(b"ovl/"));
        assert!(!snap.may_contain_key(b"row/0001"));
        assert_eq!(snap.scan_prefix(b"ovl/", None, 8)?.entries.len(), 1);
    }
    store.flush_delta_overlay()?;

    store.transaction(|tx| {
        for i in 0..20u32 {
            tx.delete(format!("vec_delta/{i:04}").as_bytes())?;
        }
        Ok(())
    })?;
    {
        let snap = store.snapshot()?;
        assert_zero_read_absent(&store, &snap, b"vec_delta/", None)?;
        assert!(snap.may_contain_key(&long_key) && snap.may_contain_key(b"ovl/item1"));
    }

    drop(store);
    let reopened = open_store(dir.path(), "prefix-filter.img", Limits::default());
    let snap = reopened.snapshot()?;
    for i in 0..80u32 {
        let key = format!("row/{i:04}");
        if i == 1 {
            assert!(snap.get(key.as_bytes())?.is_none());
        } else {
            assert!(snap.may_contain_key(key.as_bytes()));
        }
    }
    assert!(snap.may_contain_key(&long_key) && snap.may_contain_key(b"ovl/item1"));
    assert_zero_read_absent(&reopened, &snap, b"vec_delta/", None)
}

const DRAIN_TEST_TIMEOUT: Duration = Duration::from_secs(5);

#[allow(clippy::disallowed_methods)] // Synchronous test polling with a bounded sleep.
fn wait_until(deadline: Instant, mut ready: impl FnMut() -> bool) -> bool {
    loop {
        if ready() {
            return true;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return false;
        }
        thread::sleep(remaining.min(Duration::from_millis(1)));
    }
}

fn join_drain_test_worker<T>(
    worker: thread::JoinHandle<T>,
    name: &str,
    draining_observed: bool,
    deadline: Instant,
) -> thread::Result<T> {
    if !wait_until(deadline, || worker.is_finished()) {
        // Rust cannot cancel a blocked thread. Fail the isolated test process
        // instead of hanging in join or detaching a worker that owns the store.
        eprintln!(
            "{name} did not finish within {DRAIN_TEST_TIMEOUT:?} after reader release. \
             Store::is_draining() was observed before release: {draining_observed}"
        );
        std::process::abort();
    }
    worker.join()
}

fn finish_drain_test(
    store: &Store,
    drain: thread::JoinHandle<Result<u64>>,
    start_timeout: Duration,
    release_readers: impl FnOnce() -> Vec<thread::JoinHandle<()>>,
) -> Result<u64> {
    wait_until(Instant::now() + start_timeout, || {
        store.is_draining() || drain.is_finished()
    });
    let draining_observed = store.is_draining();
    let readers = release_readers();
    let deadline = Instant::now() + DRAIN_TEST_TIMEOUT;
    let drained = join_drain_test_worker(drain, "drain worker", draining_observed, deadline);
    for reader in readers {
        join_drain_test_worker(reader, "snapshot worker", draining_observed, deadline).unwrap();
    }
    if !draining_observed {
        return Err(Error::resource_exhausted(format!(
            "Store::is_draining() stayed false before reader release (start timeout {start_timeout:?}). \
             Joined drain worker result: {drained:?}"
        )));
    }
    drained.unwrap()
}

#[test]
fn drain_start_timeout_releases_readers_and_joins_worker() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = create_store(dir.path(), "drain-timeout.img", 16 << 20, Limits::default());
    let snapshot = store.snapshot()?;
    let worker_store = store.clone();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let drain = thread::spawn(move || {
        // Stay alive until cleanup releases us, without publishing the drain flag.
        assert!(released.recv().is_err());
        assert_eq!(worker_store.activity().read_views, 0);
        Ok(123)
    });
    let error = finish_drain_test(&store, drain, Duration::ZERO, || {
        drop(snapshot);
        drop(release);
        Vec::new()
    })
    .unwrap_err();
    assert!(matches!(
        error,
        Error::ResourceExhausted(message) if message.contains("Store::is_draining() stayed false")
            && message.contains("Joined drain worker result: Ok(Ok(123))")
    ));
    Ok(())
}

#[test]
fn sharded_read_view_registry_contention_limits_and_drain_wakeup() -> Result<()> {
    assert_eq!(READ_VIEW_SHARDS, 16);
    assert_eq!(EPOCH_SLOT_COUNT, 256);
    assert_eq!(
        std::mem::align_of::<model::CachePadded<EpochSlot>>(),
        model::CACHE_LINE_ALIGN
    );
    assert_eq!(
        std::mem::align_of::<model::CachePadded<parking_lot::Mutex<ReadViewShard>>>(),
        model::CACHE_LINE_ALIGN
    );
    assert_eq!(
        std::mem::align_of::<model::CachePadded<AtomicUsize>>(),
        model::CACHE_LINE_ALIGN
    );

    // 1. High-contention multi-threaded snapshot open/clone/drop with max_read_views enforcement.
    let dir = tempfile::tempdir()?;
    let mut limits = Limits::for_memory_budget(4 * 1024 * 1024)?;
    limits.max_read_views = 8;
    let store = create_store(dir.path(), "sharded-views.img", 32 << 20, limits);
    store.transaction(|tx| tx.put(b"k1", b"v1"))?;
    let gen_v1 = store.generation()?;

    let threads = 16usize;
    let barrier = Arc::new(Barrier::new(threads));
    let mut handles = Vec::with_capacity(threads);
    for _ in 0..threads {
        let store = store.clone();
        let barrier = barrier.clone();
        handles.push(thread::spawn(move || {
            barrier.wait();
            for _ in 0..100 {
                match store.snapshot() {
                    Ok(snap) => {
                        assert!(snap.generation() >= gen_v1);
                        if let Ok(cloned) = snap.try_clone() {
                            assert_eq!(cloned.generation(), snap.generation());
                        }
                    }
                    Err(Error::ResourceExhausted(_)) => {
                        // Bounded `max_read_views = 8` contention is expected under 16 threads.
                    }
                    Err(other) => panic!("unexpected snapshot error: {other:?}"),
                }
            }
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }
    assert_eq!(store.activity().read_views, 0);
    assert_eq!(store.min_active_reader_gen(), None);

    // Hold max_read_views exactly, verify 9th fails, and verify drop frees a slot.
    let mut held = Vec::new();
    for _ in 0..8 {
        held.push(store.snapshot()?);
    }
    assert_eq!(store.activity().read_views, 8);
    assert_eq!(store.min_active_reader_gen(), Some(gen_v1));
    assert!(matches!(store.snapshot(), Err(Error::ResourceExhausted(_))));
    drop(held.pop());
    assert_eq!(store.activity().read_views, 7);
    let replacement = store.snapshot()?;
    assert_eq!(store.activity().read_views, 8);
    drop(replacement);
    drop(held);
    assert_eq!(store.activity().read_views, 0);
    assert_eq!(store.min_active_reader_gen(), None);

    // 2. Concurrent drain wakeup regression: drain waits on last active view drop across shards
    //    even without holding Admission on normal reads, and wakes immediately once views drop.
    for round in 0..8usize {
        let drain_store = create_store(
            dir.path(),
            &format!("drain-{round}.img"),
            16 << 20,
            Limits::for_memory_budget(4 * 1024 * 1024)?,
        );
        drain_store.transaction(|tx| tx.put(b"k", b"v"))?;

        let mut snaps = Vec::new();
        for _ in 0..4 {
            let s = drain_store.clone();
            snaps.push(thread::spawn(move || s.snapshot().unwrap()).join().unwrap());
        }
        assert_eq!(drain_store.activity().read_views, 4);

        let drain_handle = {
            let drain_store = drain_store.clone();
            thread::spawn(move || drain_store.drain(DRAIN_TEST_TIMEOUT))
        };
        let drained_gen =
            finish_drain_test(&drain_store, drain_handle, DRAIN_TEST_TIMEOUT, || {
                snaps
                    .into_iter()
                    .map(|snap| thread::spawn(move || drop(snap)))
                    .collect()
            })?;
        assert!(drained_gen >= 1);
        assert!(drain_store.is_draining());
        assert_eq!(drain_store.activity().read_views, 0);
        assert!(matches!(
            drain_store.snapshot(),
            Err(Error::ResourceExhausted(_))
        ));
    }

    Ok(())
}

#[test]
fn epoch_slot_table_overflow_nested_and_gt_256_concurrent_views() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let limits = Limits {
        max_read_views: 320,
        ..Limits::default()
    };
    let store = create_store(dir.path(), "overflow-256.img", 32 << 20, limits);
    store.transaction(|tx| tx.put(b"k", b"v1"))?;
    let gen_v1 = store.generation()?;

    // 1. Same-thread nested views: first acquires EpochSlot, subsequent fall back to Overflow.
    let first = store.snapshot()?;
    let second = store.snapshot()?;
    let third = first.try_clone()?;
    assert!(matches!(first.pin.handle, PinHandle::EpochSlot { .. }));
    assert!(matches!(second.pin.handle, PinHandle::Overflow(_)));
    assert!(matches!(third.pin.handle, PinHandle::Overflow(_)));
    assert_eq!(store.inner.reads.views.active_epoch_slot_count(), 1);
    assert_eq!(store.inner.reads.views.active_overflow_view_count(), 2);
    assert_eq!(store.activity().read_views, 3);

    drop(first);
    let replacement = store.snapshot()?;
    assert!(matches!(
        replacement.pin.handle,
        PinHandle::EpochSlot { .. }
    ));
    drop((replacement, second, third));
    assert_eq!(store.activity().read_views, 0);

    // 2. >256 concurrent views across 272 threads spill into Overflow, preserve min_active_reader_gen,
    //    and wake drain() cleanly once all views drop.
    let total_threads = 272usize;
    let open_barrier = Arc::new(Barrier::new(total_threads + 1));
    let release_barrier = Arc::new(Barrier::new(total_threads + 1));
    let mut handles = Vec::with_capacity(total_threads);
    for _ in 0..total_threads {
        let store = store.clone();
        let open_barrier = open_barrier.clone();
        let release_barrier = release_barrier.clone();
        handles.push(thread::spawn(move || {
            let snap = store.snapshot().unwrap();
            open_barrier.wait();
            release_barrier.wait();
            assert_eq!(snap.get(b"k").unwrap().unwrap().as_ref(), b"v1");
            drop(snap);
        }));
    }

    open_barrier.wait();
    assert_eq!(store.activity().read_views, total_threads);
    let epoch_active = store.inner.reads.views.active_epoch_slot_count();
    let overflow_active = store.inner.reads.views.active_overflow_view_count();
    assert!(epoch_active <= EPOCH_SLOT_COUNT);
    assert!(overflow_active >= total_threads - EPOCH_SLOT_COUNT);
    assert_eq!(epoch_active + overflow_active, total_threads);
    assert_eq!(store.min_active_reader_gen(), Some(gen_v1));

    let drain_handle = {
        let store = store.clone();
        thread::spawn(move || store.drain(DRAIN_TEST_TIMEOUT))
    };
    let drained_gen = finish_drain_test(&store, drain_handle, DRAIN_TEST_TIMEOUT, || {
        release_barrier.wait();
        handles
    })?;
    assert!(drained_gen >= gen_v1);
    assert_eq!(store.activity().read_views, 0);
    assert_eq!(store.min_active_reader_gen(), None);
    Ok(())
}

struct ReaderStats {
    reader_id: usize,
    reads: usize,
    max_gen: u64,
}

struct ReaderJoinGuard {
    stop: Arc<AtomicBool>,
    handles: Vec<thread::JoinHandle<ReaderStats>>,
}

impl ReaderJoinGuard {
    fn join_all(mut self) -> Vec<ReaderStats> {
        self.stop.store(true, Ordering::Release);
        let mut stats = Vec::with_capacity(self.handles.len());
        let mut first_panic = None;
        while let Some(handle) = self.handles.pop() {
            match handle.join() {
                Ok(reader_stats) => stats.push(reader_stats),
                Err(payload) => {
                    if first_panic.is_none() {
                        first_panic = Some(payload);
                    }
                }
            }
        }
        if let Some(payload) = first_panic {
            std::panic::resume_unwind(payload);
        }
        stats
    }
}

impl Drop for ReaderJoinGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        while let Some(handle) = self.handles.pop() {
            let _ = handle.join();
        }
    }
}

struct ReaderExitCounter(Arc<AtomicUsize>);

impl Drop for ReaderExitCounter {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::Release);
    }
}

struct CommittedHistory {
    committed: std::collections::BTreeMap<u64, Arc<Vec<u8>>>,
    inflight: Option<(u64, Arc<Vec<u8>>)>,
}

impl CommittedHistory {
    fn new(initial_gen: u64, initial_val: Vec<u8>) -> Self {
        let mut committed = std::collections::BTreeMap::new();
        committed.insert(initial_gen, Arc::new(initial_val));
        Self {
            committed,
            inflight: None,
        }
    }

    fn begin_write(&mut self, gen_before: u64, payload: Arc<Vec<u8>>) {
        assert!(self.inflight.is_none(), "single writer invariant violated");
        self.inflight = Some((gen_before, payload));
    }

    fn finish_write(&mut self, committed_gen: u64) {
        let (gen_before, payload) = self
            .inflight
            .take()
            .expect("finish_write requires an active begin_write");
        assert!(
            committed_gen > gen_before,
            "committed generation {committed_gen} must advance past {gen_before}"
        );
        self.committed.insert(committed_gen, payload);
    }

    fn expected_for_generation(&self, snap_gen: u64) -> Arc<Vec<u8>> {
        if let Some((gen_before, inflight_val)) = &self.inflight
            && snap_gen > *gen_before
        {
            return inflight_val.clone();
        }
        self.committed
            .range(..=snap_gen)
            .next_back()
            .map(|(_, val)| val.clone())
            .unwrap_or_else(|| {
                panic!("snapshot generation {snap_gen} precedes initial committed generation")
            })
    }
}

fn verify_segment_unreachable(store: &Store, seg: SegmentRef) -> Result<u64> {
    let snap = store.snapshot()?;
    let generation = snap.generation();
    assert!(
        !snap
            .active_cursor_segments()
            .iter()
            .any(|cursor| cursor.device == seg.device && cursor.segment == seg.segment),
        "segment {seg:?} is still an active append cursor at generation {generation}"
    );
    let mut reachable = false;
    snap.tree.visit_pages(&snap.reader, |addr| {
        if addr.device == seg.device && addr.segment == seg.segment {
            reachable = true;
        }
        Ok(())
    })?;
    assert!(
        !reachable,
        "segment {seg:?} is still reachable from live B+Tree at generation {generation}"
    );
    drop(snap);
    Ok(generation)
}

#[test]
fn epoch_slot_table_expire_slot_reuse_seq_and_linearizability() -> Result<()> {
    const WRITER_STEPS: u32 = 8;
    const READER_COUNT: usize = 4;
    const READER_WAIT_TIMEOUT: Duration = Duration::from_secs(10);
    const PAYLOAD_BYTES: usize = 4096;
    const METADATA_SEGMENTS: u64 = 2;
    const ALLOCATOR_RESERVE_SEGMENTS: u64 = 2;
    const SEPARATE_CLASSES_MIN_SEGMENTS: u64 = 4;
    // 8 GiB sparse container yields 15 full 64 MiB B+Tree segments after 4-region layout sizing.
    const IMAGE_CAPACITY: u64 = 8 * 1024 * 1024 * 1024;

    let dir = tempfile::tempdir()?;
    let store = create_store(
        dir.path(),
        "expire-seq.img",
        IMAGE_CAPACITY,
        Limits::default(),
    );
    let (_, btree_len) = store.block_container().btree_window();
    let full_btree_segments = (btree_len - crate::format::DATA_START) / crate::SEGMENT_BYTES;
    let required_full_segments =
        (u64::from(WRITER_STEPS) + METADATA_SEGMENTS + ALLOCATOR_RESERVE_SEGMENTS)
            .max(SEPARATE_CLASSES_MIN_SEGMENTS);
    assert!(
        full_btree_segments >= SEPARATE_CLASSES_MIN_SEGMENTS,
        "fixture must enable separate metadata/data classes (got {full_btree_segments} full segments)"
    );
    assert!(
        full_btree_segments >= required_full_segments,
        "fixture needs >= {required_full_segments} full B+Tree segments for zero-reuse capacity, got {full_btree_segments}"
    );
    let empty_extents = store
        .inner
        .lock_group()?
        .empty_segment_capacity(PAYLOAD_BYTES)?;
    assert!(
        empty_extents >= required_full_segments,
        "fixture needs >= {required_full_segments} empty extents for zero-reuse capacity, got {empty_extents}"
    );

    store.set_snapshot_pin_policy(SnapshotPinPolicy {
        snapshot_pin_ttl: Duration::from_secs(1800),
        high_pressure_pin_ttl: Duration::from_secs(60),
        high_pressure_disk_usage_pct: 90,
    })?;
    store.transaction(|tx| tx.put(b"doc", b"v1"))?;
    let gen1 = store.generation()?;

    // Open zombie in EpochSlot, advance generation, then expire zombie under high disk pressure.
    let zombie = store.snapshot()?;
    let (z_idx, z_seq) = match zombie.pin.handle {
        PinHandle::EpochSlot { idx, seq } => (idx, seq),
        PinHandle::Overflow(_) => panic!("expected first thread view in EpochSlot"),
    };
    store.transaction(|tx| tx.put(b"doc", b"v2"))?;
    let gen2 = store.generation()?;
    assert!(gen2 > gen1);

    let future = Instant::now() + Duration::from_secs(120);
    assert_eq!(store.snapshot_pin_pressure_expired(future, 90), 1);
    assert_eq!(store.expire_stale_snapshot_pins_at(future, 90), 1);
    assert!(zombie.is_pin_revoked());
    assert_eq!(store.min_active_reader_gen(), None);
    assert!(matches!(zombie.get(b"doc"), Err(Error::Conflict(_))));

    // While `zombie` is still alive, re-open on the SAME thread: reuses `z_idx` with a higher `seq`.
    let fresh = store.snapshot()?;
    let (f_idx, f_seq) = match fresh.pin.handle {
        PinHandle::EpochSlot { idx, seq } => (idx, seq),
        PinHandle::Overflow(_) => panic!("expected reused EpochSlot"),
    };
    assert_eq!(f_idx, z_idx);
    assert!(f_seq > z_seq);
    assert!(!fresh.is_pin_revoked());
    assert_eq!(fresh.get(b"doc")?.unwrap().as_ref(), b"v2");

    // Slot reuse MUST NOT un-revoke `zombie`, nor confuse `min_active_reader_gen` or age tracking.
    assert!(zombie.is_pin_revoked());
    assert!(matches!(zombie.get(b"doc"), Err(Error::Conflict(_))));
    assert_eq!(store.min_active_reader_gen(), Some(gen2));
    assert!(store.oldest_pinned_snapshot_age_secs() < 7);
    assert_eq!(store.snapshot_pin_pressure_expired(Instant::now(), 95), 0);

    // Dropping `zombie` MUST NOT disturb `fresh`'s active slot.
    drop(zombie);
    assert_eq!(store.activity().read_views, 1);
    assert!(!fresh.is_pin_revoked());
    assert_eq!(store.min_active_reader_gen(), Some(gen2));
    assert_eq!(fresh.get(b"doc")?.unwrap().as_ref(), b"v2");
    drop(fresh);
    assert_eq!(store.activity().read_views, 0);
    assert_eq!(store.min_active_reader_gen(), None);

    // Hold a coordinated snapshot across all writer iterations so reclamation is deterministically
    // deferred (zero segment reuse) while concurrent readers verify exact generation->value parity.
    let held_pin = store.snapshot()?;
    let held_gen = held_pin.generation();
    assert_eq!(held_gen, gen2);
    assert_eq!(held_pin.get(b"doc")?.unwrap().as_ref(), b"v2");
    assert_eq!(store.min_active_reader_gen(), Some(held_gen));

    let history = Arc::new(parking_lot::RwLock::new(CommittedHistory::new(
        gen2,
        b"v2".to_vec(),
    )));
    let stop = Arc::new(AtomicBool::new(false));
    let ready = Arc::new(AtomicUsize::new(0));
    let exited_readers = Arc::new(AtomicUsize::new(0));
    let target_final_gen = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let readers_seen_final = Arc::new(AtomicUsize::new(0));
    let mut readers = ReaderJoinGuard {
        stop: stop.clone(),
        handles: Vec::with_capacity(READER_COUNT),
    };
    for reader_id in 0..READER_COUNT {
        let store = store.clone();
        let history = history.clone();
        let stop = stop.clone();
        let ready = ready.clone();
        let exited = exited_readers.clone();
        let target_final_gen = target_final_gen.clone();
        let readers_seen_final = readers_seen_final.clone();
        readers.handles.push(thread::spawn(move || {
            let _exit_guard = ReaderExitCounter(exited);
            ready.fetch_add(1, Ordering::Release);
            let mut reads = 0usize;
            let mut last_gen = held_gen;
            let mut counted_final = false;
            while !stop.load(Ordering::Acquire) {
                let snap = store.snapshot().expect("concurrent snapshot must succeed");
                let snap_gen = snap.generation();
                assert!(
                    snap_gen >= last_gen,
                    "non-linearizable generation regression: saw {snap_gen} after {last_gen}"
                );
                let val = snap
                    .get(b"doc")
                    .expect("concurrent get must succeed")
                    .expect("doc key must remain present");
                let expected = history.read().expected_for_generation(snap_gen);
                assert_eq!(
                    val.as_ref(),
                    expected.as_slice(),
                    "snapshot at generation {snap_gen} did not match exact committed value"
                );
                last_gen = snap_gen;
                reads += 1;
                if !counted_final {
                    let final_gen = target_final_gen.load(Ordering::Acquire);
                    if final_gen != 0 && snap_gen >= final_gen {
                        counted_final = true;
                        readers_seen_final.fetch_add(1, Ordering::Release);
                    }
                }
            }
            ReaderStats {
                reader_id,
                reads,
                max_gen: last_gen,
            }
        }));
    }
    let ready_deadline = Instant::now() + READER_WAIT_TIMEOUT;
    while ready.load(Ordering::Acquire) + exited_readers.load(Ordering::Acquire) < READER_COUNT
        && Instant::now() < ready_deadline
    {
        thread::yield_now();
    }
    assert_eq!(
        ready.load(Ordering::Acquire),
        READER_COUNT,
        "all {READER_COUNT} reader threads must start within {READER_WAIT_TIMEOUT:?}"
    );

    let mut prev_seg: Option<SegmentRef> = None;
    let mut retired_count = 0u64;
    let mut last_committed_gen = gen2;
    let mut last_payload = Arc::new(b"v2".to_vec());
    for step in 0..WRITER_STEPS {
        let payload = Arc::new(vec![((step + 1) % 251) as u8; PAYLOAD_BYTES]);
        let gen_before = store.generation()?;
        history.write().begin_write(gen_before, payload.clone());
        let mut seg = None;
        store.transaction(|tx| {
            let addr = tx.append_bytes(payload.as_slice())?;
            seg = Some(SegmentRef::from_address(addr));
            tx.put(b"doc", payload.as_slice())
        })?;
        let committed_gen = store.generation()?;
        history.write().finish_write(committed_gen);

        // Linearizability check immediately after completed write: a new snapshot must observe
        // the newly committed generation and exact full payload.
        let post_write_snap = store.snapshot()?;
        assert_eq!(post_write_snap.generation(), committed_gen);
        assert_eq!(
            post_write_snap.get(b"doc")?.unwrap().as_ref(),
            payload.as_slice()
        );
        drop(post_write_snap);

        let current_seg = seg.expect("append_bytes must return a segment address");
        if let Some(prev) = prev_seg {
            assert_ne!(
                current_seg.segment, prev.segment,
                "sealed segment must not be reused while held_pin defers reclamation"
            );
        }
        store.seal_active_data_segments()?;

        if let Some(unreachable_seg) = prev_seg {
            let retire_gen = verify_segment_unreachable(&store, unreachable_seg)?;
            assert!(retire_gen > held_gen);
            let queued = store.retire_closed_segments(&[unreachable_seg], retire_gen)?;
            assert_eq!(queued, 1, "unreachable closed segment must be queued once");
            retired_count += 1;

            let deferred = store.reclaim_eligible_segments()?;
            assert_eq!(
                deferred.reclaimed_segments, 0,
                "held snapshot at gen {held_gen} must defer reclaim of segment retired at {retire_gen}"
            );
            assert_eq!(store.queued_pending_free_segments(), retired_count);
        }
        prev_seg = Some(current_seg);
        last_committed_gen = committed_gen;
        last_payload = payload;
    }
    assert_eq!(retired_count, u64::from(WRITER_STEPS - 1));
    assert_eq!(held_pin.get(b"doc")?.unwrap().as_ref(), b"v2");

    // Wait up to READER_WAIT_TIMEOUT for every concurrent reader to observe and verify the final
    // committed generation (or exit on panic), then always stop and join all readers before
    // asserting convergence so a stuck reader cannot spin forever or detach on failure.
    target_final_gen.store(last_committed_gen, Ordering::Release);
    let final_wait_deadline = Instant::now() + READER_WAIT_TIMEOUT;
    while readers_seen_final.load(Ordering::Acquire) + exited_readers.load(Ordering::Acquire)
        < READER_COUNT
        && Instant::now() < final_wait_deadline
    {
        thread::yield_now();
    }
    let final_wait_timed_out = readers_seen_final.load(Ordering::Acquire) < READER_COUNT;

    // Release the held pin and join all concurrent readers, then verify convergence and reclaim.
    drop(held_pin);
    let reader_stats = readers.join_all();
    assert_eq!(reader_stats.len(), READER_COUNT);
    for stats in &reader_stats {
        assert!(
            stats.reads > 0,
            "reader {} must complete reads",
            stats.reader_id
        );
    }
    let stale_readers: Vec<(usize, u64, usize)> = reader_stats
        .iter()
        .filter(|stats| stats.max_gen < last_committed_gen)
        .map(|stats| (stats.reader_id, stats.max_gen, stats.reads))
        .collect();
    assert!(
        stale_readers.is_empty(),
        "readers failed to observe final committed gen {last_committed_gen} (timed_out={final_wait_timed_out}): {stale_readers:?}"
    );
    assert_eq!(store.activity().read_views, 0);
    assert_eq!(store.min_active_reader_gen(), None);

    let reclaimed = store.reclaim_eligible_segments()?;
    assert_eq!(reclaimed.reclaimed_segments, retired_count);
    assert_eq!(
        reclaimed.reclaimed_bytes,
        retired_count * crate::SEGMENT_BYTES
    );
    assert_eq!(store.queued_pending_free_segments(), 0);
    assert_eq!(store.reusable_free_segments(), retired_count);

    let final_snap = store.snapshot()?;
    assert!(final_snap.generation() >= last_committed_gen);
    assert_eq!(
        final_snap.get(b"doc")?.unwrap().as_ref(),
        last_payload.as_slice()
    );
    drop(final_snap);
    assert_eq!(store.activity().read_views, 0);
    assert_eq!(store.min_active_reader_gen(), None);
    Ok(())
}

#[test]
fn snapshot_get_with_parity_zero_copy_and_sampled_timing() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = create_store(
        dir.path(),
        "get-with-parity.img",
        32 << 20,
        Limits::default(),
    );

    let inline_val = b"inline-leaf-value-64b".to_vec();
    let packed_val = vec![0x42u8; crate::PAGE_BYTES];
    let external_val = vec![0x7Eu8; crate::PAGE_BYTES * 3];
    store.transaction(|tx| {
        tx.put(b"k/inline", &inline_val)?;
        tx.put(b"k/packed", &packed_val)?;
        tx.put(b"k/external", &external_val)?;
        tx.put(b"k/overwrite", b"old-tree-val")?;
        tx.put(b"k/tombstone", b"doomed-tree-val")
    })?;

    store.put_kv(b"k/overlay-new", b"overlay-fresh")?;
    store.put_kv(b"k/overwrite", b"overlay-overwritten")?;
    store.delete_kv(b"k/tombstone")?;

    let snap = store.snapshot()?;
    let bloom_miss_key = b"k/definitely-absent-bloom-miss";
    assert!(!snap.may_contain_key(bloom_miss_key));

    // Warm page cache for the B+Tree inline leaf so zero-copy check observes cache-resident leaf.
    assert_eq!(snap.get(b"k/inline")?.unwrap().as_slice(), &inline_val);

    let copies_before = crate::tree::node::inline_value_read_copies();
    let used_before = store.budget_stats().used_bytes;
    let inline_len = snap
        .get_with(b"k/inline", |bytes| {
            assert_eq!(bytes, inline_val.as_slice());
            Ok(bytes.len())
        })?
        .expect("inline key present");
    assert_eq!(inline_len, inline_val.len());
    assert_eq!(
        crate::tree::node::inline_value_read_copies(),
        copies_before,
        "inline B+Tree leaf hit in get_with must be zero-copy"
    );
    assert_eq!(store.budget_stats().used_bytes, used_before);

    let ovl_len = snap
        .get_with(b"k/overlay-new", |bytes| {
            assert_eq!(bytes, b"overlay-fresh");
            Ok(bytes.len())
        })?
        .expect("overlay key present");
    assert_eq!(ovl_len, b"overlay-fresh".len());
    assert_eq!(store.budget_stats().used_bytes, used_before);

    let cases: [&[u8]; 7] = [
        b"k/inline",
        b"k/packed",
        b"k/external",
        b"k/overlay-new",
        b"k/overwrite",
        b"k/tombstone",
        bloom_miss_key,
    ];
    for key in cases {
        let expected = snap.get(key)?.map(|v| v.as_slice().to_vec());
        let actual = snap.get_with(key, |bytes| Ok(bytes.to_vec()))?;
        assert_eq!(actual, expected, "parity mismatch for key {:?}", key);
    }

    // Callback error propagation increments error counter and surfaces the error.
    let err_before = store.telemetry().errors;
    let cb_err = snap.get_with(b"k/overlay-new", |_| -> Result<()> {
        Err(Error::InvalidArgument("callback failed".into()))
    });
    assert!(matches!(cb_err, Err(Error::InvalidArgument(_))));
    assert_eq!(store.telemetry().errors, err_before + 1);

    // Sampled point-read timing: 1-in-64 ops timed, 100% of reads/bytes counted.
    let before = store.telemetry();
    let before_lat_sum: u64 = before.latency.iter().sum();
    for i in 0..512usize {
        if i % 2 == 0 {
            let v = snap.get(b"k/inline")?.unwrap();
            assert_eq!(v.len(), inline_val.len());
        } else {
            let len = snap.get_with(b"k/inline", |b| Ok(b.len()))?.unwrap();
            assert_eq!(len, inline_val.len());
        }
    }
    let after = store.telemetry();
    let after_lat_sum: u64 = after.latency.iter().sum();
    assert_eq!(after.reads - before.reads, 512);
    assert_eq!(
        after.read_bytes - before.read_bytes,
        512 * inline_val.len() as u64
    );
    assert_eq!(after.errors, before.errors);
    assert_eq!(after_lat_sum - before_lat_sum, 512 / 64);
    Ok(())
}

#[test]
fn nonblocking_probe_stats_returns_immediately_while_writer_holds_group_lock() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = create_store(
        dir.path(),
        "nonblocking-probe-stats.img",
        32 << 20,
        Limits::default(),
    );

    store.transaction(|tx| tx.put(b"seed-key", b"seed-val"))?;
    let expected_stats = store.probe_stats()?;

    let (held_tx_ready, held_rx_ready) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let writer_store = store.clone();
    let writer = thread::spawn(move || -> Result<()> {
        let mut tx = writer_store.begin_write()?;
        tx.put(b"inflight-key", b"inflight-val")?;
        held_tx_ready
            .send(())
            .expect("notify main thread that writer holds lock_group");
        release_rx
            .recv()
            .expect("wait for main thread to finish nonblocking probes");
        let _ = tx.commit()?;
        Ok(())
    });

    held_rx_ready
        .recv_timeout(Duration::from_secs(5))
        .expect("writer acquires lock_group promptly");

    let start = Instant::now();
    let cached = store.nonblocking_probe_stats()?;
    assert!(
        start.elapsed() < Duration::from_millis(100),
        "nonblocking_probe_stats must not block on held group lock"
    );
    assert_eq!(cached.generation, expected_stats.generation);
    assert_eq!(cached.devices.len(), expected_stats.devices.len());
    assert!(!cached.fenced);

    // If the store becomes fenced while a writer holds lock_group, nonblocking_probe_stats still
    // surfaces fenced=true immediately from the atomic fence flag.
    store.inner.fenced.store(true, Ordering::Release);
    let fenced_cached = store.nonblocking_probe_stats()?;
    assert!(fenced_cached.fenced);
    store.inner.fenced.store(false, Ordering::Release);

    release_tx
        .send(())
        .expect("signal writer thread to commit and release lock_group");
    writer.join().expect("writer thread joined cleanly")?;

    let fresh = store.nonblocking_probe_stats()?;
    assert!(fresh.generation > expected_stats.generation);
    assert!(!fresh.fenced);
    Ok(())
}
