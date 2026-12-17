//! Crash-injection, fault-point, and restart-recovery regression tests for Issue #611:
//! - B1: Compaction MetaWal-before-delete & idempotent durable physical shard delete queue
//! - B2: Single MetaWal checkpoint & CAS pin/release publication boundary
//! - B3: Two-phase checkpoint replay (delta-before-base, exact refcounts, orphan fail-closed)
//!   and ring-fallback checkpoint isolation from stale `volume::Store` checkpoints.
#![forbid(unsafe_code)]

use super::{
    block_transport::BlockTransport,
    cas::CasIndex,
    format::{ErasureProfile, StripeHeader},
    store::{SlabConfig, SlabFabric},
    tests::{FaultTransport, open_block_cluster, reopen_single_fabric, single_target},
    transport::ShardTransport,
    wal::MetaWal,
    wal_codec::{WalFrame, WalOp},
    writer::{StripeDir, StripeRecord},
};
use bytes::Bytes;
use contracts::{
    replication::ReplicaId,
    slab::{BaseCodec, Codec, ContentId, ExtentPtr, ShardLoc, SlabId, SlabLoc, SlabPort},
};
use model::{ChunkId, Error, Result, cdc::GearTable};
use parking_lot::Mutex;
use std::{
    collections::HashMap,
    path::Path,
    sync::{
        Arc, Barrier,
        atomic::{AtomicBool, Ordering},
    },
};
use tempfile::TempDir;
use volume::{DEFAULT_KV_COMMIT_TIMEOUT, Limits};

#[test]
fn b1_compaction_metawal_before_delete_and_idempotent_restart_replay() -> Result<()> {
    let dir = TempDir::new()?;
    let target = single_target(1);
    let replica = target.replica;

    let survivor_payload = Bytes::from(vec![0x5Au8; 16 * 1024]);
    let survivor_ptr: ExtentPtr;
    let old_slab_id: SlabId;

    // Phase 1: Write 4 distinct chunks into slab 1, release 3 (>50% dead), then run compaction
    // with an injected failure on `delete_shard` (simulating a crash AFTER MetaWal commit and
    // BEFORE physical shard unlink).
    {
        let (block_transport, ring) =
            open_block_cluster(dir.path(), std::slice::from_ref(&target))?;
        let fault_transport = FaultTransport::new(Arc::clone(&block_transport));
        fault_transport.on_delete(|_, _, _| {
            Err(Error::OutcomeUnknown(
                "injected crash before physical shard delete".into(),
            ))
        });
        let mut cfg = SlabConfig::new(vec![target.clone()]);
        cfg.meta_ring = Some(ring);
        cfg.cache_budget_bytes = 0;
        let fabric = SlabFabric::new(cfg, fault_transport.as_transport())?;

        let p0 = fabric.put(&survivor_payload)?;
        let p1 = fabric.put(&vec![0x11u8; 16 * 1024])?;
        let p2 = fabric.put(&vec![0x22u8; 16 * 1024])?;
        let p3 = fabric.put(&vec![0x33u8; 16 * 1024])?;
        old_slab_id = p0.slab_id;
        assert_eq!(p1.slab_id, old_slab_id);
        fabric.release_batch(&[p1, p2, p3])?;

        // Compaction must commit MetaWal BEFORE attempting physical delete, then fail when the
        // injected fault fires on `delete_shard`.
        let err = fabric
            .compact()
            .expect_err("injected delete_shard fault must surface");
        assert!(matches!(err, Error::OutcomeUnknown(_)));
        assert_eq!(fault_transport.delete_calls(), 1);
        assert_eq!(fabric.pending_shard_delete_count(), 1);
        // Old shard is still physically on disk because delete failed.
        assert!(
            block_transport
                .describe_slab(replica, old_slab_id)?
                .is_some()
        );
        // Relocated survivor is already readable from its new slab!
        let relocated = fabric
            .cas
            .lookup_live_ptr(p0.content_id)
            .expect("survivor must be live in CAS");
        assert_ne!(relocated.slab_id, old_slab_id);
        assert_eq!(fabric.get(&relocated)?, survivor_payload);
        survivor_ptr = relocated;
    }

    // Phase 2: Restart without fault injection. Startup replays `PendingDeleteSlab`, physically
    // deletes the old slab shard idempotently, and logs `CompleteDeleteSlab`.
    {
        let (fabric, block_transport) = reopen_single_fabric(dir.path(), &target)?;
        assert_eq!(
            fabric.pending_shard_delete_count(),
            0,
            "startup must drain pending physical shard deletes"
        );
        assert!(
            block_transport
                .describe_slab(replica, old_slab_id)?
                .is_none(),
            "old slab shard must be physically removed after restart replay"
        );
        assert_eq!(fabric.get(&survivor_ptr)?, survivor_payload);
        assert_eq!(fabric.cas.refcount_of(survivor_ptr.content_id), Some(1));
    }

    // Phase 3: Reopen a second time to verify `CompleteDeleteSlab` persisted cleanly and
    // releasing the last survivor leaves exact zero residual live bytes.
    {
        let (fabric, _) = reopen_single_fabric(dir.path(), &target)?;
        assert_eq!(fabric.pending_shard_delete_count(), 0);
        assert_eq!(fabric.get(&survivor_ptr)?, survivor_payload);
        fabric.release(&survivor_ptr)?;
        assert_eq!(fabric.cas.live_bytes(), 0);
    }
    Ok(())
}

#[test]
fn b2_concurrent_pin_release_and_checkpoint_preserve_exact_refcounts_across_restart() -> Result<()>
{
    let dir = TempDir::new()?;
    let target = single_target(1);
    let payload = Bytes::from(vec![0xABu8; 8 * 1024]);
    let extent_ptr: ExtentPtr;
    let rounds = 24usize;

    {
        let (fabric, _) = reopen_single_fabric(dir.path(), &target)?;
        let fabric = Arc::new(fabric);

        // Start with 1 + 10 baseline pins so concurrent pin/release never hits 0 prematurely.
        extent_ptr = fabric.put(&payload)?;
        let baseline = vec![extent_ptr; 10];
        let _ = fabric.pin_batch(&baseline)?;
        assert_eq!(fabric.cas.refcount_of(extent_ptr.content_id), Some(11));

        let barrier = Arc::new(Barrier::new(3));
        let done = Arc::new(AtomicBool::new(false));

        // Thread 1: interleaved pin_batch + release_batch pairs (net +1 per round).
        let f1 = Arc::clone(&fabric);
        let b1 = Arc::clone(&barrier);
        let t_pin_rel = std::thread::spawn(move || {
            b1.wait();
            for _ in 0..rounds {
                f1.pin_batch(&[extent_ptr, extent_ptr]).unwrap();
                f1.release_batch(&[extent_ptr]).unwrap();
            }
        });

        // Thread 2: dedup put_batch hits + idempotent release (net 0 per round).
        let f2 = Arc::clone(&fabric);
        let b2 = Arc::clone(&barrier);
        let p2 = payload.clone();
        let t_dedup = std::thread::spawn(move || {
            b2.wait();
            let sketch = GearTable::DEFAULT.sketch(&p2);
            for i in 0..rounds {
                f2.put_batch(&[(&p2, sketch)]).unwrap();
                let tok = *blake3::hash(&i.to_be_bytes()).as_bytes();
                f2.release_idempotent_batch(&[(tok, extent_ptr)]).unwrap();
                f2.release_idempotent_batch(&[(tok, extent_ptr)]).unwrap();
            }
        });

        // Thread 3: continuous forced checkpoints overlapping pins & releases.
        let f3 = Arc::clone(&fabric);
        let b3 = Arc::clone(&barrier);
        let d3 = Arc::clone(&done);
        let t_ckpt = std::thread::spawn(move || {
            b3.wait();
            while !d3.load(Ordering::Acquire) {
                f3.wal
                    .as_ref()
                    .unwrap()
                    .force_checkpoint(&f3.directory, &f3.cas, &f3.pending_deletes, None)
                    .unwrap();
                std::thread::yield_now();
            }
        });

        t_pin_rel.join().expect("pin/release thread joined");
        t_dedup.join().expect("dedup/idempotent thread joined");
        done.store(true, Ordering::Release);
        t_ckpt.join().expect("checkpoint thread joined");

        // Expected refcount: 11 baseline + `rounds` net pins.
        let expected_rc = 11 + rounds as u64;
        assert_eq!(
            fabric.cas.refcount_of(extent_ptr.content_id),
            Some(expected_rc)
        );
    }

    // Reopen from disk and verify exact refcount survived concurrent checkpoints & tail ops.
    {
        let (fabric, _) = reopen_single_fabric(dir.path(), &target)?;
        let expected_rc = 11 + rounds as u64;
        assert_eq!(
            fabric.cas.refcount_of(extent_ptr.content_id),
            Some(expected_rc),
            "restarted CAS refcount must match exact pre-restart count (no double-replay or pin leak)"
        );
        assert_eq!(fabric.get(&extent_ptr)?, payload);
    }
    Ok(())
}

fn make_base_and_delta_ptrs() -> (ExtentPtr, ExtentPtr) {
    let base = ExtentPtr {
        content_id: ContentId::from_bytes(b"b3-base-chunk"),
        slab_id: SlabId(10),
        byte_offset: 0,
        stored_len: 512,
        raw_len: 4096,
        codec: Codec::Zstd,
        delta_base: None,
    };
    let delta = ExtentPtr {
        content_id: ContentId::from_bytes(b"b3-delta-chunk"),
        slab_id: SlabId(10),
        byte_offset: 512,
        stored_len: 64,
        raw_len: 4096,
        codec: Codec::Delta,
        delta_base: base.as_base().map(|mut b| {
            b.codec = BaseCodec::Zstd;
            b
        }),
    };
    (base, delta)
}

fn write_and_replay_checkpoint(
    dir: &Path,
    img_name: &str,
    replica: ReplicaId,
    ops: Vec<WalOp>,
) -> Result<CasIndex> {
    let img = dir.join(img_name);
    let ckpt_frame = WalFrame { ops }.encode()?;
    let payload = &ckpt_frame[12..ckpt_frame.len() - 32];
    {
        let transport = BlockTransport::new();
        let ring = transport.open_or_format_disk(replica, &img, 16 << 20, "disk-0")?;
        let seq = ring.append_frame(payload)?;
        ring.checkpoint(seq, Some(payload))?;
    }
    let transport = BlockTransport::new();
    let ring = transport.open_or_format_disk(replica, &img, 16 << 20, "disk-0")?;
    let dir_idx = StripeDir::new();
    let cas = CasIndex::new();
    let pending = Mutex::new(HashMap::new());
    let _wal = MetaWal::open_and_replay_ring(ring, None, &dir_idx, &cas, &pending)?;
    Ok(cas)
}

#[test]
fn b3_two_phase_checkpoint_replay_handles_delta_before_base_with_exact_refcounts() -> Result<()> {
    let dir = TempDir::new()?;
    let (base, delta) = make_base_and_delta_ptrs();

    // Out-of-order checkpoint frame where `delta` precedes `base`!
    // Base has exact absolute refcount=3 (2 logical refs + 1 ref from `delta`).
    let cas = write_and_replay_checkpoint(
        dir.path(),
        "b3-two-phase.img",
        ReplicaId([3; 16]),
        vec![
            WalOp::CheckpointBegin,
            WalOp::RegisterSlabTotal(SlabId(10), 4096),
            WalOp::RestoreLive(delta, 2),
            WalOp::RestoreLive(base, 3),
        ],
    )?;

    // Exact refcounts: delta=2 (not dropped!), base=3 (not double-counted to 4!).
    assert_eq!(cas.refcount_of(delta.content_id), Some(2));
    assert_eq!(cas.refcount_of(base.content_id), Some(3));

    // Releasing delta twice cascades -1 to base (3 -> 2), then releasing base twice reaches 0.
    cas.release_batch(&[delta, delta])?;
    assert_eq!(cas.refcount_of(delta.content_id), None);
    assert_eq!(cas.refcount_of(base.content_id), Some(2));
    cas.release_batch(&[base, base])?;
    assert_eq!(cas.refcount_of(base.content_id), None);
    assert_eq!(cas.live_bytes(), 0);
    Ok(())
}

#[test]
fn b3_checkpoint_replay_fails_closed_on_orphan_delta_and_under_referenced_base() -> Result<()> {
    let dir = TempDir::new()?;
    let (base, delta) = make_base_and_delta_ptrs();
    let mut delta2 = delta;
    delta2.content_id = ContentId::from_bytes(b"b3-delta-chunk-2");

    // Case 1: Orphan delta (base missing) must fail closed with Corruption.
    let err = write_and_replay_checkpoint(
        dir.path(),
        "b3-orphan.img",
        ReplicaId([4; 16]),
        vec![
            WalOp::CheckpointBegin,
            WalOp::RegisterSlabTotal(SlabId(10), 4096),
            WalOp::RestoreLive(delta, 1),
        ],
    )
    .err()
    .expect("orphan delta checkpoint must fail closed");
    assert!(matches!(err, Error::Corruption(_)));

    // Case 2: Two deltas referencing a base with refcount=1 (< 2) must fail closed.
    let err = write_and_replay_checkpoint(
        dir.path(),
        "b3-underref.img",
        ReplicaId([5; 16]),
        vec![
            WalOp::CheckpointBegin,
            WalOp::RegisterSlabTotal(SlabId(10), 4096),
            WalOp::RestoreLive(base, 1),
            WalOp::RestoreLive(delta, 1),
            WalOp::RestoreLive(delta2, 1),
        ],
    )
    .err()
    .expect("under-referenced delta base must fail closed");
    assert!(matches!(err, Error::Corruption(_)));
    Ok(())
}

#[test]
fn b3_ring_fallback_checkpoint_does_not_merge_stale_store_checkpoint() -> Result<()> {
    let dir = TempDir::new()?;
    let img = dir.path().join("b3-ring-fallback.img");
    let replica = ReplicaId([6; 16]);

    let make_ptr = |seed: &[u8], off: u32| ExtentPtr {
        content_id: ContentId::from_bytes(seed),
        slab_id: SlabId(20),
        byte_offset: off,
        stored_len: 256,
        raw_len: 4096,
        codec: Codec::Zstd,
        delta_base: None,
    };
    let ptr_a = make_ptr(b"fallback-A", 0);
    let ptr_b = make_ptr(b"fallback-B", 256);
    let ptr_c = make_ptr(b"fallback-C", 512);
    let loc = Arc::new(SlabLoc {
        slab_id: SlabId(20),
        primary_node: "node-1".into(),
        primary_replica: replica.0,
        shards: vec![ShardLoc {
            index: 0,
            replica: replica.0,
            node: "node-1".into(),
        }],
    });
    let stripe = Arc::new(StripeRecord {
        header: StripeHeader {
            version: StripeHeader::VERSION,
            slab_id: SlabId(20),
            stripe_index: 0,
            logical_offset: 0,
            payload_bytes: 768,
            padded_stripe_bytes: 4096,
            shard_bytes: 4096,
            profile: ErasureProfile::Single,
        },
        location: loc,
        shard_disk_offsets: vec![Some(0)],
        shard_digests: vec![ChunkId::from_bytes(b"s20")],
    });

    let store = crate::test_support::create_store(
        dir.path(),
        "b3-store.img",
        16 << 20,
        Limits::for_memory_budget(8 << 20)?,
    )?;
    {
        let transport = BlockTransport::new();
        let ring = transport.open_or_format_disk(replica, &img, 32 << 20, "disk-0")?;
        let dir_idx = StripeDir::new();
        let cas = CasIndex::new();
        let pending = Mutex::new(HashMap::new());
        let wal = MetaWal::open_and_replay_ring(ring, Some(&store), &dir_idx, &cas, &pending)?;

        // Commit A(rc=2) and B(rc=1), then checkpoint into volume::Store.
        wal.apply_committed_stripes(
            || {
                Ok((
                    (),
                    vec![Arc::clone(&stripe)],
                    vec![(ptr_a, 2), (ptr_b, 1)],
                    Vec::new(),
                ))
            },
            |()| {
                dir_idx.insert((*stripe).clone());
                cas.register_slab_bytes(SlabId(20), 768);
                cas.insert_live(ptr_a, None, 2)?;
                cas.insert_live(ptr_b, None, 1)?;
                Ok(())
            },
        )?;
        wal.force_checkpoint(&dir_idx, &cas, &pending, Some(&store))?;

        // Mutate state: delete B, pin A (2 -> 3), commit C (rc=1).
        wal.apply_releases(&cas, &[ptr_b])?;
        let _ = wal.apply_pins(&cas, &[ptr_a], false)?;
        wal.apply_committed_stripes(
            || Ok(((), Vec::new(), vec![(ptr_c, 1)], Vec::new())),
            |()| {
                cas.insert_live(ptr_c, None, 1)?;
                Ok(())
            },
        )?;

        // Hold an active write transaction on `store` so `persist_store_checkpoint` hits
        // `ResourceExhausted` and falls back to an embedded ring snapshot checkpoint!
        let hold_tx = store.begin_write_wait(DEFAULT_KV_COMMIT_TIMEOUT)?;
        wal.force_checkpoint(&dir_idx, &cas, &pending, Some(&store))?;
        hold_tx.abort()?;
    }

    // Reopen from disk with BOTH `ring` and the stale `store` checkpoint.
    let transport = BlockTransport::new();
    let ring = transport.open_or_format_disk(replica, &img, 32 << 20, "disk-0")?;
    let dir_reopen = StripeDir::new();
    let cas_reopen = CasIndex::new();
    let pending_reopen = Mutex::new(HashMap::new());
    let _wal = MetaWal::open_and_replay_ring(
        ring,
        Some(&store),
        &dir_reopen,
        &cas_reopen,
        &pending_reopen,
    )?;

    assert_eq!(
        cas_reopen.refcount_of(ptr_a.content_id),
        Some(3),
        "A refcount must be exact 3 (never doubled to 5 by merging stale store checkpoint)"
    );
    assert_eq!(
        cas_reopen.refcount_of(ptr_b.content_id),
        None,
        "deleted B must NEVER be resurrected from stale store checkpoint"
    );
    assert_eq!(cas_reopen.refcount_of(ptr_c.content_id), Some(1));
    Ok(())
}
