use super::*;
use contracts::slab::BaseCodec;
use model::binary::{assert_codec_contract, assert_rejects_legacy_json};

#[test]
fn meta_checkpoint_head_satisfies_codec_contract() {
    let sample = MetaCheckpointHead {
        checkpoint_seq: 42,
        chunk_count: 3,
        total_bytes: 120_000,
        payload_digest: ChunkId::from_bytes(b"ckpt-payload").0,
    };
    assert_codec_contract(
        &sample,
        MetaCheckpointHead::encode,
        MetaCheckpointHead::decode,
    );
    assert_rejects_legacy_json(MetaCheckpointHead::decode);
}

#[test]
fn meta_wal_frame_satisfies_codec_contract() {
    let loc = Arc::new(SlabLoc {
        slab_id: SlabId(7),
        primary_node: "node-1".into(),
        primary_replica: [1; 16],
        shards: vec![ShardLoc {
            index: 0,
            replica: [1; 16],
            node: "node-1".into(),
        }],
    });
    let rec = StripeRecord {
        header: StripeHeader {
            version: StripeHeader::VERSION,
            slab_id: SlabId(7),
            stripe_index: 0,
            logical_offset: 0,
            payload_bytes: 1024,
            padded_stripe_bytes: 4096,
            shard_bytes: 4096,
            profile: ErasureProfile::Single,
        },
        location: Arc::clone(&loc),
        shard_disk_offsets: vec![Some(128)],
        shard_digests: vec![ChunkId::from_bytes(b"shard-0")],
    };
    let ptr = ExtentPtr {
        content_id: ContentId::from_bytes(b"wal-ptr"),
        slab_id: SlabId(7),
        byte_offset: 0,
        stored_len: 512,
        raw_len: 1024,
        codec: Codec::Zstd,
        delta_base: None,
    };
    let delta = ExtentPtr {
        content_id: ContentId::from_bytes(b"wal-delta"),
        slab_id: SlabId(7),
        byte_offset: 512,
        stored_len: 64,
        raw_len: 1024,
        codec: Codec::Delta,
        delta_base: ptr.as_base().map(|mut b| {
            b.codec = BaseCodec::Zstd;
            b
        }),
    };
    let sample = WalFrame {
        ops: vec![
            WalOp::CheckpointBegin,
            WalOp::AllocationFence(SlabId(7)),
            WalOp::Stripe(rec.clone()),
            WalOp::CheckpointStripe(rec),
            WalOp::CommitLive(ptr, 2),
            WalOp::Pin(ptr.content_id, 3),
            WalOp::Release(delta),
            WalOp::Relocated(ptr, delta),
            WalOp::RegisterSlabTotal(SlabId(7), 1024),
            WalOp::RestoreLive(ptr, 4),
            WalOp::RetireSlab(SlabId(7)),
            WalOp::ReleaseIdempotent([0xAB; 32], ptr),
            WalOp::ReleaseToken([0xCD; 32]),
            WalOp::Acquisition([0xEF; 32], ptr),
            WalOp::Settlement([0xEF; 32], [0xCD; 32]),
            WalOp::PendingDeleteSlab((*loc).clone()),
            WalOp::CompleteDeleteSlab(SlabId(7)),
            WalOp::ReserveSlab((*loc).clone()),
        ],
    };
    assert_codec_contract(&sample, WalFrame::encode, WalFrame::decode);
    assert_rejects_legacy_json(WalFrame::decode);
}

#[test]
fn idempotent_release_tokens_survive_wal_replay_and_prevent_double_release() {
    use crate::slab::block_transport::BlockTransport;
    use contracts::replication::ReplicaId;

    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("wal-idempotent.img");
    let replica = ReplicaId([1; 16]);
    let ptr = ExtentPtr {
        content_id: ContentId::from_bytes(b"shared-wal-extent"),
        slab_id: SlabId(42),
        byte_offset: 0,
        stored_len: 512,
        raw_len: 4096,
        codec: Codec::Zstd,
        delta_base: None,
    };
    let token = *blake3::hash(b"mig-release-token-1").as_bytes();
    let live_rc = |cas: &CasIndex| -> Option<u64> { cas.refcount_of(ptr.content_id) };

    // Commit shared extent with refcount=2, then record one idempotent release.
    {
        let transport = BlockTransport::new();
        let ring = transport
            .open_or_format_disk(replica, &img, 32 << 20, "disk-0")
            .unwrap();
        let dir_idx = StripeDir::new();
        let cas = CasIndex::new();
        let pending = Mutex::new(HashMap::new());
        let wal = MetaWal::open_and_replay_ring(ring, None, &dir_idx, &cas, &pending).unwrap();
        wal.apply_committed_stripes(
            || Ok(((), Vec::new(), vec![(ptr, 2)], Vec::new())),
            |()| {
                cas.register_slab_bytes(ptr.slab_id, 4096);
                cas.insert_live(ptr, None, 2)?;
                Ok(())
            },
        )
        .unwrap();
        wal.apply_idempotent_releases(&cas, &[(token, ptr)])
            .unwrap();
        assert_eq!(live_rc(&cas), Some(1));
    }

    // Reopen WAL from disk: replay must restore rc=1 AND the applied token,
    // and replaying the same token again must be a no-op (rc stays 1).
    {
        let transport = BlockTransport::new();
        let ring = transport
            .open_or_format_disk(replica, &img, 32 << 20, "disk-0")
            .unwrap();
        let dir_idx = StripeDir::new();
        let cas = CasIndex::new();
        let pending = Mutex::new(HashMap::new());
        let wal = MetaWal::open_and_replay_ring(ring, None, &dir_idx, &cas, &pending).unwrap();
        assert_eq!(live_rc(&cas), Some(1));
        assert!(cas.release_tokens.lock().contains(&token));

        wal.apply_idempotent_releases(&cas, &[(token, ptr)])
            .unwrap();
        assert_eq!(live_rc(&cas), Some(1));
    }
}

#[test]
fn concurrent_wal_checkpoint_and_idempotent_release_never_deadlock() {
    use crate::slab::block_transport::BlockTransport;
    use contracts::replication::ReplicaId;
    use std::sync::{
        Barrier,
        atomic::{AtomicBool, Ordering},
    };

    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("wal-concurrent-ckpt.img");
    let replica = ReplicaId([2; 16]);
    let ptr = ExtentPtr {
        content_id: ContentId::from_bytes(b"concurrent-checkpoint-extent"),
        slab_id: SlabId(77),
        byte_offset: 0,
        stored_len: 512,
        raw_len: 4096,
        codec: Codec::Zstd,
        delta_base: None,
    };
    let rounds = 96u64;
    let transport = BlockTransport::new();
    let ring = transport
        .open_or_format_disk(replica, &img, 32 << 20, "disk-0")
        .unwrap();
    let dir_idx = Arc::new(StripeDir::new());
    let cas = Arc::new(CasIndex::new());
    let pending = Arc::new(Mutex::new(HashMap::new()));
    let wal = MetaWal::open_and_replay_ring(ring, None, &dir_idx, &cas, &pending).unwrap();
    let wal = Arc::new(wal);

    wal.apply_committed_stripes(
        || Ok(((), Vec::new(), vec![(ptr, rounds + 1)], Vec::new())),
        |()| {
            cas.register_slab_bytes(ptr.slab_id, 4096);
            cas.insert_live(ptr, None, rounds + 1)?;
            Ok(())
        },
    )
    .unwrap();

    let barrier = Arc::new(Barrier::new(2));
    let done = Arc::new(AtomicBool::new(false));
    let w_ckpt = Arc::clone(&wal);
    let d_ckpt = Arc::clone(&dir_idx);
    let c_ckpt = Arc::clone(&cas);
    let p_ckpt = Arc::clone(&pending);
    let b_ckpt = Arc::clone(&barrier);
    let done_ckpt = Arc::clone(&done);
    let ckpt_thread = std::thread::spawn(move || {
        b_ckpt.wait();
        while !done_ckpt.load(Ordering::Acquire) {
            w_ckpt
                .checkpoint_if_needed(&d_ckpt, &c_ckpt, &p_ckpt, None)
                .unwrap();
        }
        w_ckpt
            .checkpoint_if_needed(&d_ckpt, &c_ckpt, &p_ckpt, None)
            .unwrap();
    });

    let w_rel = Arc::clone(&wal);
    let c_rel = Arc::clone(&cas);
    let b_rel = Arc::clone(&barrier);
    let done_rel = Arc::clone(&done);
    let rel_thread = std::thread::spawn(move || {
        b_rel.wait();
        for i in 0..rounds {
            let tok = *blake3::hash(&i.to_be_bytes()).as_bytes();
            w_rel
                .apply_idempotent_releases(&c_rel, &[(tok, ptr)])
                .unwrap();
            w_rel
                .apply_idempotent_releases(&c_rel, &[(tok, ptr)])
                .unwrap();
        }
        done_rel.store(true, Ordering::Release);
    });

    ckpt_thread.join().expect("checkpoint thread completed");
    rel_thread.join().expect("release thread completed");
    assert!(
        wal.checkpoint_seq() > 0,
        "expected overlapping >50% ring checkpoint to execute"
    );
    drop(wal);
    drop(transport);

    let transport2 = BlockTransport::new();
    let ring2 = transport2
        .open_or_format_disk(replica, &img, 32 << 20, "disk-0")
        .unwrap();
    let dir_reopen = StripeDir::new();
    let cas_reopen = CasIndex::new();
    let pending_reopen = Mutex::new(HashMap::new());
    let _wal_reopen =
        MetaWal::open_and_replay_ring(ring2, None, &dir_reopen, &cas_reopen, &pending_reopen)
            .unwrap();
    assert_eq!(cas_reopen.refcount_of(ptr.content_id), Some(1));
    assert_eq!(cas_reopen.release_tokens.lock().len(), rounds as usize);
}

#[test]
fn append_failure_does_not_publish_uncommitted_cas_across_checkpoint_and_reopen() {
    use crate::slab::block_transport::BlockTransport;
    use contracts::replication::ReplicaId;
    use std::sync::atomic::{AtomicBool, Ordering};

    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("wal-append-fail.img");
    let replica = ReplicaId([3; 16]);
    let committed_ptr = ExtentPtr {
        content_id: ContentId::from_bytes(b"committed-before-append-failure"),
        slab_id: SlabId(51),
        byte_offset: 0,
        stored_len: 512,
        raw_len: 4096,
        codec: Codec::Zstd,
        delta_base: None,
    };
    let uncommitted_ptr = ExtentPtr {
        content_id: ContentId::from_bytes(b"uncommitted-after-append-failure"),
        slab_id: SlabId(52),
        byte_offset: 0,
        stored_len: 512,
        raw_len: 4096,
        codec: Codec::Zstd,
        delta_base: None,
    };

    {
        let transport = BlockTransport::new();
        let ring = transport
            .open_or_format_disk(replica, &img, 32 << 20, "disk-0")
            .unwrap();
        let dir_idx = StripeDir::new();
        let cas = CasIndex::new();
        let pending = Mutex::new(HashMap::new());
        let wal = MetaWal::open_and_replay_ring(ring, None, &dir_idx, &cas, &pending).unwrap();

        // 1. Commit baseline extent durably.
        wal.apply_committed_stripes(
            || Ok(((), Vec::new(), vec![(committed_ptr, 1)], Vec::new())),
            |()| {
                cas.register_slab_bytes(committed_ptr.slab_id, 4096);
                cas.insert_live(committed_ptr, None, 1)?;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(cas.refcount_of(committed_ptr.content_id), Some(1));

        // 2. Staging failure must not invoke publish_cas or mutate CAS.
        let publish_ran = AtomicBool::new(false);
        let err = wal
            .apply_committed_stripes(
                || Err(Error::Conflict("staged validation failed".into())),
                |()| {
                    publish_ran.store(true, Ordering::SeqCst);
                    cas.insert_live(uncommitted_ptr, None, 1)?;
                    Ok(())
                },
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Conflict);
        assert!(!publish_ran.load(Ordering::SeqCst));
        assert_eq!(cas.refcount_of(uncommitted_ptr.content_id), None);

        // 3. Fill the ring WAL with replay-valid `(OP_PIN, OP_RELEASE)` frames until remaining
        // free space is smaller than the next frame (while leaving enough slack for a subsequent
        // embedded checkpoint), then attempt to commit `uncommitted_ptr`. The definite append
        // failure must leave CAS untouched.
        let big_pins: Vec<(ContentId, u64)> = vec![(committed_ptr.content_id, 1); 2048];
        let slack = 64 * 1024u64;
        while wal.used_bytes().saturating_add(slack) < wal.capacity_bytes() {
            wal.append_pin_release_padding(&cas, committed_ptr, 256)
                .unwrap();
        }

        let append_err = wal
            .apply_committed_stripes(
                || Ok(((), Vec::new(), vec![(uncommitted_ptr, 1)], big_pins.clone())),
                |()| {
                    publish_ran.store(true, Ordering::SeqCst);
                    cas.register_slab_bytes(uncommitted_ptr.slab_id, 4096);
                    cas.insert_live(uncommitted_ptr, None, 1)?;
                    Ok(())
                },
            )
            .unwrap_err();
        assert_eq!(append_err.kind(), ErrorKind::ResourceExhausted);
        assert!(
            !publish_ran.load(Ordering::SeqCst),
            "publish_cas must not run when WAL append fails"
        );
        assert_eq!(cas.refcount_of(uncommitted_ptr.content_id), None);

        // 4. Checkpoint after the definite append failure must succeed and MUST NOT publish
        // `uncommitted_ptr` into the checkpoint snapshot.
        wal.force_checkpoint(&dir_idx, &cas, &pending, None)
            .unwrap();

        // 5. Post-WAL publish_cas failure fences this WAL handle against further checkpoints
        // or publications. Use a replay-valid pin targeting `committed_ptr`.
        let fence_err = wal
            .apply_committed_stripes(
                || {
                    Ok((
                        (),
                        Vec::new(),
                        Vec::new(),
                        vec![(committed_ptr.content_id, 1)],
                    ))
                },
                |()| Err(Error::Conflict("simulated post-wal failure".into())),
            )
            .unwrap_err();
        assert_eq!(fence_err.kind(), ErrorKind::Conflict);
        let ckpt_err = wal
            .force_checkpoint(&dir_idx, &cas, &pending, None)
            .unwrap_err();
        assert_eq!(ckpt_err.kind(), ErrorKind::OutcomeUnknown);
        let pub_err = wal
            .apply_committed_stripes(
                || Ok(((), Vec::new(), vec![(uncommitted_ptr, 1)], Vec::new())),
                |()| Ok(()),
            )
            .unwrap_err();
        assert_eq!(pub_err.kind(), ErrorKind::OutcomeUnknown);
    }

    // Reopen from disk: committed extent (plus durably logged post-checkpoint pin) survives,
    // uncommitted extent is absent.
    let transport2 = BlockTransport::new();
    let ring2 = transport2
        .open_or_format_disk(replica, &img, 32 << 20, "disk-0")
        .unwrap();
    let dir_reopen = StripeDir::new();
    let cas_reopen = CasIndex::new();
    let pending_reopen = Mutex::new(HashMap::new());
    let _wal_reopen =
        MetaWal::open_and_replay_ring(ring2, None, &dir_reopen, &cas_reopen, &pending_reopen)
            .unwrap();
    assert_eq!(cas_reopen.refcount_of(committed_ptr.content_id), Some(2));
    assert_eq!(cas_reopen.refcount_of(uncommitted_ptr.content_id), None);
}

#[test]
fn successive_release_intents_with_identical_key_and_extent_both_decrement_while_retry_is_idempotent()
 {
    use crate::slab::block_transport::BlockTransport;
    use contracts::{
        replication::ReplicaId,
        slab::release_intent::{build_release_intent_entry, decode_release_intent_items},
    };

    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("wal-successive-intents.img");
    let replica = ReplicaId([4; 16]);
    let ptr = ExtentPtr {
        content_id: ContentId::from_bytes(b"recreated-volume-shared-extent"),
        slab_id: SlabId(61),
        byte_offset: 0,
        stored_len: 512,
        raw_len: 4096,
        codec: Codec::Zstd,
        delta_base: None,
    };
    let domain = b"pool-block-delete";
    let source_key = b"shard/0/vol/1/sector/0";

    let (k1, v1) = build_release_intent_entry(domain, source_key, &[ptr])
        .unwrap()
        .unwrap();
    let (k2, v2) = build_release_intent_entry(domain, source_key, &[ptr])
        .unwrap()
        .unwrap();
    assert_ne!(k1, k2);
    let items1 = decode_release_intent_items(&k1, &v1).unwrap();
    let items1_retry = decode_release_intent_items(&k1, &v1).unwrap();
    let items2 = decode_release_intent_items(&k2, &v2).unwrap();
    let items2_retry = decode_release_intent_items(&k2, &v2).unwrap();

    {
        let transport = BlockTransport::new();
        let ring = transport
            .open_or_format_disk(replica, &img, 32 << 20, "disk-0")
            .unwrap();
        let dir_idx = StripeDir::new();
        let cas = CasIndex::new();
        let pending = Mutex::new(HashMap::new());
        let wal = MetaWal::open_and_replay_ring(ring, None, &dir_idx, &cas, &pending).unwrap();

        // Shared extent held by 1 permanent reference + 2 successive volume lifetimes (rc = 3).
        wal.apply_committed_stripes(
            || Ok(((), Vec::new(), vec![(ptr, 3)], Vec::new())),
            |()| {
                cas.register_slab_bytes(ptr.slab_id, 4096);
                cas.insert_live(ptr, None, 3)?;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(cas.refcount_of(ptr.content_id), Some(3));

        // First deletion lifetime + idempotent retry of the same persisted intent.
        wal.apply_idempotent_releases(&cas, &items1).unwrap();
        assert_eq!(cas.refcount_of(ptr.content_id), Some(2));
        wal.apply_idempotent_releases(&cas, &items1_retry).unwrap();
        assert_eq!(cas.refcount_of(ptr.content_id), Some(2));

        // Second deletion lifetime with identical source key and extent pointer must decrement.
        wal.apply_idempotent_releases(&cas, &items2).unwrap();
        assert_eq!(cas.refcount_of(ptr.content_id), Some(1));
        wal.apply_idempotent_releases(&cas, &items2_retry).unwrap();
        assert_eq!(cas.refcount_of(ptr.content_id), Some(1));
    }

    // Reopen from disk and replay both intents: both tokens survived and stay idempotent.
    let transport2 = BlockTransport::new();
    let ring2 = transport2
        .open_or_format_disk(replica, &img, 32 << 20, "disk-0")
        .unwrap();
    let dir_reopen = StripeDir::new();
    let cas_reopen = CasIndex::new();
    let pending_reopen = Mutex::new(HashMap::new());
    let wal_reopen =
        MetaWal::open_and_replay_ring(ring2, None, &dir_reopen, &cas_reopen, &pending_reopen)
            .unwrap();
    assert_eq!(cas_reopen.refcount_of(ptr.content_id), Some(1));
    wal_reopen
        .apply_idempotent_releases(&cas_reopen, &items1)
        .unwrap();
    wal_reopen
        .apply_idempotent_releases(&cas_reopen, &items2)
        .unwrap();
    assert_eq!(cas_reopen.refcount_of(ptr.content_id), Some(1));
}

#[test]
fn allocation_fence_retains_each_namespace_after_out_of_order_completed_deletes() -> Result<()> {
    use crate::slab::BlockTransport;
    use contracts::replication::ReplicaId;

    let dir = tempfile::tempdir()?;
    let img = dir.path().join("allocation-fence.img");
    let replica = ReplicaId([1; 16]);
    let directory = StripeDir::new();
    let cas = CasIndex::new();
    let pending = Mutex::new(HashMap::new());
    {
        let transport = BlockTransport::new();
        let ring = transport.open_or_format_disk(replica, &img, 16 << 20, "disk-0")?;
        let wal = MetaWal::open_and_replay_ring(ring, None, &directory, &cas, &pending)?;
        // The lower numeric namespace's largest allocation must not be forgotten
        // by either an allocation in a greater namespace or a belated lower ID.
        for slab_id in [
            SlabId((1 << 32) | 9),
            SlabId((2 << 32) | 4),
            SlabId((1 << 32) | 3),
        ] {
            let location = Arc::new(SlabLoc {
                slab_id,
                primary_node: "node".into(),
                primary_replica: replica.0,
                shards: vec![ShardLoc {
                    index: 0,
                    replica: replica.0,
                    node: "node".into(),
                }],
            });
            wal.reserve_slab_layout(&directory, &location)?;
            assert!(wal.apply_pending_delete_slab(&directory, &pending, location)?);
            wal.apply_complete_delete_slab(&pending, slab_id)?;
        }
        assert!(wal.unresolved_reservations().is_empty());
        assert!(pending.lock().is_empty());
        assert_eq!(wal.max_local_seq(1), 9);
        assert_eq!(wal.max_local_seq(2), 4);
        wal.force_checkpoint(&directory, &cas, &pending, None)?;
    }
    let transport = BlockTransport::new();
    let ring = transport.open_or_format_disk(replica, &img, 16 << 20, "disk-0")?;
    let wal = MetaWal::open_and_replay_ring(ring, None, &directory, &cas, &pending)?;
    assert_eq!(wal.max_local_seq(1), 9);
    assert_eq!(wal.max_local_seq(2), 4);
    assert_eq!(wal.max_local_seq(3), 0);
    assert!(wal.unresolved_reservations().is_empty());
    assert!(pending.lock().is_empty());
    assert_eq!(cas.total_bytes(), 0);
    Ok(())
}

#[test]
fn acquisition_marker_and_pin_replay_from_checkpoint_and_one_tail_release() -> Result<()> {
    use crate::slab::BlockTransport;
    use contracts::replication::ReplicaId;
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("acquisition.img");
    let ptr = ExtentPtr {
        content_id: ContentId::from_bytes(b"data"),
        slab_id: SlabId(17),
        byte_offset: 0,
        stored_len: 4,
        raw_len: 4,
        codec: Codec::Raw,
        delta_base: None,
    };
    let token = [91; 32];
    for pass in 0..3 {
        let transport = BlockTransport::new();
        let ring = transport.open_or_format_disk(ReplicaId([1; 16]), &img, 32 << 20, "disk-0")?;
        let directory = StripeDir::new();
        let cas = CasIndex::new();
        let pending = Mutex::new(HashMap::new());
        let wal = MetaWal::open_and_replay_ring(ring, None, &directory, &cas, &pending)?;
        if pass == 0 {
            wal.apply_pins(&cas, &[ptr], true)?;
            wal.pin_frame(&cas, &[ptr], true, Some((token, ptr)))?;
            wal.force_checkpoint(&directory, &cas, &pending, None)?;
        }
        assert_eq!(cas.acquisitions.lock().get(&token), Some(&ptr));
        let used = wal.used_bytes();
        for _ in 0..100 {
            wal.pin_frame(&cas, &[ptr], true, Some((token, ptr)))?;
        }
        assert_eq!(wal.used_bytes(), used);
        assert_eq!(
            cas.refcount_of(ptr.content_id),
            Some(if pass == 2 { 1 } else { 2 })
        );
        if pass != 0 {
            wal.apply_idempotent_releases(&cas, &[(token, ptr)])?;
            assert_eq!(cas.refcount_of(ptr.content_id), Some(1));
        }
    }
    Ok(())
}

#[test]
fn follower_imports_one_delta_base_edge_in_the_acquisition_frame() -> Result<()> {
    use crate::slab::BlockTransport;
    use contracts::replication::ReplicaId;
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("delta.img");
    let base = ExtentPtr {
        content_id: ContentId::from_bytes(b"base"),
        slab_id: SlabId(17),
        byte_offset: 0,
        stored_len: 1024,
        raw_len: 1024,
        codec: Codec::Raw,
        delta_base: None,
    };
    let ptr = ExtentPtr {
        content_id: ContentId::from_bytes(b"delta"),
        slab_id: SlabId(18),
        stored_len: 64,
        codec: Codec::Delta,
        delta_base: base.as_base(),
        ..base
    };
    let token = [17; 32];
    for reopened in [false, true] {
        let transport = BlockTransport::new();
        let ring = transport.open_or_format_disk(ReplicaId([1; 16]), &img, 32 << 20, "disk-0")?;
        let cas = CasIndex::new();
        let wal = MetaWal::open_and_replay_ring(
            ring,
            None,
            &StripeDir::new(),
            &cas,
            &Mutex::new(HashMap::new()),
        )?;
        wal.pin_frame(&cas, &[ptr], true, Some((token, ptr)))?;
        assert_eq!(cas.refcount_of(base.content_id), Some(1));
        assert_eq!(cas.refcount_of(ptr.content_id), Some(1));
        if reopened {
            wal.apply_idempotent_releases(&cas, &[(token, ptr)])?;
            assert_eq!(cas.live_bytes(), 0);
            assert_eq!(cas.refcount_of(base.content_id), None);
            assert_eq!(cas.refcount_of(ptr.content_id), None);
        }
    }
    Ok(())
}

#[test]
fn replay_restores_exact_single_and_counted_pins_and_rejects_invalid_pin_targets() -> Result<()> {
    use crate::slab::block_transport::BlockTransport;
    use contracts::replication::ReplicaId;

    let replica = ReplicaId([8; 16]);
    let ptr = ExtentPtr {
        content_id: ContentId::from_bytes(b"live-pin-target"),
        slab_id: SlabId(77),
        byte_offset: 0,
        stored_len: 512,
        raw_len: 4096,
        codec: Codec::Zstd,
        delta_base: None,
    };

    // 1. Valid single (`OP_PIN`) and counted (`OP_PIN_N`) pins replay with exact reference counts
    // both directly from the incremental tail and across a checkpoint boundary.
    {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("valid-pins.img");
        {
            let transport = BlockTransport::new();
            let ring = transport.open_or_format_disk(replica, &img, 32 << 20, "disk-0")?;
            let dir_idx = StripeDir::new();
            let cas = CasIndex::new();
            let pending = Mutex::new(HashMap::new());
            let wal = MetaWal::open_and_replay_ring(ring, None, &dir_idx, &cas, &pending)?;

            wal.apply_committed_stripes(
                || Ok(((), Vec::new(), vec![(ptr, 1)], Vec::new())),
                |()| {
                    cas.register_slab_bytes(ptr.slab_id, 4096);
                    cas.insert_live(ptr, None, 1)?;
                    Ok(())
                },
            )?;
            let (pinned1, vanished1) = wal.apply_pin_hits(&cas, &[(0, ptr.content_id, 1)])?;
            assert_eq!(pinned1.len(), 1);
            assert!(vanished1.is_empty());
            let (pinned5, vanished5) = wal.apply_pin_hits(&cas, &[(0, ptr.content_id, 5)])?;
            assert_eq!(pinned5.len(), 1);
            assert!(vanished5.is_empty());
            assert_eq!(cas.refcount_of(ptr.content_id), Some(7));
            assert_eq!(cas.slab_live_extents(ptr.slab_id), Some(7));
        }

        // Direct incremental replay without checkpointing.
        {
            let transport = BlockTransport::new();
            let ring = transport.open_or_format_disk(replica, &img, 32 << 20, "disk-0")?;
            let dir_idx = StripeDir::new();
            let cas = CasIndex::new();
            let pending = Mutex::new(HashMap::new());
            let wal = MetaWal::open_and_replay_ring(ring, None, &dir_idx, &cas, &pending)?;
            assert_eq!(cas.refcount_of(ptr.content_id), Some(7));
            assert_eq!(cas.slab_live_extents(ptr.slab_id), Some(7));

            // Checkpoint, then apply another single + counted pin on top of the checkpoint.
            wal.force_checkpoint(&dir_idx, &cas, &pending, None)?;
            let _ = wal.apply_pins(&cas, &[ptr], false)?;
            let _ = wal.apply_pin_hits(&cas, &[(0, ptr.content_id, 4)])?;
            assert_eq!(cas.refcount_of(ptr.content_id), Some(12));
        }

        // Replay checkpoint + post-checkpoint single and counted pins.
        {
            let transport = BlockTransport::new();
            let ring = transport.open_or_format_disk(replica, &img, 32 << 20, "disk-0")?;
            let dir_idx = StripeDir::new();
            let cas = CasIndex::new();
            let pending = Mutex::new(HashMap::new());
            let _wal = MetaWal::open_and_replay_ring(ring, None, &dir_idx, &cas, &pending)?;
            assert_eq!(cas.refcount_of(ptr.content_id), Some(12));
            assert_eq!(cas.slab_live_extents(ptr.slab_id), Some(12));
        }
    }

    // 2. Invalid pin targets (missing extent, released extent, retired slab) must stop recovery
    // with `ErrorKind::Corruption` for both single and counted pins.
    let ghost_cid = ContentId::from_bytes(b"never-committed-extent");
    let corrupt_cases: [(&str, Vec<WalOp>); 4] = [
        ("missing-single-pin", vec![WalOp::Pin(ghost_cid, 1)]),
        ("missing-counted-pin", vec![WalOp::Pin(ghost_cid, 4)]),
        (
            "released-extent-pin",
            vec![
                WalOp::CommitLive(ptr, 1),
                WalOp::Release(ptr),
                WalOp::Pin(ptr.content_id, 2),
            ],
        ),
        (
            "retired-slab-pin",
            vec![
                WalOp::CommitLive(ptr, 1),
                WalOp::RetireSlab(ptr.slab_id),
                WalOp::Pin(ptr.content_id, 1),
            ],
        ),
    ];

    for (label, ops) in corrupt_cases {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join(format!("{label}.img"));
        {
            let transport = BlockTransport::new();
            let ring = transport.open_or_format_disk(replica, &img, 32 << 20, "disk-0")?;
            let frame = WalFrame { ops }.encode()?;
            let payload = &frame[WAL_HEADER_BYTES..frame.len() - BLAKE3_TRAILER_LEN];
            ring.append_frame(payload)?;
        }
        let transport = BlockTransport::new();
        let ring = transport.open_or_format_disk(replica, &img, 32 << 20, "disk-0")?;
        let err = MetaWal::open_and_replay_ring(
            ring,
            None,
            &StripeDir::new(),
            &CasIndex::new(),
            &Mutex::new(HashMap::new()),
        )
        .err()
        .expect("invalid pin target must stop WAL replay");
        assert_eq!(
            err.kind(),
            ErrorKind::Corruption,
            "case '{label}' expected Corruption, got {err:?}"
        );
    }
    Ok(())
}
