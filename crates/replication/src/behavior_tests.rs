#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
use crate::{
    ApprovalApplyPort, BlockTransport, Clock, DEFAULT_ORPHAN_DELETE_GRACE_MS, OrphanReason,
    OrphanShardGc, OrphanShardGcConfig, PendingShardDelete, QuorumConfig, QuorumCoordinator,
    QuorumPeer, ReplState, SelfHealer, SlabConfig, SlabFabric,
    slab::ShardTransport,
    state::MAX_PENDING_DELETE_SCAN_LIMIT,
    test_support::{
        ManualClock, create_store, dummy_batch, grp_id, make_target, pattern_bytes, real_log,
        rep_id,
    },
};
use contracts::controller::{VoteReply, VoteRequest};
use contracts::replication::{
    AuthorityTerm, BrakeReason, FetchLogReply, FetchLogRequest, QuorumReplica, ReadFenceReply,
    ReadFenceRequest, ReconcilePolicy, ReplicaId, ReplicateReply, ReplicatedBatch, StripeHealth,
};
use contracts::slab::{SlabId, SlabPort};
use model::{Error, Result};
use std::{
    path::Path,
    sync::{Arc, Condvar, Mutex},
    thread,
    time::Duration,
};
use volume::{
    Limits,
    block_container::{MIN_CONTAINER_CAPACITY, RingWal},
};

fn open_embedded_cluster_transport(
    dir: &Path,
    nodes: u8,
) -> Result<(Arc<BlockTransport>, Arc<RingWal>)> {
    let local = Arc::new(BlockTransport::new());
    let mut ring = None;
    for i in 1..=nodes {
        let r = local.open_or_format_disk(
            rep_id(i),
            dir.join(format!("disk-{i}.img")),
            MIN_CONTAINER_CAPACITY,
            format!("disk-{i}"),
        )?;
        if i == 1 {
            ring = Some(r);
        }
    }
    let ring = ring.ok_or_else(|| Error::InvalidArgument("at least one node required".into()))?;
    Ok((local, ring))
}

fn flip_shard_bit(
    tx: &dyn ShardTransport,
    replica: ReplicaId,
    slab_id: SlabId,
    shard_index: u8,
    offset: u64,
) -> Result<()> {
    let mut b = tx.read_range(replica, slab_id, shard_index, offset, 1)?;
    b[0] ^= 0x01;
    tx.repair_range(replica, slab_id, shard_index, offset, &b)
}

fn has_shard(tx: &BlockTransport, replica: ReplicaId, slab_id: SlabId, shard_index: u8) -> bool {
    tx.list_local_shards().is_ok_and(|shards| {
        shards
            .iter()
            .any(|s| s.replica == replica && s.slab_id == slab_id && s.shard_index == shard_index)
    })
}

#[test]
fn tier1_planned_step_down_times_out_when_in_flight_batch_blocks() -> Result<()> {
    struct BlockingPeer {
        replica: ReplicaId,
        entered: Arc<(Mutex<bool>, Condvar)>,
        release: Arc<(Mutex<bool>, Condvar)>,
    }
    impl QuorumReplica for BlockingPeer {
        fn replica_id(&self) -> ReplicaId {
            self.replica
        }
        fn replicate_batch(&self, batch: &ReplicatedBatch) -> Result<ReplicateReply> {
            *self.entered.0.lock().unwrap() = true;
            self.entered.1.notify_all();
            let mut rel = self.release.0.lock().unwrap();
            while !*rel {
                rel = self.release.1.wait(rel).unwrap();
            }
            Ok(ReplicateReply::Accepted {
                term: batch.term,
                durable_order: batch.last_order(),
            })
        }
        fn read_fence(&self, req: ReadFenceRequest) -> Result<ReadFenceReply> {
            Ok(ReadFenceReply::Confirmed {
                term: req.term,
                durable_order: 0,
                durable_term: AuthorityTerm::ZERO,
            })
        }
        fn request_vote(&self, req: VoteRequest) -> Result<VoteReply> {
            Ok(VoteReply {
                term: req.term,
                granted: false,
            })
        }
        fn fetch_log(&self, _: FetchLogRequest) -> Result<FetchLogReply> {
            Err(Error::NotFound)
        }
    }

    let dir = tempfile::tempdir()?;
    let group = grp_id(7);
    let store = create_store(dir.path(), "block.img", 128 << 20, Limits::default())?;
    let state = Arc::new(ReplState::new(store.clone()));
    let (journal, log) = real_log(&dir.path().join("clog"), store, group, rep_id(1))?;
    let entered = Arc::new((Mutex::new(false), Condvar::new()));
    let release = Arc::new((Mutex::new(false), Condvar::new()));
    let peer = Arc::new(BlockingPeer {
        replica: rep_id(2),
        entered: entered.clone(),
        release: release.clone(),
    });
    let coord = QuorumCoordinator::new(
        QuorumConfig::new(group, rep_id(1), AuthorityTerm(1)),
        vec![QuorumPeer {
            replica: rep_id(2),
            node: "n2".into(),
            client: peer,
        }],
        state,
        log,
    )?;

    let coord_bg = coord.clone();
    let batch = dummy_batch(group, 1, 1, 0, bytes::Bytes::from_static(b"in-flight"));
    let held = &batch.entries[0];
    journal.append_replicated_batch(&[volume::journal::approval::ReplicatedRecord {
        order: held.order,
        epoch: held.epoch,
        term: 1,
        origin_incarnation: held.origin_incarnation,
        origin_sequence: held.origin_sequence,
        mutation: &held.mutation,
        payload: &held.payload,
    }])?;
    let handle = thread::spawn(move || coord_bg.replicate_batch(batch));
    {
        let mut flag = entered.0.lock().unwrap();
        while !*flag {
            flag = entered.1.wait(flag).unwrap();
        }
    }
    assert!(matches!(
        coord.planned_step_down(AuthorityTerm(1), Duration::from_millis(25)),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(matches!(coord.begin_batch(), Err(Error::Conflict(_))));

    *release.0.lock().unwrap() = true;
    release.1.notify_all();
    handle.join().unwrap()?;
    assert_eq!(
        coord.planned_step_down(AuthorityTerm(1), Duration::from_secs(2))?,
        (AuthorityTerm(1), 1)
    );
    coord.shutdown();
    Ok(())
}

#[test]
fn self_healer_bitrot_immediate_heal_relocation_and_orphan_gc() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = create_store(dir.path(), "heal.img", 64 << 20, Limits::default())?;
    let (local, ring) = open_embedded_cluster_transport(dir.path(), 4)?;
    let targets = vec![
        make_target(1, "rack-1"),
        make_target(2, "rack-2"),
        make_target(3, "rack-3"),
        make_target(4, "rack-4"),
    ];
    let mut cfg = SlabConfig::new(targets.clone());
    cfg.fault_tolerance = 1;
    cfg.primary_hint = Some(rep_id(1));
    cfg.meta_ring = Some(ring);
    let fabric = Arc::new(SlabFabric::new(
        cfg,
        Arc::clone(&local) as Arc<dyn ShardTransport>,
    )?);

    let data = pattern_bytes(128 * 1024, 0xCAFE_BABE);
    let ptr = fabric.put(&data)?;
    let sealed_slab = fabric.seal_active_slab()?;
    assert_eq!(sealed_slab, ptr.slab_id);

    let repl_state = Arc::new(ReplState::new(store));
    let orphan_gc = Arc::new(OrphanShardGc::new(
        repl_state,
        OrphanShardGcConfig {
            grace_window_ms: DEFAULT_ORPHAN_DELETE_GRACE_MS,
            max_deletes_per_sweep: 64,
        },
    )?);
    let clock = ManualClock::new(10_000);
    let healer = SelfHealer::new(
        Arc::clone(&fabric),
        Arc::clone(&orphan_gc),
        ReconcilePolicy {
            grace_window_secs: 60,
            max_unhealthy_node_bps: 3_000,
            verify_checksums_on_scrub: true,
            ..ReconcilePolicy::default()
        },
        clock.clone(),
    )?;

    // Corrupt shard 1 on disk -> heals IMMEDIATELY bypassing grace window.
    let stripes = fabric.directory().slab_stripes(sealed_slab);
    let loc_before = Arc::clone(&stripes[0].location);
    let shard1_rep = ReplicaId(loc_before.shards[1].replica);
    let shard1_off = stripes[0].shard_disk_offsets[1].unwrap();
    flip_shard_bit(local.as_ref(), shard1_rep, sealed_slab, 1, shard1_off)?;

    assert!(matches!(
        healer.inspect_slab_health(sealed_slab)?,
        StripeHealth::Degraded { .. }
    ));
    let r1 = healer.sweep()?;
    assert_eq!(r1.corrupt_shards_healed, 1);
    assert_eq!(r1.stripes_repaired, 1);
    assert!(matches!(
        healer.inspect_slab_health(sealed_slab)?,
        StripeHealth::Healthy
    ));

    // Delete shard 2's file and mark its replica unhealthy -> suppressed until grace window elapses,
    // then relocated onto healthy node-04 and old replica queued in OrphanShardGc.
    let shard2_rep = ReplicaId(loc_before.shards[2].replica);
    let unused_rep = targets
        .iter()
        .find(|t| !loc_before.shards.iter().any(|s| s.replica == t.replica.0))
        .unwrap()
        .replica;
    let mut targets_degraded = targets.clone();
    targets_degraded
        .iter_mut()
        .find(|t| t.replica == shard2_rep)
        .unwrap()
        .unhealthy = true;
    fabric.update_targets(targets_degraded, None)?;

    let r2 = healer.sweep()?;
    assert_eq!(r2.brake_triggered, Some(BrakeReason::GraceWindowPending));
    clock.advance_secs(61);
    let r3 = healer.sweep()?;
    assert_eq!(r3.shards_repaired, 1);
    assert_eq!(orphan_gc.stats()?.pending_deletes, 1);
    let healed_loc = fabric.directory().locate_arc(sealed_slab).unwrap();
    assert_eq!(healed_loc.shards[2].replica, unused_rep.0);

    // Before OrphanShardGc grace elapses -> deferred; after grace elapses -> deleted!
    let before_grace = orphan_gc.sweep_pending_deletes(&fabric, clock.now_ms())?;
    assert_eq!(before_grace.deferred_grace, 1);
    assert!(has_shard(&local, shard2_rep, sealed_slab, 2));

    let after_grace = orphan_gc
        .sweep_pending_deletes(&fabric, clock.now_ms() + DEFAULT_ORPHAN_DELETE_GRACE_MS + 1)?;
    assert_eq!(after_grace.deleted, 1);
    assert!(!has_shard(&local, shard2_rep, sealed_slab, 2));

    // Retire slab via OrphanShardGc: shards stay on disk during grace window, then are
    // deleted once sweep_pending_deletes sweeps past grace_window_ms.
    let rep_retire = orphan_gc.retire_slab(&fabric, sealed_slab, clock.now_ms())?;
    assert!(rep_retire.retired);
    assert_eq!(rep_retire.enqueued_shards, 3);
    assert!(has_shard(&local, unused_rep, sealed_slab, 2));
    let after_retire = orphan_gc
        .sweep_pending_deletes(&fabric, clock.now_ms() + DEFAULT_ORPHAN_DELETE_GRACE_MS + 1)?;
    assert_eq!(after_retire.deleted, 3);
    assert!(!has_shard(&local, unused_rep, sealed_slab, 2));
    assert!(fabric.get_extent_bypass_cache(&ptr).is_err());

    // Fail-closed local reverse-scrub deletes aged local-prefix orphan shard not in StripeDir.
    let local_orphan_slab =
        contracts::slab::SlabId((u64::from(fabric.replica_prefix()) << 32) | 99_999);
    local.append_stripe(
        rep_id(1),
        local_orphan_slab,
        0,
        &[1u8; 8],
        &[2u8; 8],
        &[3u8; 64],
    )?;
    let real_now_ms = model::time::now_ms();
    let rev_early = orphan_gc.reverse_scrub_local(&*local, &fabric, real_now_ms)?;
    assert_eq!(rev_early.deferred_grace, 1);
    assert_eq!(rev_early.deleted_orphans, 0);
    let rev_aged = orphan_gc.reverse_scrub_local(
        &*local,
        &fabric,
        real_now_ms + DEFAULT_ORPHAN_DELETE_GRACE_MS + 5_000,
    )?;
    assert_eq!(rev_aged.deleted_orphans, 1);
    Ok(())
}

#[test]
fn self_healer_safety_brakes_down_ratio_grace_and_bandwidth_budget() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = create_store(dir.path(), "brakes.img", 64 << 20, Limits::default())?;
    let (local, _) = open_embedded_cluster_transport(dir.path(), 3)?;
    let targets = vec![
        make_target(1, "rack-1"),
        make_target(2, "rack-2"),
        make_target(3, "rack-3"),
    ];
    let mut cfg = SlabConfig::new(targets.clone());
    cfg.fault_tolerance = 1;
    let fabric = Arc::new(SlabFabric::new(
        cfg,
        Arc::clone(&local) as Arc<dyn ShardTransport>,
    )?);

    let data1 = pattern_bytes(256 * 1024, 0x1122);
    let _ = fabric.put(&data1)?;
    let slab1 = fabric.seal_active_slab()?;
    let data2 = pattern_bytes(256 * 1024, 0x3344);
    let _ = fabric.put(&data2)?;
    let slab2 = fabric.seal_active_slab()?;

    let orphan_gc = Arc::new(OrphanShardGc::new(
        Arc::new(ReplState::new(store)),
        OrphanShardGcConfig::default(),
    )?);
    let clock = ManualClock::new(10_000);

    // Brake #1: unhealthy node ratio exceeds max_unhealthy_node_bps (1/3 = 3333 bps > 2500 bps).
    let mut down_targets = targets.clone();
    down_targets[2].unhealthy = true;
    fabric.update_targets(down_targets, None)?;

    let tight_breaker = SelfHealer::new(
        Arc::clone(&fabric),
        Arc::clone(&orphan_gc),
        ReconcilePolicy {
            max_unhealthy_node_bps: 2_500,
            grace_window_secs: 60,
            ..ReconcilePolicy::default()
        },
        clock.clone(),
    )?;
    let r_down = tight_breaker.sweep()?;
    assert!(matches!(
        r_down.brake_triggered,
        Some(BrakeReason::ClusterUnhealthyRatioExceeded {
            unhealthy_nodes: 1,
            total_nodes: 3,
            limit_bps: 2_500
        })
    ));
    assert_eq!(r_down.stripes_scanned, 0);

    // Brake #3: bandwidth token bucket ceiling admits first slab into debt and aborts on second slab.
    fabric.update_targets(targets, None)?;
    for sid in [slab1, slab2] {
        let st = fabric.directory().slab_stripes(sid);
        let off = st[0].shard_disk_offsets[1].unwrap();
        let rep = ReplicaId(st[0].location.shards[1].replica);
        flip_shard_bit(local.as_ref(), rep, sid, 1, off)?;
    }

    let tight_bw = SelfHealer::new(
        Arc::clone(&fabric),
        orphan_gc,
        ReconcilePolicy {
            max_unhealthy_node_bps: 5_000,
            grace_window_secs: 60,
            max_repair_bytes_per_sec: model::STRIPE_CHUNK_BYTES as u64,
            verify_checksums_on_scrub: true,
            ..ReconcilePolicy::default()
        },
        clock,
    )?;
    let r_bw = tight_bw.sweep()?;
    assert_eq!(
        r_bw.brake_triggered,
        Some(BrakeReason::BandwidthBudgetExhausted)
    );
    assert_eq!(r_bw.stripes_repaired, 1);
    Ok(())
}

#[test]
fn self_healer_grace_tracker_prunes_retired_and_stays_bounded() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = create_store(dir.path(), "grace-prune.img", 64 << 20, Limits::default())?;
    let (local, _) = open_embedded_cluster_transport(dir.path(), 3)?;
    let targets = vec![
        make_target(1, "rack-1"),
        make_target(2, "rack-2"),
        make_target(3, "rack-3"),
    ];
    let mut cfg = SlabConfig::new(targets.clone());
    cfg.fault_tolerance = 1;
    let fabric = Arc::new(SlabFabric::new(
        cfg,
        Arc::clone(&local) as Arc<dyn ShardTransport>,
    )?);

    let data = pattern_bytes(64 * 1024, 0x91);
    let _ = fabric.put(&data)?;
    let slab1 = fabric.seal_active_slab()?;

    let repl_state = Arc::new(ReplState::new(store));
    let orphan_gc = Arc::new(OrphanShardGc::new(
        repl_state,
        OrphanShardGcConfig::default(),
    )?);
    let clock = ManualClock::new(10_000);
    let healer = SelfHealer::new(
        Arc::clone(&fabric),
        Arc::clone(&orphan_gc),
        ReconcilePolicy {
            grace_window_secs: 60,
            max_unhealthy_node_bps: 5_000,
            max_stripes_per_sweep: 64,
            ..ReconcilePolicy::default()
        },
        clock.clone(),
    )?;

    let mut down = targets.clone();
    down[2].unhealthy = true;
    fabric.update_targets(down, None)?;

    let r1 = healer.sweep()?;
    assert_eq!(r1.brake_triggered, Some(BrakeReason::GraceWindowPending));
    assert_eq!(healer.tracked_grace_count(), 1);

    // Retire slab1 -> completed sweep epoch prunes vanished SlabId from grace tracker.
    orphan_gc.retire_slab(&fabric, slab1, clock.now_ms())?;
    let _ = healer.sweep()?;
    assert_eq!(healer.tracked_grace_count(), 0);

    // Saturate MAX_TRACKED_UNHEALTHY directly, then add one fresh unhealthy slab and prove
    // boundedness.
    let _ = fabric.put(&data)?;
    let _slab2 = fabric.seal_active_slab()?;
    healer.seed_stale_grace_entries_for_test(4096, 1_000);
    assert_eq!(healer.tracked_grace_count(), 4096);

    clock.0.store(20_000, std::sync::atomic::Ordering::Release);
    let _ = healer.sweep()?;
    assert!(healer.tracked_grace_count() <= 4096);
    Ok(())
}

#[test]
fn wave17b_orphan_gc_prunes_retired_slabs_to_zero_after_physical_deletion() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = create_store(dir.path(), "retire-prune.img", 32 << 20, Limits::default())?;
    let (local, ring) = open_embedded_cluster_transport(dir.path(), 3)?;
    let targets = vec![
        make_target(1, "rack-1"),
        make_target(2, "rack-2"),
        make_target(3, "rack-3"),
    ];
    let mut cfg = SlabConfig::new(targets);
    cfg.fault_tolerance = 1;
    cfg.primary_hint = Some(rep_id(1));
    cfg.meta_ring = Some(ring);
    let fabric = Arc::new(SlabFabric::new(
        cfg,
        Arc::clone(&local) as Arc<dyn ShardTransport>,
    )?);

    let _ = fabric.put(&pattern_bytes(64 * 1024, 0x1701))?;
    let slab1 = fabric.seal_active_slab()?;
    let _ = fabric.put(&pattern_bytes(64 * 1024, 0x1702))?;
    let slab2 = fabric.seal_active_slab()?;

    let orphan_gc = Arc::new(OrphanShardGc::new(
        Arc::new(ReplState::new(store)),
        OrphanShardGcConfig {
            grace_window_ms: DEFAULT_ORPHAN_DELETE_GRACE_MS,
            max_deletes_per_sweep: 2,
        },
    )?);
    let now_ms = 50_000u64;

    let r1 = orphan_gc.retire_slab(&fabric, slab1, now_ms)?;
    let r2 = orphan_gc.retire_slab(&fabric, slab2, now_ms)?;
    assert_eq!((r1.enqueued_shards, r2.enqueued_shards), (3, 3));
    assert_eq!(fabric.retired_slab_count(), 2);

    // Before grace window expires -> nothing deleted and both retired slabs stay tracked.
    let early = orphan_gc.sweep_pending_deletes(&fabric, now_ms + 1_000)?;
    assert_eq!(early.deleted, 0);
    assert_eq!(fabric.retired_slab_count(), 2);

    let past_grace = now_ms + DEFAULT_ORPHAN_DELETE_GRACE_MS + 1;
    // Sweep 1 (max 2 deletes): slab1 still has 1 shard pending -> still tracked (count == 2).
    let s1 = orphan_gc.sweep_pending_deletes(&fabric, past_grace)?;
    assert_eq!(s1.deleted, 2);
    assert_eq!(fabric.retired_slab_count(), 2);

    // Sweep 2 (2 deletes): completes slab1's 3rd shard + 1st shard of slab2 -> slab1 pruned (count == 1).
    let s2 = orphan_gc.sweep_pending_deletes(&fabric, past_grace)?;
    assert_eq!(s2.deleted, 2);
    assert_eq!(fabric.retired_slab_count(), 1);

    // Sweep 3 (2 deletes): completes slab2 -> retired_slabs pruned to exact 0.
    let s3 = orphan_gc.sweep_pending_deletes(&fabric, past_grace)?;
    assert_eq!(s3.deleted, 2);
    assert_eq!(fabric.retired_slab_count(), 0);
    assert_eq!(orphan_gc.stats()?.pending_deletes, 0);
    assert_eq!(fabric.meta_wal_logged_slab_count(), 0);
    Ok(())
}

#[test]
fn orphan_delete_sweeps_advance_past_failed_attempts_and_full_deferred_pages() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = create_store(
        dir.path(),
        "pending-delete.img",
        32 << 20,
        Limits::default(),
    )?;
    let state = Arc::new(ReplState::new(store));
    let (local, _) = open_embedded_cluster_transport(dir.path(), 4)?;
    let targets = (1..=4)
        .map(|i| make_target(i, &format!("rack-{i}")))
        .collect();
    let config = SlabConfig::new(targets);
    let fabric = SlabFabric::new(
        config.clone(),
        Arc::clone(&local) as Arc<dyn ShardTransport>,
    )?;
    let gc = OrphanShardGc::new(
        Arc::clone(&state),
        OrphanShardGcConfig {
            max_deletes_per_sweep: 1,
            ..Default::default()
        },
    )?;

    let now_ms = 5;
    let mut entries = Vec::new();
    let page_size = MAX_PENDING_DELETE_SCAN_LIMIT as u64;
    for slab in 1..=page_size + 4 {
        let (replica, grace_until_ms) = match slab {
            1 | 2 => (1, now_ms),
            slab if slab <= page_size + 2 => (2, now_ms + 1),
            slab if slab == page_size + 3 => (3, now_ms),
            _ => (4, now_ms),
        };
        entries.push(PendingShardDelete {
            slab_id: SlabId(slab),
            shard_index: 0,
            target_replica: rep_id(replica),
            enqueued_at_ms: 0,
            grace_until_ms,
            reason: OrphanReason::StripeRetired,
        });
    }
    for batch in entries.chunks(256) {
        state.enqueue_pending_shard_deletes(batch)?;
    }
    assert!(local.fence_disk(rep_id(1), "test delete failure"));

    for _ in 0..2 {
        let sweep = gc.sweep_pending_deletes(&fabric, now_ms)?;
        assert_eq!((sweep.retryable_failures, sweep.deleted), (1, 0));
    }
    let deferred = gc.sweep_pending_deletes(&fabric, now_ms)?;
    assert_eq!(
        (
            deferred.inspected,
            deferred.deferred_grace,
            deferred.deleted
        ),
        (page_size, page_size, 0)
    );

    for _ in 0..2 {
        let sweep = gc.sweep_pending_deletes(&fabric, now_ms)?;
        assert_eq!((sweep.inspected, sweep.deleted), (1, 1));
    }
    let wrapped = gc.sweep_pending_deletes(&fabric, now_ms)?;
    assert_eq!((wrapped.inspected, wrapped.retryable_failures), (1, 1));
    assert_eq!(state.count_pending_shard_deletes()?, page_size + 2);
    assert_eq!(state.list_pending_shard_deletes(2)?, entries[..2]);

    drop(fabric);
    drop(local);
    let (local, _) = open_embedded_cluster_transport(dir.path(), 4)?;
    let fabric = SlabFabric::new(config, local)?;
    let gc = OrphanShardGc::new(Arc::clone(&state), OrphanShardGcConfig::default())?;
    let recovered = gc.sweep_pending_deletes(&fabric, now_ms)?;
    assert_eq!((recovered.deleted, recovered.retryable_failures), (2, 0));
    assert_eq!(state.count_pending_shard_deletes()?, page_size);
    assert_eq!(
        state.list_pending_shard_deletes(MAX_PENDING_DELETE_SCAN_LIMIT)?,
        entries[2..entries.len() - 2]
    );
    Ok(())
}
