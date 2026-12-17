//! Cross-path placement invariant tests for issue #1075:
//! normal initial placement, degraded write-remap, and replacement/healing
//! must enforce identical required-attribute, tier, capacity, and failure-domain
//! invariants via `crates/placement`, including across topology updates and
//! restart/failover (`K >= 4`) with zero residual staged shard data.

use super::{
    CasIndex, ErasureProfile, LocalSlabShard, PlacementPlan, SLAB_STRIPE_ALIGN_BYTES,
    ShardTransport, SlabConfig, SlabFabric, StripeRecord,
    batch::with_before_commit_hook,
    compaction::with_after_compaction_unpin_hook,
    plan_placement_with_policy,
    stripe_commit::with_before_wal_commit_hook,
    tests::{
        AppendEffect, FaultTransport, decode_stripe_index, make_target_in, open_block_cluster,
        zone_targets,
    },
    wal::MetaWal,
};
use crate::{placement_policy::placement_policy_from_record, test_support::pattern_bytes};
use contracts::{
    controller::PlacementPolicyRecord,
    replication::{ErasurePolicy, ErasureScheme, ReplicaId},
    slab::{ContentId, ExtentPtr, SlabId, SlabPort},
};
use model::{Error, ErrorKind, Result};
use parking_lot::{Condvar, Mutex};
use placement::{PlacementPolicy, replication::ReplicaTarget};
use std::{
    collections::BTreeSet,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use tempfile::TempDir;
use volume::block_container::RingWal;

fn zone_a_rs21_policy(policy_id: &str, rack_domain: bool) -> Result<PlacementPolicy> {
    placement_policy_from_record(&PlacementPolicyRecord {
        policy_id: policy_id.into(),
        erasure_policy: ErasurePolicy::Manual(ErasureScheme::RS_2_1),
        failure_domain: rack_domain.then(|| "rack".into()),
        required_zone: Some("zone-a".into()),
        preferred_media_class: rack_domain.then(|| "nvme".into()),
        ..PlacementPolicyRecord::default()
    })
}

fn policy_cfg(
    targets: &[ReplicaTarget],
    primary: ReplicaId,
    ring: Option<Arc<RingWal>>,
    policy: &PlacementPolicy,
) -> SlabConfig {
    let mut cfg = SlabConfig::new(targets.to_vec());
    cfg.primary_hint = Some(primary);
    cfg.fault_tolerance = 1;
    cfg.cache_budget_bytes = 0;
    cfg.meta_ring = ring;
    cfg.placement_policy.store(Arc::new(policy.clone()));
    cfg
}

fn spare_replica(targets: &[ReplicaTarget], plan: &PlacementPlan) -> ReplicaId {
    targets
        .iter()
        .find(|t| !plan.targets.iter().any(|p| p.replica == t.replica))
        .expect("spare replica")
        .replica
}

fn assert_stripes_in_zone(stripes: &[Arc<StripeRecord>], targets: &[ReplicaTarget], zone: &str) {
    for stripe in stripes {
        for shard in &stripe.location.shards {
            let t = targets
                .iter()
                .find(|t| t.replica.0 == shard.replica)
                .unwrap();
            assert_eq!(t.zone.as_deref(), Some(zone));
        }
    }
}

fn exhaust_capacity(target: &mut ReplicaTarget) {
    target.unavailable_bytes = target.capacity_bytes - (SLAB_STRIPE_ALIGN_BYTES as u64 - 1);
}

#[test]
fn capacity_shortage_fails_closed_across_normal_degraded_and_replacement() -> Result<()> {
    let policy = PlacementPolicy {
        required_zone: Some("zone-a".into()),
        ..PlacementPolicy::default()
    };

    // 1. Normal placement: capacity shortage (both above and below quorum) fails closed and never
    // silently downgrades auto profile, with zero staged shards on disk.
    for (count, exhausted, check_fabric, contrast_unhealthy) in [
        (
            6u8,
            &[5usize][..],
            true,
            Some((5usize, ErasureProfile::RS_2_1)),
        ),
        (4u8, &[2, 3][..], false, None),
        (4u8, &[1, 2, 3][..], true, None),
    ] {
        let mut targets = zone_targets(count, "zone-a");
        if count == 6 {
            let full_plan = plan_placement_with_policy(
                SlabId(1),
                &targets,
                None,
                Some(targets[0].replica),
                1,
                &policy,
            )?;
            assert_eq!(full_plan.profile, ErasureProfile::RS_4_2);
        }
        for &idx in exhausted {
            exhaust_capacity(&mut targets[idx]);
        }
        assert!(matches!(
            plan_placement_with_policy(
                SlabId(2),
                &targets,
                None,
                Some(targets[0].replica),
                1,
                &policy
            ),
            Err(Error::ResourceExhausted(_))
        ));
        if check_fabric {
            let dir = TempDir::new()?;
            let (block, _) = open_block_cluster(dir.path(), &targets)?;
            let fabric = SlabFabric::new(
                policy_cfg(&targets, targets[0].replica, None, &policy),
                Arc::clone(&block) as Arc<dyn ShardTransport>,
            )?;
            assert!(matches!(
                fabric.put(&pattern_bytes(64 * 1024, 55 + u64::from(count))),
                Err(Error::ResourceExhausted(_))
            ));
            assert!(
                block.list_local_shards()?.is_empty(),
                "failed capacity-exhausted write must leave zero staged shards"
            );
            if exhausted.len() == 3 {
                assert!(matches!(
                    fabric.plan_degraded_targets(SlabId(2), &[targets[1].replica]),
                    Err(Error::ResourceExhausted(_))
                ));
            }
        }
        // Contrast: an actual health transition adapts auto profile (RS(4,2) -> RS(2,1)).
        if let Some((idx, expected_profile)) = contrast_unhealthy {
            targets[idx].unhealthy = true;
            let degraded_health = plan_placement_with_policy(
                SlabId(3),
                &targets,
                None,
                Some(targets[0].replica),
                1,
                &policy,
            )?;
            assert_eq!(degraded_health.profile, expected_profile);
        }
    }

    // 2. Degraded planning: K=7 (1 failed -> 6 healthy RS(4,2), 1 lacks capacity) and
    // K=5 (1 failed -> 4 healthy RS(2,1), 2 lack capacity) both fail closed without downgrade.
    for (count, exhausted, failed_idx, slab_num) in [
        (7u8, &[5usize][..], 6usize, 5u64),
        (5u8, &[2, 3][..], 4usize, 6u64),
    ] {
        let mut targets = zone_targets(count, "zone-a");
        for &idx in exhausted {
            exhaust_capacity(&mut targets[idx]);
        }
        let dir = TempDir::new()?;
        let (block, _) = open_block_cluster(dir.path(), &targets)?;
        let fabric = SlabFabric::new(
            policy_cfg(&targets, targets[0].replica, None, &policy),
            block as Arc<dyn ShardTransport>,
        )?;
        assert!(matches!(
            fabric.plan_degraded_targets(SlabId(slab_num), &[targets[failed_idx].replica]),
            Err(Error::ResourceExhausted(_))
        ));
    }

    // 3. Replacement planning fails closed when the only spare lacks capacity.
    let mut targets4 = zone_targets(4, "zone-a");
    exhaust_capacity(&mut targets4[3]);
    let plan = plan_placement_with_policy(
        SlabId(7),
        &targets4,
        None,
        Some(targets4[0].replica),
        1,
        &policy,
    )?;
    assert_eq!(plan.profile, ErasureProfile::RS_2_1);
    let map = placement::ClusterMap::build(1, targets4, Default::default())?;
    let exclude = BTreeSet::from([ReplicaId(plan.location.shards[2].replica)]);
    assert!(matches!(
        map.plan_replacement(
            &plan.location,
            SLAB_STRIPE_ALIGN_BYTES as u64,
            1,
            &[2],
            &policy,
            &exclude,
        ),
        Err(Error::ResourceExhausted(_))
    ));
    Ok(())
}

#[test]
fn topology_change_and_restart_failover_preserve_policy_and_zero_residual_shards_k4() -> Result<()>
{
    let dir = TempDir::new()?;
    // K = 4 nodes in zone-a + 4 decoy nodes in zone-b (enough for RS(2,1) if required_zone failed).
    let mut targets: Vec<ReplicaTarget> = (1..=8u8)
        .map(|i| {
            let zone = if i <= 4 { "zone-a" } else { "zone-b" };
            let rack = format!("rack-{zone}-{}", i % 2);
            make_target_in(i, zone, &rack, 100 - i)
        })
        .collect();
    let policy = zone_a_rs21_policy("k4-zone-a", true)?;

    let payload_a = pattern_bytes(96 * 1024, 101);
    let payload_b = pattern_bytes(96 * 1024, 202);
    let (ptr_a, ptr_b) = {
        let (block, ring) = open_block_cluster(dir.path(), &targets)?;
        let fabric = SlabFabric::new(
            policy_cfg(&targets, targets[0].replica, Some(ring), &policy),
            block as Arc<dyn ShardTransport>,
        )?;
        let ptr_a = fabric.put(&payload_a)?;
        fabric.seal_active_slab()?;

        // Topology update: mark node-04 unhealthy; remaining 3 zone-a nodes still satisfy RS(2,1).
        targets[3].unhealthy = true;
        fabric.update_targets(targets.clone(), None)?;
        let ptr_b = fabric.put(&payload_b)?;
        fabric.seal_active_slab()?;
        for slab_id in [ptr_a.slab_id, ptr_b.slab_id] {
            let stripes = fabric.directory().slab_stripes(slab_id);
            assert_eq!(stripes.len(), 1);
            assert_eq!(stripes[0].header.profile, ErasureProfile::RS_2_1);
            assert_stripes_in_zone(&stripes, &targets, "zone-a");
        }
        (ptr_a, ptr_b)
    };

    // Simulate restart + primary failover to node-02 (index 1) with node-04 healthy again.
    targets[3].unhealthy = false;
    let (reopened_transport, primary_ring) = open_block_cluster(dir.path(), &targets)?;
    let fail_writes = Arc::new(Mutex::new(BTreeSet::<ReplicaId>::new()));
    let faulty_reopened = FaultTransport::new(Arc::clone(&reopened_transport));
    {
        let fw = Arc::clone(&fail_writes);
        faulty_reopened.on_append(move |rep, _, _, _| {
            if fw.lock().contains(&rep) {
                AppendEffect::FailBefore(Error::Io(std::io::Error::other(
                    "injected shard write failure",
                )))
            } else {
                AppendEffect::Forward
            }
        });
        let fw = Arc::clone(&fail_writes);
        faulty_reopened.set_healthy(move |rep| !fw.lock().contains(&rep));
    }

    let restarted = SlabFabric::new(
        policy_cfg(&targets, targets[1].replica, Some(primary_ring), &policy),
        faulty_reopened.as_transport(),
    )?;
    assert_eq!(restarted.get(&ptr_a)?.as_ref(), payload_a.as_slice());
    assert_eq!(restarted.get(&ptr_b)?.as_ref(), payload_b.as_slice());

    // 1. Successful write under the restarted/promoted primary (node-02).
    let payload_c = pattern_bytes(96 * 1024, 303);
    let ptr_c = restarted.put(&payload_c)?;
    restarted.seal_active_slab()?;
    let stripes_c = restarted.directory().slab_stripes(ptr_c.slab_id);
    assert_eq!(stripes_c.len(), 1);
    assert_eq!(stripes_c[0].header.profile, ErasureProfile::RS_2_1);
    assert_eq!(
        stripes_c[0].location.primary_replica, targets[1].replica.0,
        "promoted primary node-02 must own Shard 0 after failover"
    );
    assert_stripes_in_zone(&stripes_c, &targets, "zone-a");
    assert_eq!(restarted.get(&ptr_c)?.as_ref(), payload_c.as_slice());

    // 2. Replacement planning under the restarted/promoted primary stays in zone-a.
    let snap = restarted.topology_snapshot()?;
    let exclude_c = BTreeSet::from([ReplicaId(stripes_c[0].location.shards[2].replica)]);
    let replaced = snap.plan_replacement(
        &stripes_c[0].location,
        SLAB_STRIPE_ALIGN_BYTES as u64,
        2,
        &[2],
        &policy,
        &exclude_c,
    )?;
    assert_eq!(replaced.len(), 1);
    assert_eq!(replaced[0].target.zone.as_deref(), Some("zone-a"));
    assert_ne!(
        replaced[0].target.replica,
        ReplicaId(stripes_c[0].location.shards[2].replica)
    );

    // 3. Degraded write-remap after restart: fail one zone-a target mid-write.
    // Must remap to the remaining 3 zone-a nodes (never zone-b) and clean up staged shards.
    let remap_fail_rep = ReplicaId(stripes_c[0].location.shards[2].replica);
    fail_writes.lock().insert(remap_fail_rep);
    let payload_d = pattern_bytes(96 * 1024, 404);
    let ptr_d = restarted.put(&payload_d)?;
    restarted.seal_active_slab()?;
    let stripes_d = restarted.directory().slab_stripes(ptr_d.slab_id);
    assert_eq!(stripes_d.len(), 1);
    assert_eq!(stripes_d[0].header.profile, ErasureProfile::RS_2_1);
    assert_stripes_in_zone(&stripes_d, &targets, "zone-a");
    for shard in &stripes_d[0].location.shards {
        assert_ne!(ReplicaId(shard.replica), remap_fail_rep);
    }
    let live_slabs = BTreeSet::from([ptr_a.slab_id, ptr_b.slab_id, ptr_c.slab_id, ptr_d.slab_id]);
    for shard in reopened_transport.list_local_shards()? {
        assert!(
            live_slabs.contains(&shard.slab_id),
            "unexpected residual staged shard {:?} after post-restart degraded remap",
            shard.slab_id
        );
    }

    // 4. Fail a 2nd zone-a node while 1st is already unhealthy: only 2 healthy zone-a nodes
    // remain for RS(2,1). Even with 4 healthy zone-b decoys, remap must fail closed with zero
    // residual staged shards.
    let second_doomed = ReplicaId(stripes_d[0].location.shards[1].replica);
    fail_writes.lock().insert(second_doomed);
    let shards_before_2nd = reopened_transport.list_local_shards()?;
    assert!(matches!(
        restarted.put(&pattern_bytes(96 * 1024, 455)),
        Err(Error::ResourceExhausted(_))
    ));
    assert_eq!(
        reopened_transport.list_local_shards()?,
        shards_before_2nd,
        "failed degraded remap with 2 healthy zone-a nodes must leave zero residual staged shards"
    );

    // 5. Real mid-write failure during BOTH the initial attempt and the degraded retry_fresh_slab:
    // restore all 4 zone-a nodes, then fault one initially planned target AND the 4th zone-a spare.
    restarted.update_targets(targets.clone(), None)?;
    let next_plan = plan_placement_with_policy(
        restarted.active_slab_id(),
        &targets,
        None,
        Some(targets[1].replica),
        1,
        &policy,
    )?;
    let attempt1_fail = next_plan.targets[2].replica;
    let retry_spare_fail = spare_replica(&targets[0..4], &next_plan);
    *fail_writes.lock() = BTreeSet::from([attempt1_fail, retry_spare_fail]);
    let shards_before_fail = reopened_transport.list_local_shards()?;
    assert!(matches!(
        restarted.put(&pattern_bytes(96 * 1024, 505)),
        Err(Error::ResourceExhausted(_))
    ));
    assert_eq!(
        reopened_transport.list_local_shards()?,
        shards_before_fail,
        "failed post-restart mid-write remap must leave zero residual staged shards"
    );

    // Clear transient write faults and verify all live extents remain intact and readable.
    fail_writes.lock().clear();
    restarted.update_targets(targets, None)?;
    for (ptr, expected) in [
        (&ptr_a, &payload_a),
        (&ptr_b, &payload_b),
        (&ptr_c, &payload_c),
        (&ptr_d, &payload_d),
    ] {
        assert_eq!(restarted.get(ptr)?.as_ref(), expected.as_slice());
    }

    // Release all live extents and retire all committed slabs -> assert zero residual shards.
    restarted.release_batch(&[ptr_a, ptr_b, ptr_c, ptr_d])?;
    for slab_id in [ptr_a.slab_id, ptr_b.slab_id, ptr_c.slab_id, ptr_d.slab_id] {
        if let Some(loc) = restarted.retire_slab_for_gc(slab_id)? {
            for shard in &loc.shards {
                reopened_transport.delete_shard(ReplicaId(shard.replica), slab_id, shard.index)?;
            }
            restarted.prune_retired_slab(slab_id);
        }
    }
    assert_eq!(restarted.cas_index().total_bytes(), 0);
    assert!(
        reopened_transport.list_local_shards()?.is_empty(),
        "expected zero residual physical shards after slab retirement"
    );
    Ok(())
}

#[test]
fn concurrent_stripe_abort_preserves_in_flight_sibling_and_reclaims_when_both_abort() -> Result<()>
{
    let dir = TempDir::new()?;
    let targets = zone_targets(4, "zone-a");
    let (block, primary_ring) = open_block_cluster(dir.path(), &targets)?;
    let transport = FaultTransport::new(Arc::clone(&block));
    let policy = zone_a_rs21_policy("concurrent-cleanup-k4", false)?;
    let fabric = Arc::new(SlabFabric::new(
        policy_cfg(&targets, targets[0].replica, Some(primary_ring), &policy),
        transport.as_transport(),
    )?);

    // Part A: Two concurrent batches pack stripes 0 and 1 into the SAME slab S.
    // Writer 2 physically appends all 3 shards of stripe 1 and pauses BEFORE MetaWal publication.
    // Writer 1 fails stripe 0 quorum + degraded retry and runs cleanup while Writer 2 is paused.
    let shared_slab = fabric.active_slab_id();
    let plan = plan_placement_with_policy(
        shared_slab,
        &targets,
        None,
        Some(targets[0].replica),
        1,
        &policy,
    )?;
    let fail_rep = plan.targets[2].replica;
    let spare_rep = spare_replica(&targets, &plan);
    transport.on_append(move |rep, sid, _, hdr| {
        if (rep == spare_rep && sid != shared_slab)
            || (rep == fail_rep && sid == shared_slab && decode_stripe_index(hdr) == 0)
        {
            AppendEffect::FailBefore(Error::Io(std::io::Error::other(
                "injected pre-append write failure",
            )))
        } else {
            AppendEffect::Forward
        }
    });

    #[derive(Default)]
    struct GateA {
        w1_packed: bool,
        w2_staged: bool,
        allow_w2_commit: bool,
    }
    let gate_a = Arc::new((Mutex::new(GateA::default()), Condvar::new()));
    let payload_0 = pattern_bytes(SLAB_STRIPE_ALIGN_BYTES, 701);
    let payload_1 = pattern_bytes(SLAB_STRIPE_ALIGN_BYTES, 702);

    let (f1, g1, p0) = (Arc::clone(&fabric), Arc::clone(&gate_a), payload_0);
    let w1 = std::thread::spawn(move || {
        with_before_commit_hook(
            move |_| {
                let mut st = g1.0.lock();
                st.w1_packed = true;
                g1.1.notify_all();
                while !st.w2_staged {
                    g1.1.wait(&mut st);
                }
            },
            || f1.put(&p0),
        )
    });

    let (f2, g2, p1) = (Arc::clone(&fabric), Arc::clone(&gate_a), payload_1.clone());
    let w2 = std::thread::spawn(move || {
        {
            let mut st = g2.0.lock();
            while !st.w1_packed {
                g2.1.wait(&mut st);
            }
        }
        with_before_wal_commit_hook(
            move || {
                let mut st = g2.0.lock();
                st.w2_staged = true;
                g2.1.notify_all();
                while !st.allow_w2_commit {
                    g2.1.wait(&mut st);
                }
            },
            || f2.put(&p1),
        )
    });

    assert!(
        w1.join().expect("writer 1 thread").is_err(),
        "writer 1 stripe 0 must fail quorum and degraded retry"
    );
    assert!(
        fabric.directory().locate_arc(shared_slab).is_none(),
        "writer 2 must still be paused before MetaWal/StripeDir publication"
    );
    let shards_now = block.list_local_shards()?;
    assert_eq!(
        shards_now
            .iter()
            .filter(|s| s.slab_id == shared_slab)
            .count(),
        3,
        "stripe 0 cleanup must NOT delete in-flight sibling writer 2's staged shards"
    );
    assert!(
        shards_now.iter().all(|s| s.slab_id == shared_slab),
        "writer 1's own failed degraded retry slab must already be cleaned up"
    );

    {
        let mut st = gate_a.0.lock();
        st.allow_w2_commit = true;
        gate_a.1.notify_all();
    }
    let ptr1 = w2.join().expect("writer 2 thread")?;
    assert_eq!(ptr1.slab_id, shared_slab);
    assert_eq!(fabric.get(&ptr1)?.as_ref(), payload_1.as_slice());
    assert_eq!(fabric.pending_shard_delete_count(), 0);

    // Part B: Both concurrent writers on a fresh slab S2 abort.
    // S2 must remain intact while writer 2 still holds its write pin, then be completely deleted
    // once the last writer finishes with zero live stripes.
    transport.clear_on_append();
    fabric.update_targets(targets.clone(), None)?;
    let slab2 = fabric.active_slab_id();
    assert_ne!(slab2, shared_slab);
    let plan2 =
        plan_placement_with_policy(slab2, &targets, None, Some(targets[0].replica), 1, &policy)?;
    let fail_rep2 = plan2.targets[2].replica;
    let spare_rep2 = spare_replica(&targets, &plan2);
    transport.on_append(move |rep, sid, _, _| {
        if (rep == spare_rep2 && sid != slab2) || (rep == fail_rep2 && sid == slab2) {
            AppendEffect::FailBefore(Error::Io(std::io::Error::other(
                "injected pre-append write failure",
            )))
        } else {
            AppendEffect::Forward
        }
    });

    #[derive(Default)]
    struct GateB {
        w1_packed: bool,
        w2_packed: bool,
        allow_w2_run: bool,
    }
    let gate_b = Arc::new((Mutex::new(GateB::default()), Condvar::new()));
    let (f1b, g1b) = (Arc::clone(&fabric), Arc::clone(&gate_b));
    let w1b = std::thread::spawn(move || {
        let data = pattern_bytes(SLAB_STRIPE_ALIGN_BYTES, 703);
        with_before_commit_hook(
            move |_| {
                let mut st = g1b.0.lock();
                st.w1_packed = true;
                g1b.1.notify_all();
                while !st.w2_packed {
                    g1b.1.wait(&mut st);
                }
            },
            || f1b.put(&data),
        )
    });
    let (f2b, g2b) = (Arc::clone(&fabric), Arc::clone(&gate_b));
    let w2b = std::thread::spawn(move || {
        {
            let mut st = g2b.0.lock();
            while !st.w1_packed {
                g2b.1.wait(&mut st);
            }
        }
        let data = pattern_bytes(SLAB_STRIPE_ALIGN_BYTES, 704);
        with_before_commit_hook(
            move |_| {
                let mut st = g2b.0.lock();
                st.w2_packed = true;
                g2b.1.notify_all();
                while !st.allow_w2_run {
                    g2b.1.wait(&mut st);
                }
            },
            || f2b.put(&data),
        )
    });

    assert!(w1b.join().expect("writer 1b thread").is_err());
    assert_eq!(
        block
            .list_local_shards()?
            .iter()
            .filter(|s| s.slab_id == slab2)
            .count(),
        2,
        "abandoned slab2 must NOT be deleted while sibling writer 2b still holds a write pin"
    );

    {
        let mut st = gate_b.0.lock();
        st.allow_w2_run = true;
        gate_b.1.notify_all();
    }
    assert!(w2b.join().expect("writer 2b thread").is_err());
    let remaining_shards = block.list_local_shards()?;
    assert!(
        remaining_shards.iter().all(|s| s.slab_id == shared_slab),
        "abandoned slab2 must leave zero residual shards once all writers finish; found {remaining_shards:?}"
    );
    assert_eq!(remaining_shards.len(), 3);
    assert_eq!(fabric.get(&ptr1)?.as_ref(), payload_1.as_slice());

    // Restart and verify writer 2's committed stripe remains durable and recoverable.
    drop((fabric, transport, block));
    let (reopened_transport, primary_ring) = open_block_cluster(dir.path(), &targets)?;
    let restarted = SlabFabric::new(
        policy_cfg(&targets, targets[0].replica, Some(primary_ring), &policy),
        Arc::clone(&reopened_transport) as Arc<dyn ShardTransport>,
    )?;
    assert_eq!(restarted.get(&ptr1)?.as_ref(), payload_1.as_slice());
    let shards_after_restart = reopened_transport.list_local_shards()?;
    assert_eq!(shards_after_restart.len(), 3);
    assert!(
        shards_after_restart
            .iter()
            .all(|s| s.slab_id == shared_slab)
    );
    Ok(())
}

#[test]
fn multi_stripe_partial_append_unknown_outcome_and_delete_retry_recovery() -> Result<()> {
    let dir = TempDir::new()?;
    let targets = zone_targets(4, "zone-a");
    let (block, primary_ring) = open_block_cluster(dir.path(), &targets)?;
    let transport = FaultTransport::new(Arc::clone(&block));
    let persisted_appends = Arc::new(Mutex::new(Vec::<(ReplicaId, SlabId, u32)>::new()));
    let persisted_hook = Arc::clone(&persisted_appends);
    transport.after_append(move |rep, sid, _, hdr| {
        persisted_hook
            .lock()
            .push((rep, sid, decode_stripe_index(hdr)));
    });
    let policy = zone_a_rs21_policy("partial-append-k4", false)?;
    let fabric = SlabFabric::new(
        policy_cfg(&targets, targets[0].replica, Some(primary_ring), &policy),
        transport.as_transport(),
    )?;

    // 1. Commit stripe 0 into S_live and keep S_live unsealed so subsequent writes target stripe 1.
    let payload_live = pattern_bytes(SLAB_STRIPE_ALIGN_BYTES, 801);
    let ptr_live = fabric.put(&payload_live)?;
    let live_slab = ptr_live.slab_id;
    assert_eq!(fabric.active_slab_id(), live_slab);

    // 2. Contrast failure-before-write (`FailBefore`) on nonzero stripe 1 of S_live against a
    // lost acknowledgement after persisting physical bytes (`FailAfterPersist(OutcomeUnknown)`)
    // on the degraded retry slab's spare replica. S_live stays intact; retry leaves zero shards.
    let live_plan = plan_placement_with_policy(
        live_slab,
        &targets,
        None,
        Some(targets[0].replica),
        1,
        &policy,
    )?;
    let live_fail_rep = live_plan.targets[2].replica;
    let live_spare_rep = spare_replica(&targets, &live_plan);
    let persisted_then_unknown = Arc::new(AtomicUsize::new(0));
    let ptu_hook = Arc::clone(&persisted_then_unknown);
    transport.on_append(move |rep, sid, _, hdr| {
        if rep == live_fail_rep && sid == live_slab && decode_stripe_index(hdr) == 1 {
            AppendEffect::FailBefore(Error::Io(std::io::Error::other(
                "injected pre-append write failure",
            )))
        } else if rep == live_spare_rep {
            ptu_hook.fetch_add(1, Ordering::AcqRel);
            AppendEffect::FailAfterPersist(Error::OutcomeUnknown(
                "injected ambiguous post-persist write outcome".into(),
            ))
        } else {
            AppendEffect::Forward
        }
    });
    assert!(
        fabric
            .put(&pattern_bytes(SLAB_STRIPE_ALIGN_BYTES, 802))
            .is_err()
    );
    assert!(
        persisted_then_unknown.load(Ordering::Acquire) >= 1,
        "degraded retry must have persisted physical bytes before returning OutcomeUnknown"
    );
    assert!(
        persisted_appends
            .lock()
            .iter()
            .any(|&(rep, sid, _)| rep == live_spare_rep && sid != live_slab),
        "lost-ack spare replica must have physically persisted bytes before returning OutcomeUnknown"
    );
    assert!(
        !persisted_appends
            .lock()
            .contains(&(live_fail_rep, live_slab, 1)),
        "pre-write failure on live_fail_rep must NOT persist stripe 1"
    );
    assert_eq!(fabric.get(&ptr_live)?.as_ref(), payload_live.as_slice());
    let shards_after_step2 = block.list_local_shards()?;
    assert_eq!(shards_after_step2.len(), 3);
    assert!(
        shards_after_step2.iter().all(|s| s.slab_id == live_slab),
        "failed nonzero stripe + ambiguous post-persist retry must preserve live slab and leave zero retry residuals; found {shards_after_step2:?}"
    );

    // 3. Multi-stripe fresh-slab abort with default sequential `ShardTransport::append_batch`:
    // replica 2 persists stripe 0 on disk, then fails on stripe 1 (so `append_batch` returns Err
    // and discards stripe 0's offset); spare replica fails degraded retry.
    transport.clear_on_append();
    fabric.update_targets(targets.clone(), None)?;
    let multi_slab = fabric.active_slab_id();
    assert_ne!(multi_slab, live_slab);
    let multi_plan = plan_placement_with_policy(
        multi_slab,
        &targets,
        None,
        Some(targets[0].replica),
        1,
        &policy,
    )?;
    let multi_fail_rep = multi_plan.targets[2].replica;
    let multi_spare_rep = spare_replica(&targets, &multi_plan);
    transport.on_append(move |rep, sid, _, hdr| {
        if (rep == multi_spare_rep && sid != multi_slab)
            || (rep == multi_fail_rep && sid == multi_slab && decode_stripe_index(hdr) == 1)
        {
            AppendEffect::FailBefore(Error::Io(std::io::Error::other(
                "injected pre-append write failure",
            )))
        } else {
            AppendEffect::Forward
        }
    });
    let chunk_a = pattern_bytes(SLAB_STRIPE_ALIGN_BYTES, 803);
    let chunk_b = pattern_bytes(SLAB_STRIPE_ALIGN_BYTES, 804);
    assert!(
        fabric
            .put_batch(&[
                (chunk_a.as_slice(), model::cdc::Sketch::ZERO),
                (chunk_b.as_slice(), model::cdc::Sketch::ZERO),
            ])
            .is_err()
    );
    assert!(
        persisted_appends
            .lock()
            .contains(&(multi_fail_rep, multi_slab, 0)),
        "multi_fail_rep must have physically persisted stripe 0 before failing stripe 1 in append_batch"
    );
    let shards_after_step3 = block.list_local_shards()?;
    assert_eq!(shards_after_step3.len(), 3);
    assert!(
        shards_after_step3.iter().all(|s| s.slab_id == live_slab),
        "partial multi-stripe append_batch failure must leave zero abandoned shards across all replicas; found {shards_after_step3:?}"
    );
    assert_eq!(fabric.pending_shard_delete_count(), 0);
    assert_eq!(fabric.get(&ptr_live)?.as_ref(), payload_live.as_slice());

    // 4. Delete failure retryability + durable recovery across restart:
    // repeat a multi-stripe partial-append abort while injecting a transient delete_shard failure
    // on replica 0. Healthy replicas clean up immediately; replica 0 remains durably queued in
    // MetaWal pending_deletes and is automatically reaped on restart once the fault clears.
    transport.clear_on_append();
    fabric.update_targets(targets.clone(), None)?;
    let retry_slab = fabric.active_slab_id();
    let retry_plan = plan_placement_with_policy(
        retry_slab,
        &targets,
        None,
        Some(targets[0].replica),
        1,
        &policy,
    )?;
    let retry_fail_rep = retry_plan.targets[2].replica;
    let retry_delete_fail_rep = retry_plan.targets[0].replica;
    let retry_spare_rep = spare_replica(&targets, &retry_plan);
    transport.on_append(move |rep, sid, _, hdr| {
        if (rep == retry_spare_rep && sid != retry_slab)
            || (rep == retry_fail_rep && sid == retry_slab && decode_stripe_index(hdr) == 1)
        {
            AppendEffect::FailBefore(Error::Io(std::io::Error::other(
                "injected pre-append write failure",
            )))
        } else {
            AppendEffect::Forward
        }
    });
    let failed_deletes = Arc::new(AtomicUsize::new(0));
    let fd_hook = Arc::clone(&failed_deletes);
    transport.on_delete(move |rep, _, _| {
        if rep == retry_delete_fail_rep {
            fd_hook.fetch_add(1, Ordering::AcqRel);
            return Err(Error::Io(std::io::Error::other(
                "injected transient delete_shard failure",
            )));
        }
        Ok(())
    });
    let chunk_c = pattern_bytes(SLAB_STRIPE_ALIGN_BYTES, 805);
    let chunk_d = pattern_bytes(SLAB_STRIPE_ALIGN_BYTES, 806);
    assert!(
        fabric
            .put_batch(&[
                (chunk_c.as_slice(), model::cdc::Sketch::ZERO),
                (chunk_d.as_slice(), model::cdc::Sketch::ZERO),
            ])
            .is_err()
    );
    assert!(
        persisted_appends
            .lock()
            .contains(&(retry_fail_rep, retry_slab, 0)),
        "retry_fail_rep must have physically persisted stripe 0 before failing stripe 1"
    );
    assert!(
        failed_deletes.load(Ordering::Acquire) >= 1,
        "delete_shard fault must have fired on retry_delete_fail_rep"
    );
    assert!(
        fabric.pending_shard_delete_count() >= 1,
        "failed shard delete must remain durably queued for retry"
    );
    let pending_before_restart: Vec<_> = block
        .list_local_shards()?
        .into_iter()
        .filter(|s| s.slab_id != live_slab)
        .collect();
    assert!(
        !pending_before_restart.is_empty()
            && pending_before_restart
                .iter()
                .all(|s| s.replica == retry_delete_fail_rep),
        "only the delete-failing replica should retain uncleaned shards before retry; found {pending_before_restart:?}"
    );
    assert_eq!(fabric.get(&ptr_live)?.as_ref(), payload_live.as_slice());

    // Drop fabric and reopen from MetaWal with delete fault cleared -> startup replay reaps all
    // pending deletes cleanly while preserving live_slab.
    drop((fabric, transport, block));
    let (reopened_transport, primary_ring) = open_block_cluster(dir.path(), &targets)?;
    let restarted = SlabFabric::new(
        policy_cfg(&targets, targets[0].replica, Some(primary_ring), &policy),
        Arc::clone(&reopened_transport) as Arc<dyn ShardTransport>,
    )?;
    assert_eq!(
        restarted.pending_shard_delete_count(),
        0,
        "restart replay must drain all durably queued abandoned shard deletes"
    );
    let shards_after_restart = reopened_transport.list_local_shards()?;
    assert_eq!(shards_after_restart.len(), 3);
    assert!(
        shards_after_restart.iter().all(|s| s.slab_id == live_slab),
        "expected zero abandoned shards after restart recovery; found {shards_after_restart:?}"
    );
    assert_eq!(restarted.get(&ptr_live)?.as_ref(), payload_live.as_slice());
    Ok(())
}

/// Fill `wal` with replay-valid `(OP_PIN, OP_RELEASE)` frames targeting a live extent until even
/// a single-pair append fails with `ResourceExhausted`, guaranteeing `OP_PENDING_DELETE_SLAB`
/// cannot fit without a checkpoint.
fn fill_wal_to_exhaustion(wal: &MetaWal, cas: &CasIndex, live_ptr: ExtentPtr) -> Result<()> {
    for pairs in [256usize, 16, 1] {
        loop {
            match wal.append_pin_release_padding(cas, live_ptr, pairs) {
                Ok(()) => {}
                Err(err) if err.kind() == ErrorKind::ResourceExhausted => break,
                Err(err) => return Err(err),
            }
        }
    }
    Ok(())
}

#[test]
fn degraded_compaction_seals_compaction_packer_under_concurrent_reclamation() -> Result<()> {
    let dir = TempDir::new()?;
    let targets = zone_targets(4, "zone-a");
    let (block, primary_ring) = open_block_cluster(dir.path(), &targets)?;
    let transport = FaultTransport::new(Arc::clone(&block));
    let policy = zone_a_rs21_policy("degraded-compaction-seal-k4", false)?;
    let fabric = Arc::new(SlabFabric::new(
        policy_cfg(&targets, targets[0].replica, Some(primary_ring), &policy),
        transport.as_transport(),
    )?);

    // 1. Create two fragmented eligible slabs S1 and S2 (< 50% live each), sealed away from
    // foreground `packer`.
    let a0 = pattern_bytes(SLAB_STRIPE_ALIGN_BYTES, 901);
    let ptr_a0 = fabric.put(&a0)?;
    let ptr_a1 = fabric.put(&pattern_bytes(SLAB_STRIPE_ALIGN_BYTES, 902))?;
    let ptr_a2 = fabric.put(&pattern_bytes(SLAB_STRIPE_ALIGN_BYTES, 903))?;
    assert_eq!(ptr_a0.slab_id, fabric.seal_active_slab()?);
    fabric.release_batch(&[ptr_a1, ptr_a2])?;

    let b0 = pattern_bytes(SLAB_STRIPE_ALIGN_BYTES, 904);
    let ptr_b0 = fabric.put(&b0)?;
    let ptr_b1 = fabric.put(&pattern_bytes(SLAB_STRIPE_ALIGN_BYTES, 905))?;
    let ptr_b2 = fabric.put(&pattern_bytes(SLAB_STRIPE_ALIGN_BYTES, 906))?;
    assert_eq!(ptr_b0.slab_id, fabric.seal_active_slab()?);
    fabric.release_batch(&[ptr_b1, ptr_b2])?;

    // 2. Fail one target replica of compaction's first destination slab D so S1 degrades to a
    // healthy destination D2 and abandons D with zero published stripes.
    let d_abandoned = SlabId(fabric.active_slab_id().0 + 1);
    let d_plan = plan_placement_with_policy(
        d_abandoned,
        &targets,
        None,
        Some(targets[0].replica),
        1,
        &policy,
    )?;
    let fail_rep = ReplicaId(d_plan.location.shards[2].replica);

    #[derive(Default)]
    struct Gate {
        hook_fired: bool,
        delete_started: bool,
        allow_delete_finish: bool,
    }
    let gate = Arc::new((Mutex::new(Gate::default()), Condvar::new()));
    transport.on_append(move |rep, sid, _, hdr| {
        if rep == fail_rep && sid == d_abandoned && decode_stripe_index(hdr) == 0 {
            AppendEffect::FailBefore(Error::Io(std::io::Error::other(
                "injected pre-append write failure",
            )))
        } else {
            AppendEffect::Forward
        }
    });
    let gate_del = Arc::clone(&gate);
    transport.on_delete(move |_rep, slab_id, _idx| {
        if slab_id == d_abandoned {
            let mut st = gate_del.0.lock();
            if !st.delete_started {
                st.delete_started = true;
                gate_del.1.notify_all();
                while !st.allow_delete_finish {
                    gate_del.1.wait(&mut st);
                }
            }
        }
        Ok(())
    });

    // 3. Spawn a concurrent reclaimer that starts draining right after S1 unpins D and pauses
    // mid-`delete_shard(D)` while compaction proceeds to relocate S2.
    let (reclaimer_fabric, reclaimer_gate) = (Arc::clone(&fabric), Arc::clone(&gate));
    let reclaimer = std::thread::spawn(move || {
        {
            let mut st = reclaimer_gate.0.lock();
            while !st.hook_fired {
                reclaimer_gate.1.wait(&mut st);
            }
        }
        reclaimer_fabric.drain_pending_shard_deletes()
    });

    let hook_gate = Arc::clone(&gate);
    let report = with_after_compaction_unpin_hook(
        move || {
            let mut st = hook_gate.0.lock();
            if !st.hook_fired {
                st.hook_fired = true;
                hook_gate.1.notify_all();
                while !st.delete_started {
                    hook_gate.1.wait(&mut st);
                }
            }
        },
        || fabric.compact(),
    )?;
    assert_eq!(report.compacted_slabs, 2);

    // While D's deletion is STILL paused mid-flight: S2 must have been relocated to a sealed-off
    // fresh slab != D, and new write pins on D must be rejected fail-closed.
    let ptr_a0_new = fabric
        .cas_index()
        .lookup_live_ptr(ptr_a0.content_id)
        .expect("a0 live after compaction");
    let ptr_b0_new = fabric
        .cas_index()
        .lookup_live_ptr(ptr_b0.content_id)
        .expect("b0 live after compaction");
    assert_ne!(ptr_a0_new.slab_id, d_abandoned);
    assert_ne!(
        ptr_b0_new.slab_id, d_abandoned,
        "compaction packer must never reuse abandoned slab D under concurrent reclamation"
    );
    assert!(
        fabric
            .cas_index()
            .slab_write_pins()
            .pin(d_abandoned)
            .is_err(),
        "claimed abandoned slab D must reject new write pins until deletion completes"
    );

    // Unblock concurrent deletion of D and join reclaimer.
    {
        let mut st = gate.0.lock();
        st.allow_delete_finish = true;
        gate.1.notify_all();
    }
    reclaimer.join().expect("reclaimer thread")?;

    assert_eq!(fabric.pending_shard_delete_count(), 0);
    assert_eq!(fabric.get(&ptr_a0_new)?.as_ref(), a0.as_slice());
    assert_eq!(fabric.get(&ptr_b0_new)?.as_ref(), b0.as_slice());

    let live_slabs = BTreeSet::from([ptr_a0_new.slab_id, ptr_b0_new.slab_id]);
    for shard in block.list_local_shards()? {
        assert!(
            live_slabs.contains(&shard.slab_id),
            "expected zero shards of S1/S2/D before restart; found {shard:?}"
        );
    }

    // 4. Restart from disk and verify every relocated extent reads back intact with zero residue.
    drop((fabric, transport, block));
    let (reopened_transport, primary_ring) = open_block_cluster(dir.path(), &targets)?;
    let restarted = SlabFabric::new(
        policy_cfg(&targets, targets[0].replica, Some(primary_ring), &policy),
        Arc::clone(&reopened_transport) as Arc<dyn ShardTransport>,
    )?;
    assert_eq!(restarted.pending_shard_delete_count(), 0);
    assert_eq!(restarted.get(&ptr_a0_new)?.as_ref(), a0.as_slice());
    assert_eq!(restarted.get(&ptr_b0_new)?.as_ref(), b0.as_slice());
    for shard in reopened_transport.list_local_shards()? {
        assert!(
            live_slabs.contains(&shard.slab_id),
            "expected zero residual shards after restart; found {shard:?}"
        );
    }
    Ok(())
}

/// Distributed restart regression (#1075 review round 4): a failed local append forces a degraded
/// remap onto remote-only replicas, publication and durable `OP_PENDING_DELETE_SLAB` persistence
/// both fail on an exhausted `MetaWal`, and the restarted node's production-like transport lists
/// only its own local shards. Recovery must come from durable `OP_RESERVE_SLAB` layouts covering
/// every participating replica: no unresolved `SlabId` reuse, zero abandoned shards on any peer,
/// and preserved live extents across two restarts.
#[test]
fn remote_only_abandoned_slabs_recover_from_durable_reservations_with_local_only_inventory()
-> Result<()> {
    let dir = TempDir::new()?;
    let targets = zone_targets(4, "zone-a");
    let local = targets[0].replica;
    let (block, primary_ring) = open_block_cluster(dir.path(), &targets)?;
    let store = crate::test_support::create_store(
        dir.path(),
        "meta-store.img",
        16 << 20,
        volume::Limits::for_memory_budget(8 << 20)?,
    )?;
    let policy = zone_a_rs21_policy("reserved-remote-only-k4", false)?;
    let make_cfg = |ring: Arc<RingWal>| {
        let mut cfg = policy_cfg(&targets, local, Some(ring), &policy);
        cfg.volume_store = Some(Arc::clone(&store));
        cfg
    };
    let local_only_transport = |inner: &Arc<super::BlockTransport>| {
        let tx = FaultTransport::new(Arc::clone(inner));
        tx.set_local_only(Some(local));
        tx
    };

    let transport = local_only_transport(&block);
    let fabric = Arc::new(SlabFabric::new(
        make_cfg(primary_ring),
        transport.as_transport(),
    )?);

    // 1. A live, sealed slab must survive every recovery pass untouched.
    let payload_live = pattern_bytes(SLAB_STRIPE_ALIGN_BYTES, 961);
    let ptr_live = fabric.put(&payload_live)?;
    let live_slab = fabric.seal_active_slab()?;

    // 2. The local append fails on slab A (remote appends succeed), the degraded remap places
    // fresh slab B on remote replicas only, then MetaWal exhaustion fails both publication and
    // the follow-up durable pending-delete append.
    let slab_a = fabric.active_slab_id();
    let plan_a = plan_placement_with_policy(slab_a, &targets, None, Some(local), 1, &policy)?;
    assert!(
        plan_a.location.shards.iter().any(|s| s.replica == local.0),
        "slab A must include the local replica"
    );
    transport.on_append(move |rep, sid, _, _| {
        if rep == local && sid == slab_a {
            AppendEffect::FailBefore(Error::Io(std::io::Error::other(
                "injected pre-append write failure",
            )))
        } else {
            AppendEffect::Forward
        }
    });
    let hook_fabric = Arc::clone(&fabric);
    let mut filled = false;
    let err = with_before_wal_commit_hook(
        move || {
            if !std::mem::replace(&mut filled, true) {
                fill_wal_to_exhaustion(
                    hook_fabric.wal.as_ref().expect("MetaWal attached"),
                    hook_fabric.cas_index(),
                    ptr_live,
                )
                .expect("fill MetaWal ring");
            }
        },
        || fabric.put(&pattern_bytes(SLAB_STRIPE_ALIGN_BYTES, 962)),
    )
    .expect_err("publication must fail on the exhausted MetaWal ring");
    assert_eq!(err.kind(), ErrorKind::ResourceExhausted);
    assert_eq!(
        fabric.pending_shard_delete_count(),
        0,
        "durable pending-delete persistence must have failed"
    );

    let staged: Vec<LocalSlabShard> = block
        .list_local_shards()?
        .into_iter()
        .filter(|s| s.slab_id != live_slab)
        .collect();
    let abandoned: BTreeSet<SlabId> = staged.iter().map(|s| s.slab_id).collect();
    assert!(abandoned.contains(&slab_a));
    assert_eq!(abandoned.len(), 2, "slab A plus degraded remap slab B");
    let slab_b = *abandoned.iter().find(|&&id| id != slab_a).expect("slab B");
    assert!(
        staged.iter().all(|s| s.replica != local),
        "no staged shard may be locally discoverable: {staged:?}"
    );
    assert_eq!(
        staged.iter().filter(|s| s.slab_id == slab_b).count(),
        3,
        "slab B is fully staged on remote replicas"
    );
    assert!(
        transport
            .list_local_shards()?
            .iter()
            .all(|s| s.slab_id == live_slab),
        "production-like local inventory must not reveal either abandoned slab"
    );
    let max_abandoned = slab_a.0.max(slab_b.0);
    let delete_fail_rep = staged
        .iter()
        .find(|s| s.slab_id == slab_b)
        .map(|s| s.replica)
        .expect("slab B shard");

    drop((fabric, transport, block));

    // 3. Restart #1 (local-only inventory, one remote delete fault): reservations recover both
    // remote-only slabs, persist complete-layout pending deletes, and fence the allocator.
    let (reopened1, ring1) = open_block_cluster(dir.path(), &targets)?;
    let transport1 = local_only_transport(&reopened1);
    let failed_deletes = Arc::new(AtomicUsize::new(0));
    let fd_hook = Arc::clone(&failed_deletes);
    transport1.on_delete(move |rep, _, _| {
        if rep == delete_fail_rep {
            fd_hook.fetch_add(1, Ordering::AcqRel);
            return Err(Error::Io(std::io::Error::other(
                "injected transient delete_shard failure",
            )));
        }
        Ok(())
    });
    let restarted1 = SlabFabric::new(make_cfg(ring1), transport1.as_transport())?;
    assert!(failed_deletes.load(Ordering::Acquire) >= 1);
    assert!(restarted1.pending_shard_delete_count() >= 1);
    assert!(restarted1.active_slab_id().0 > max_abandoned);
    for slab in [slab_a, slab_b] {
        assert!(
            restarted1.cas_index().slab_write_pins().pin(slab).is_err(),
            "unresolved slab {slab:?} must stay sealed across restart"
        );
    }
    let payload_after = pattern_bytes(SLAB_STRIPE_ALIGN_BYTES, 963);
    let ptr_after = restarted1.put(&payload_after)?;
    assert!(
        ptr_after.slab_id.0 > max_abandoned,
        "new writes must never reuse an unresolved slab ID"
    );
    assert_eq!(restarted1.get(&ptr_live)?.as_ref(), payload_live.as_slice());
    let residual1: Vec<_> = reopened1
        .list_local_shards()?
        .into_iter()
        .filter(|s| abandoned.contains(&s.slab_id))
        .collect();
    assert!(
        !residual1.is_empty() && residual1.iter().all(|s| s.replica == delete_fail_rep),
        "only the faulted replica may retain abandoned shards: {residual1:?}"
    );
    drop((restarted1, transport1, reopened1));

    // 4. Restart #2 without faults: zero abandoned shards on every peer, live extents preserved.
    let (reopened2, ring2) = open_block_cluster(dir.path(), &targets)?;
    let transport2 = local_only_transport(&reopened2);
    let restarted2 = SlabFabric::new(make_cfg(ring2), transport2.as_transport())?;
    assert_eq!(restarted2.pending_shard_delete_count(), 0);
    assert_eq!(restarted2.meta_wal_logged_slab_count(), 2);
    assert_eq!(restarted2.get(&ptr_live)?.as_ref(), payload_live.as_slice());
    assert_eq!(
        restarted2.get(&ptr_after)?.as_ref(),
        payload_after.as_slice()
    );
    let live_slabs = BTreeSet::from([live_slab, ptr_after.slab_id]);
    for shard in reopened2.list_local_shards()? {
        assert!(
            live_slabs.contains(&shard.slab_id),
            "expected zero residual abandoned shards on every peer; found {shard:?}"
        );
    }
    Ok(())
}

/// Two pin-held, unpublished stripes of one foreground slab use different admitted layouts
/// after a degraded transition in the other packer. Aborting both must reconcile the *union*,
/// even when the first abandonment candidate contains only the older layout.
#[test]
fn merged_reservation_is_deleted_on_first_claim_and_pending_replay() -> Result<()> {
    use super::{StagedChunk, StripePacker, writer::write_packed_stripe_inner};
    use contracts::slab::Codec;

    for restart_with_pending in [false, true] {
        let dir = TempDir::new()?;
        let targets = zone_targets(7, "zone-a");
        let (block, primary_ring) = open_block_cluster(dir.path(), &targets)?;
        let local = targets[0].replica;
        let make_cfg = |ring| {
            let mut cfg = SlabConfig::new(targets.clone());
            cfg.primary_hint = Some(local);
            cfg.fault_tolerance = 2;
            cfg.cache_budget_bytes = 0;
            cfg.meta_ring = Some(ring);
            cfg
        };
        let tx = FaultTransport::new(Arc::clone(&block));
        let fabric = SlabFabric::new(make_cfg(primary_ring), tx.as_transport())?;
        let slab = fabric.active_slab_id();
        let mut pins = fabric.cas_index().slab_write_pins();
        let mut stage = |plan: &Arc<PlacementPlan>, seed| -> Result<_> {
            let bytes = pattern_bytes(8192, seed);
            let packed = {
                let mut packer = fabric.packer.lock();
                assert!(
                    packer
                        .push_chunk(
                            StagedChunk {
                                content_id: ContentId::from_bytes(&bytes),
                                codec: Codec::Raw,
                                raw_len: bytes.len() as u32,
                                stored_len: bytes.len() as u32,
                                delta_base: None,
                                stored_bytes: bytes,
                                unique_idx: 0,
                                refs: 1,
                            },
                            plan.profile
                        )?
                        .is_none()
                );
                let packed = packer
                    .flush_with_profile(plan.profile)?
                    .expect("staged stripe");
                pins.pin(packed.header.slab_id)?;
                packed
            };
            assert_eq!(packed.header.slab_id, slab);
            fabric.reserve_slab_layouts([plan])?;
            let (record, _, _) =
                write_packed_stripe_inner(packed, plan, fabric.cas.epoch(), fabric.transport())
                    .map_err(|failure| failure.error)?;
            Ok(record)
        };
        let first = fabric.ensure_plan_for_slab(slab)?;
        assert_eq!(first.profile, ErasureProfile::RS_4_2);
        let record_a = stage(&first, 4101)?;

        // The compaction packer fails on one of A's peers and publishes a same-profile
        // degraded candidate. This clears the global plan cache but leaves A's active
        // foreground slab and its writer pin intact.
        let other = StripePacker::with_shared_seq(
            fabric.replica_prefix(),
            Arc::clone(&fabric.next_local_seq),
        );
        let failed_slab = other.active_slab_id();
        *fabric.compaction_packer.lock() = Some(other);
        let retry = StripePacker::with_shared_seq(
            fabric.replica_prefix(),
            Arc::clone(&fabric.next_local_seq),
        )
        .active_slab_id();
        let failed_peer = first
            .location
            .shards
            .iter()
            .map(|shard| ReplicaId(shard.replica))
            .find(|&rep| rep != local)
            .expect("remote shard");
        let degraded = fabric.plan_degraded_targets(retry, &[failed_peer])?;
        fabric.publish_degraded_placement(degraded, failed_slab, retry)?;
        assert_eq!(fabric.active_slab_id(), slab);
        let second = fabric.ensure_plan_for_slab(slab)?;
        assert_eq!(second.profile, first.profile);
        let first_keys: BTreeSet<_> = first
            .location
            .shards
            .iter()
            .map(|s| (ReplicaId(s.replica), s.index))
            .collect();
        let second_keys: BTreeSet<_> = second
            .location
            .shards
            .iter()
            .map(|s| (ReplicaId(s.replica), s.index))
            .collect();
        let union: BTreeSet<_> = first_keys.union(&second_keys).copied().collect();
        let new_peer = second_keys
            .iter()
            .map(|&(rep, _)| rep)
            .find(|rep| !first_keys.iter().any(|(old, _)| old == rep))
            .expect("second admitted layout introduces a replica outside the first");
        assert!(union.len() > first_keys.len());
        let record_b = stage(&second, 4102)?;

        // Both writes reached transport but neither passed publication. Abandon the
        // first layout before the second, exactly as two aborted sibling writes do.
        fabric.record_abandoned_records([record_a.as_ref(), record_b.as_ref()]);
        assert_eq!(fabric.directory().locate_arc(slab), None);
        assert_eq!(fabric.cas_index().live_bytes(), 0);
        let physical: BTreeSet<_> = block
            .list_local_shards()?
            .into_iter()
            .map(|s| {
                assert_eq!(s.slab_id, slab);
                (s.replica, s.shard_index)
            })
            .collect();
        assert_eq!(physical, union);
        assert_eq!(
            fabric.reclaim_abandoned_slabs_inner(false)?,
            0,
            "writer pin protects both layouts"
        );
        drop(pins);

        if restart_with_pending {
            // Fail a peer known only to the second layout. A narrower first delete
            // would falsely complete the durable union without even trying this peer.
            tx.on_delete(move |rep, _, _| {
                if rep == new_peer {
                    return Err(Error::Io(std::io::Error::other(
                        "injected transient delete_shard failure",
                    )));
                }
                Ok(())
            });
            assert!(fabric.reclaim_abandoned_slabs_inner(false).is_err());
            assert_eq!(fabric.pending_shard_delete_count(), 1);
            let remaining = block.list_local_shards()?;
            assert!(!remaining.is_empty());
            assert!(
                remaining
                    .iter()
                    .all(|s| s.replica == new_peer && s.slab_id == slab)
            );
        } else {
            assert_eq!(fabric.reclaim_abandoned_slabs_inner(false)?, 1);
            assert_eq!(fabric.pending_shard_delete_count(), 0);
            assert!(
                block.list_local_shards()?.is_empty(),
                "first claim must delete every attempted shard"
            );
        }
        let wal = fabric.wal.as_ref().expect("attached WAL");
        assert!(wal.unresolved_reservations().is_empty());
        wal.force_checkpoint(
            &fabric.directory,
            &fabric.cas,
            &fabric.pending_deletes,
            None,
        )?;
        drop((fabric, tx, block));

        let (reopened, ring) = open_block_cluster(dir.path(), &targets)?;
        let tx = FaultTransport::new(Arc::clone(&reopened));
        tx.set_local_only(Some(local));
        let fabric = SlabFabric::new(make_cfg(ring), tx.as_transport())?;
        assert_eq!(fabric.pending_shard_delete_count(), 0);
        assert_eq!(fabric.cas_index().total_bytes(), 0);
        assert_eq!(fabric.cas_index().live_bytes(), 0);
        assert!(fabric.active_slab_id().0 > slab.0);
        assert!(
            reopened.list_local_shards()?.is_empty(),
            "restart must leave zero shards across all participating replicas"
        );
    }
    Ok(())
}

/// GC retires the highest allocated slab before its grace-delayed physical deletion.
/// Neither checkpoint backend may discard the allocator fence when all live metadata
/// and reservations for that slab have disappeared.
#[test]
fn retired_highest_slab_id_remains_fenced_through_both_checkpoint_backends() -> Result<()> {
    use crate::{
        OrphanShardGc, OrphanShardGcConfig, ReplState, state::PENDING_SHARD_DELETE_PREFIX,
    };
    use volume::{Limits, Store};

    for store_checkpoint in [false, true] {
        let dir = TempDir::new()?;
        let targets = zone_targets(6, "zone-a");
        let local = targets[0].replica;
        let (block, primary_ring) = open_block_cluster(dir.path(), &targets)?;
        let limits = Limits::for_memory_budget(8 << 20)?;
        let store = crate::test_support::create_store(
            dir.path(),
            "gc-store.img",
            16 << 20,
            limits.clone(),
        )?;
        let make_cfg = |ring, store: &Arc<Store>| {
            let mut cfg = SlabConfig::new(targets.clone());
            cfg.primary_hint = Some(local);
            cfg.fault_tolerance = 2;
            cfg.cache_budget_bytes = 0;
            cfg.meta_ring = Some(ring);
            cfg.volume_store = store_checkpoint.then(|| Arc::clone(store));
            cfg
        };
        let state = Arc::new(ReplState::new(Arc::clone(&store)));
        let gc = OrphanShardGc::new(Arc::clone(&state), OrphanShardGcConfig::default())?;
        let fabric = SlabFabric::new(
            make_cfg(primary_ring, &store),
            Arc::clone(&block) as Arc<dyn ShardTransport>,
        )?;
        assert_eq!(fabric.current_profile()?, ErasureProfile::RS_4_2);
        let ptr = fabric.put(&pattern_bytes(SLAB_STRIPE_ALIGN_BYTES, 4201))?;
        let highest = fabric.seal_active_slab()?;
        assert_eq!(ptr.slab_id, highest);
        fabric.release(&ptr)?;
        assert_eq!(fabric.cas_index().refcount_of(ptr.content_id), None);
        let retired = gc.retire_slab(&fabric, highest, 100)?;
        assert_eq!(retired.enqueued_shards, 6);
        assert_eq!(gc.sweep_pending_deletes(&fabric, 101)?.deferred_grace, 6);
        assert_eq!(fabric.directory().locate_arc(highest), None);
        assert_eq!(fabric.cas_index().total_bytes(), 0);
        assert_eq!(
            fabric.pending_shard_delete_count(),
            0,
            "GC uses its own durable grace queue"
        );
        assert_eq!(state.count_pending_shard_deletes()?, 6);
        let physical = block.list_local_shards()?;
        assert_eq!(physical.len(), 6);
        assert!(physical.iter().all(|s| s.slab_id == highest));
        assert!(physical.iter().any(|s| s.replica == local));
        let wal = fabric.wal.as_ref().expect("attached WAL");
        assert!(wal.unresolved_reservations().is_empty());
        wal.force_checkpoint(
            &fabric.directory,
            &fabric.cas,
            &fabric.pending_deletes,
            store_checkpoint.then_some(store.as_ref()),
        )?;
        assert!(fabric.meta_wal_checkpoint_seq() > 0);
        drop((fabric, gc, state, store, block));

        // The checkpoint has no live directory/CAS record or pending MetaWal deletion.
        // Reopen while the highest slab's physical shards are still owned by GC.
        let store = Arc::new(Store::open(&[dir.path().join("gc-store.img")], limits)?);
        let state = Arc::new(ReplState::new(Arc::clone(&store)));
        let gc = OrphanShardGc::new(Arc::clone(&state), OrphanShardGcConfig::default())?;
        let (reopened, ring) = open_block_cluster(dir.path(), &targets)?;
        let fabric = SlabFabric::new(
            make_cfg(ring, &store),
            Arc::clone(&reopened) as Arc<dyn ShardTransport>,
        )?;
        assert_eq!(state.count_pending_shard_deletes()?, 6);
        assert_eq!(reopened.list_local_shards()?.len(), 6);
        assert!(
            fabric.active_slab_id().0 > highest.0,
            "checkpoint must retain the retired allocation fence"
        );
        let payload = pattern_bytes(SLAB_STRIPE_ALIGN_BYTES, 4202);
        let live = fabric.put(&payload)?;
        assert!(live.slab_id.0 > highest.0);
        assert_eq!(fabric.get(&live)?.as_ref(), payload.as_slice());

        // Grace expires only after new placement. Deleting old shards must preserve
        // every new live shard and refcount, including after another checkpoint/reopen.
        assert_eq!(
            gc.sweep_pending_deletes(&fabric, retired.grace_until_ms)?
                .deleted,
            6
        );
        assert_eq!(state.count_pending_shard_deletes()?, 0);
        let residual = reopened.list_local_shards()?;
        assert_eq!(residual.len(), 6);
        assert!(residual.iter().all(|s| s.slab_id == live.slab_id));
        assert_eq!(fabric.cas_index().refcount_of(live.content_id), Some(1));
        assert_eq!(fabric.get(&live)?.as_ref(), payload.as_slice());
        let snap = store.snapshot()?;
        let mut raw = snap.export(Some(PENDING_SHARD_DELETE_PREFIX))?;
        assert!(
            raw.next_row()?
                .is_none_or(|row| !row.key().starts_with(PENDING_SHARD_DELETE_PREFIX))
        );
        drop(raw);
        fabric.wal.as_ref().expect("WAL").force_checkpoint(
            &fabric.directory,
            &fabric.cas,
            &fabric.pending_deletes,
            store_checkpoint.then_some(store.as_ref()),
        )?;
        drop((fabric, reopened));
        let (reopened, ring) = open_block_cluster(dir.path(), &targets)?;
        let fabric = SlabFabric::new(
            make_cfg(ring, &store),
            Arc::clone(&reopened) as Arc<dyn ShardTransport>,
        )?;
        assert_eq!(fabric.get(&live)?.as_ref(), payload.as_slice());
        assert_eq!(fabric.cas_index().refcount_of(live.content_id), Some(1));
        assert_eq!(fabric.cas_index().refcount_of(ptr.content_id), None);
        assert!(
            reopened
                .list_local_shards()?
                .iter()
                .all(|s| s.slab_id == live.slab_id)
        );
    }
    Ok(())
}
