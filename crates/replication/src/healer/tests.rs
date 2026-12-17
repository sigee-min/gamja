use super::*;
use crate::{
    BlockTransport, OrphanShardGcConfig, ReplState, SlabConfig,
    slab::{
        ErasureProfile, SLAB_SHARD_ALIGN_BYTES, ShardTransport, SlabDescribePayload,
        SlabShardStripeFrame, SlabShardStripeLocation, StripeHeader,
    },
    test_support::{ManualClock, create_store, make_target, pattern_bytes},
};
use contracts::slab::{SLAB_BYTES, ShardLoc, SlabPort};
use model::{ChunkId, Error, STRIPE_CHUNK_BYTES};
use placement::replication::ReplicaTarget;
use std::collections::BTreeSet;
use std::sync::{
    OnceLock, Weak,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use volume::{Limits, block_container::MIN_CONTAINER_CAPACITY};

#[derive(Default)]
struct ProbeTransport {
    descriptions: BTreeMap<ReplicaId, SlabDescribePayload>,
    shard_bytes: Option<BTreeMap<ReplicaId, Vec<u8>>>,
    failing_replica: Option<ReplicaId>,
    panic_on_slab: Option<SlabId>,
    shard_reads: Mutex<BTreeMap<SlabId, usize>>,
    degraded: AtomicBool,
}

impl ProbeTransport {
    fn check_reachable(&self, replica: ReplicaId) -> Result<()> {
        if self.failing_replica == Some(replica) {
            self.degraded.store(true, Ordering::Relaxed);
            return Err(Error::Io(std::io::ErrorKind::ConnectionReset.into()));
        }
        Ok(())
    }
}

impl ShardTransport for ProbeTransport {
    fn append_stripe(
        &self,
        _: ReplicaId,
        _: SlabId,
        _: u8,
        _: &[u8],
        _: &[u8],
        _: &[u8],
    ) -> Result<u64> {
        unreachable!("probe must not append shard data")
    }

    fn read_range(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        _: u8,
        _: u64,
        _: usize,
    ) -> Result<Vec<u8>> {
        assert_ne!(self.panic_on_slab, Some(slab_id), "injected probe panic");
        *self.shard_reads.lock().entry(slab_id).or_default() += 1;
        self.check_reachable(replica)?;
        self.shard_bytes
            .as_ref()
            .expect("metadata-only probe must not read shard data")
            .get(&replica)
            .cloned()
            .ok_or(Error::NotFound)
    }

    fn repair_range(&self, _: ReplicaId, _: SlabId, _: u8, _: u64, _: &[u8]) -> Result<()> {
        unreachable!("probe must not repair shard data")
    }

    fn delete_shard(&self, _: ReplicaId, _: SlabId, _: u8) -> Result<()> {
        unreachable!("probe must not delete shard data")
    }

    fn describe_slab(&self, replica: ReplicaId, _: SlabId) -> Result<Option<SlabDescribePayload>> {
        self.check_reachable(replica)?;
        Ok(self.descriptions.get(&replica).cloned())
    }

    fn is_healthy(&self, replica: ReplicaId) -> bool {
        self.failing_replica != Some(replica) || !self.degraded.load(Ordering::Relaxed)
    }
}

fn probe_fixture(
    slab_id: SlabId,
    profile: ErasureProfile,
    stripe_count: u32,
) -> (Vec<ReplicaTarget>, Vec<Arc<StripeRecord>>) {
    let targets: Vec<_> = (1..=profile.total_shards() as u8)
        .map(|id| make_target(id, &format!("rack-{id}")))
        .collect();
    let location = Arc::new(SlabLoc {
        slab_id,
        primary_node: targets[0].node.clone(),
        primary_replica: targets[0].replica.0,
        shards: targets
            .iter()
            .enumerate()
            .map(|(index, target)| ShardLoc {
                index: index as u8,
                replica: target.replica.0,
                node: target.node.clone(),
            })
            .collect(),
    });
    let shard_bytes = SLAB_SHARD_ALIGN_BYTES as u32;
    let stripe_bytes = shard_bytes * profile.data_shards() as u32;
    let digest = ChunkId::from_bytes(&vec![0; shard_bytes as usize]);
    let stripes = (0..stripe_count)
        .map(|stripe_index| {
            Arc::new(StripeRecord {
                header: StripeHeader {
                    version: StripeHeader::VERSION,
                    slab_id,
                    stripe_index,
                    logical_offset: stripe_index * stripe_bytes,
                    payload_bytes: stripe_bytes,
                    padded_stripe_bytes: stripe_bytes,
                    shard_bytes,
                    profile,
                },
                location: Arc::clone(&location),
                shard_disk_offsets: vec![
                    Some(u64::from((stripe_index + 1) * shard_bytes));
                    profile.total_shards()
                ],
                shard_digests: vec![digest; profile.total_shards()],
            })
        })
        .collect();
    (targets, stripes)
}

/// Snapshot the configured topology with every control-plane-healthy target live, as captured
/// before any transport health change the probe under test observes.
fn all_live_snapshot(fabric: &SlabFabric) -> Result<SweepSnapshot> {
    SweepSnapshot::from_liveness(fabric.topology_snapshot()?, &BTreeSet::new())
}

fn stripe_descriptor(stripe: &StripeRecord, shard_index: u8) -> SlabShardStripeLocation {
    SlabShardStripeLocation {
        shard_index,
        disk_offset: stripe.shard_disk_offsets[usize::from(shard_index)].unwrap(),
        frame: SlabShardStripeFrame {
            header: stripe.header,
            shard_digests: stripe.shard_digests.iter().map(|digest| digest.0).collect(),
        },
    }
}

#[test]
fn metadata_only_probe_requires_an_exact_descriptor_for_every_stripe() -> Result<()> {
    let (targets, stripes) = probe_fixture(SlabId(1), ErasureProfile::RS_4_2, 1024);
    let location = &stripes[0].location;
    let slab_id = location.slab_id;

    let mut responses = BTreeMap::new();
    for shard in &location.shards {
        let mut descriptors: Vec<_> = stripes
            .iter()
            .rev()
            .map(|stripe| stripe_descriptor(stripe, shard.index))
            .collect();
        match shard.index {
            0 => {
                // An exact duplicate and a conflicting offset must both leave the valid match intact.
                let exact = descriptors[0].clone();
                let mut conflict = exact.clone();
                conflict.disk_offset += 1;
                descriptors.insert(0, conflict.clone());
                descriptors.push(exact);
                descriptors.push(conflict);
            }
            1 => {
                descriptors.remove(0);
            }
            2 => descriptors[0].disk_offset += 1,
            3 => descriptors[0].frame.header.logical_offset += 1,
            4 => descriptors[0].shard_index = 5,
            _ => {}
        }
        responses.insert(
            ReplicaId(shard.replica),
            SlabDescribePayload {
                location: (**location).clone(),
                stripes: descriptors,
            },
        );
    }
    let transport = Arc::new(ProbeTransport {
        descriptions: responses,
        ..ProbeTransport::default()
    });
    let fabric = SlabFabric::new(SlabConfig::new(targets.clone()), transport)?;
    let snapshot = all_live_snapshot(&fabric)?;

    let probe = probe_slab(&fabric, slab_id, &stripes, &snapshot, false)?;

    assert_eq!(probe.present, [true, false, false, false, false, true]);
    assert!(probe.corrupt_online.is_empty());
    assert_eq!(probe.missing_or_unreachable, [1, 2, 3, 4]);
    assert_eq!(probe.not_found_online, [1, 2, 3, 4].into_iter().collect());
    Ok(())
}

#[test]
fn checksum_probe_keeps_submitted_shard_indices_during_health_change() -> Result<()> {
    assert_probe_keeps_submitted_shard_indices(true)
}

#[test]
fn metadata_probe_keeps_submitted_shard_indices_during_health_change() -> Result<()> {
    assert_probe_keeps_submitted_shard_indices(false)
}

fn assert_probe_keeps_submitted_shard_indices(verify_checksums: bool) -> Result<()> {
    let profile = ErasureProfile::Rs {
        data_shards: 2,
        parity_shards: 2,
    };
    let (targets, stripes) = probe_fixture(SlabId(1), profile, 1);
    let stripe = &stripes[0];
    let slab_id = stripe.location.slab_id;
    let valid_bytes = vec![0; stripe.header.shard_bytes as usize];
    let transport = Arc::new(ProbeTransport {
        failing_replica: Some(targets[0].replica),
        descriptions: [1, 3]
            .into_iter()
            .map(|index| {
                (
                    targets[usize::from(index)].replica,
                    SlabDescribePayload {
                        location: (*stripe.location).clone(),
                        stripes: vec![stripe_descriptor(stripe, index)],
                    },
                )
            })
            .collect(),
        shard_bytes: verify_checksums.then(|| {
            let corrupt_bytes = vec![1; valid_bytes.len()];
            BTreeMap::from([
                (targets[1].replica, valid_bytes),
                (targets[3].replica, corrupt_bytes),
            ])
        }),
        ..ProbeTransport::default()
    });
    let fabric = SlabFabric::new(SlabConfig::new(targets.clone()), transport.clone())?;
    let snapshot = all_live_snapshot(&fabric)?;

    assert!(transport.is_healthy(targets[0].replica));
    let probe = probe_slab(&fabric, slab_id, &stripes, &snapshot, verify_checksums)?;
    assert!(!transport.is_healthy(targets[0].replica));
    assert_eq!(probe.present, [false, true, false, !verify_checksums]);
    assert_eq!(
        probe.corrupt_online,
        if verify_checksums { &[3][..] } else { &[] }
    );
    assert_eq!(probe.missing_or_unreachable, [0, 2]);
    assert_eq!(probe.not_found_online, [2].into_iter().collect());
    Ok(())
}

#[test]
fn probe_returns_fanout_executor_error() -> Result<()> {
    let (targets, stripes) = probe_fixture(SlabId(1), ErasureProfile::RS_4_2, 1);
    let slab_id = stripes[0].location.slab_id;
    // The read stub panics without a read response map, triggering the executor's error path.
    let transport = Arc::new(ProbeTransport::default());
    let fabric = SlabFabric::new(SlabConfig::new(targets.clone()), transport)?;
    let snapshot = all_live_snapshot(&fabric)?;

    assert!(matches!(
        probe_slab(&fabric, slab_id, &stripes, &snapshot, true),
        Err(Error::OutcomeUnknown(_))
    ));
    Ok(())
}

fn sweep_fixture(
    policy: ReconcilePolicy,
    panic_on_slab: Option<SlabId>,
    missing_shard_on_slabs: &[SlabId],
) -> Result<(tempfile::TempDir, SelfHealer, Arc<ProbeTransport>)> {
    let dir = tempfile::tempdir()?;
    let store = create_store(dir.path(), "sweep.img", 64 << 20, Limits::default())?;
    let profile = ErasureProfile::Rs {
        data_shards: 2,
        parity_shards: 2,
    };
    let (targets, first) = probe_fixture(SlabId(1), profile, 1);
    let shard_bytes = first[0].header.shard_bytes as usize;
    let transport = Arc::new(ProbeTransport {
        panic_on_slab,
        shard_bytes: Some(
            targets
                .iter()
                .map(|target| (target.replica, vec![0; shard_bytes]))
                .collect(),
        ),
        ..ProbeTransport::default()
    });
    let fabric = Arc::new(SlabFabric::new(
        SlabConfig::new(targets),
        transport.clone(),
    )?);
    for slab_id in [SlabId(1), SlabId(2), SlabId(3)] {
        assert_ne!(fabric.active_slab_id(), slab_id);
        let (_, mut stripes) = probe_fixture(slab_id, profile, 1);
        let mut stripe = Arc::unwrap_or_clone(stripes.pop().unwrap());
        if missing_shard_on_slabs.contains(&slab_id) {
            stripe.shard_disk_offsets[0] = None;
        }
        fabric.directory().insert(stripe);
    }
    let orphan_gc = Arc::new(OrphanShardGc::new(
        Arc::new(ReplState::new(store)),
        OrphanShardGcConfig::default(),
    )?);
    let healer = SelfHealer::new(fabric, orphan_gc, policy, ManualClock::arc(10_000))?;
    Ok((dir, healer, transport))
}

#[test]
fn sweep_services_later_slabs_and_preserves_grace_after_probe_failure() -> Result<()> {
    for limit in [2, 4] {
        let (_dir, healer, transport) = sweep_fixture(
            ReconcilePolicy {
                max_stripes_per_sweep: limit,
                ..ReconcilePolicy::default()
            },
            Some(SlabId(1)),
            &[],
        )?;
        healer.seed_stale_grace_entries_for_test(2, 1_000);
        for pass in 1..=2 {
            assert!(matches!(healer.sweep(), Err(Error::OutcomeUnknown(_))));
            assert_eq!(
                transport.shard_reads.lock().get(&SlabId(2)).copied(),
                Some(pass * 4)
            );
            if limit == 2 {
                assert_eq!(
                    transport
                        .shard_reads
                        .lock()
                        .get(&SlabId(3))
                        .copied()
                        .unwrap_or_default(),
                    (pass - 1) * 4
                );
                let report = healer.sweep()?;
                assert_eq!(report.stripes_scanned, 1);
                assert_eq!(report.stripes_healthy, 1);
            }
            assert_eq!(transport.shard_reads.lock()[&SlabId(3)], pass * 4);
            let state = healer.state.lock();
            let failed_observation = &state.first_unhealthy_seen[&(SlabId(1), 0)];
            assert_eq!(failed_observation.first_seen_ms, 1_000);
            assert_eq!(failed_observation.last_seen_ms, 1_000);
            assert_eq!(failed_observation.epoch, 0);
            assert_eq!(state.first_unhealthy_seen.len(), 1);
        }
    }
    Ok(())
}

#[test]
fn sweep_resumes_pending_slabs_and_preserves_grace_after_bandwidth_brake() -> Result<()> {
    for limit in [2, 3, 4] {
        let policy = ReconcilePolicy {
            max_stripes_per_sweep: limit,
            grace_window_secs: 5,
            ..ReconcilePolicy::default()
        };
        let max_repair_bytes_per_sec = policy.max_repair_bytes_per_sec;
        let braked_slab = SlabId(2);
        let pending_slab = SlabId(3);
        let stale_slab = SlabId(4);
        let (_dir, healer, transport) = sweep_fixture(policy, None, &[braked_slab, pending_slab])?;
        healer.seed_stale_grace_entries_for_test(4, 1_000);
        {
            let mut state = healer.state.lock();
            let pending = state
                .first_unhealthy_seen
                .get_mut(&(pending_slab, 0))
                .unwrap();
            pending.first_seen_ms = 8_000;
            pending.last_seen_ms = 8_000;
            state.bucket.spend(max_repair_bytes_per_sec);
        }

        let report = healer.sweep()?;
        assert_eq!(report.stripes_scanned, 2);
        assert_eq!(
            report.brake_triggered,
            Some(BrakeReason::BandwidthBudgetExhausted)
        );
        assert!(!transport.shard_reads.lock().contains_key(&pending_slab));
        {
            let state = healer.state.lock();
            assert_eq!(
                state.first_unhealthy_seen[&(pending_slab, 0)].last_seen_ms,
                8_000
            );
            assert!(state.first_unhealthy_seen.contains_key(&(stale_slab, 0)));
        }

        // Simulate the shard becoming reachable between ticks.
        let dir = healer.fabric.directory();
        let stripe = dir.slab_stripes(braked_slab).pop().unwrap();
        let mut recovered = Arc::unwrap_or_clone(stripe);
        recovered.shard_disk_offsets[0] = recovered.shard_disk_offsets[1];
        dir.insert(recovered);

        let report = healer.sweep()?;
        assert_eq!(report.stripes_scanned, 2);
        assert_eq!(report.stripes_healthy, 1);
        assert_eq!(
            report.brake_triggered,
            Some(BrakeReason::GraceWindowPending)
        );
        let reads = transport.shard_reads.lock();
        assert_eq!(reads[&SlabId(1)], 4);
        assert_eq!(reads[&braked_slab], 7);
        assert_eq!(reads[&pending_slab], 3);
        let state = healer.state.lock();
        let pending = &state.first_unhealthy_seen[&(pending_slab, 0)];
        assert_eq!(pending.first_seen_ms, 8_000);
        assert_eq!(pending.last_seen_ms, 10_000);
        assert!(!state.first_unhealthy_seen.contains_key(&(stale_slab, 0)));
    }
    Ok(())
}

#[test]
fn sweep_completes_a_pass_when_the_final_page_is_exactly_full() -> Result<()> {
    let (_dir, healer, _) = sweep_fixture(
        ReconcilePolicy {
            max_stripes_per_sweep: 3,
            ..ReconcilePolicy::default()
        },
        None,
        &[],
    )?;
    healer.seed_stale_grace_entries_for_test(4, 1_000);
    for _ in 0..2 {
        assert_eq!(healer.sweep()?.stripes_healthy, 3);
        assert_eq!(healer.tracked_grace_count(), 0);
    }
    Ok(())
}

#[derive(Default)]
struct RepairReadbackTransport {
    local: BlockTransport,
    replacement: Mutex<Option<ReplicaId>>,
    appended_bytes: AtomicU64,
    fail_after_appended_bytes: AtomicU64,
    source_bytes_since_readback: AtomicU64,
    peak_source_bytes_between_readbacks: AtomicU64,
    retire_on_readback: OnceLock<Weak<SlabFabric>>,
}

impl ShardTransport for RepairReadbackTransport {
    fn append_stripe(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        segment_header: &[u8],
        stripe_header: &[u8],
        data: &[u8],
    ) -> Result<u64> {
        let offset = self.local.append_stripe(
            replica,
            slab_id,
            shard_index,
            segment_header,
            stripe_header,
            data,
        )?;
        if *self.replacement.lock() == Some(replica) {
            self.appended_bytes
                .fetch_add(data.len() as u64, Ordering::Relaxed);
        }
        Ok(offset)
    }

    fn read_range(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>> {
        if *self.replacement.lock() != Some(replica) {
            self.source_bytes_since_readback
                .fetch_add(len as u64, Ordering::Relaxed);
            return self
                .local
                .read_range(replica, slab_id, shard_index, offset, len);
        }
        self.peak_source_bytes_between_readbacks.fetch_max(
            self.source_bytes_since_readback.swap(0, Ordering::Relaxed),
            Ordering::Relaxed,
        );
        if self.retire_on_readback.get().is_none()
            && self.appended_bytes.load(Ordering::Relaxed)
                > self.fail_after_appended_bytes.load(Ordering::Relaxed)
        {
            return Err(Error::backend_message("injected repair readback failure"));
        }
        let bytes = self
            .local
            .read_range(replica, slab_id, shard_index, offset, len)?;
        if let Some(fabric) = self.retire_on_readback.get() {
            // Retire after the replacement write and before the healer can verify and publish it.
            let fabric = fabric.upgrade().expect("healer must hold the fabric");
            assert!(fabric.retire_slab_for_gc(slab_id)?.is_some());
        }
        Ok(bytes)
    }

    fn describe_slab(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
    ) -> Result<Option<SlabDescribePayload>> {
        self.local.describe_slab(replica, slab_id)
    }

    fn repair_range(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        offset: u64,
        data: &[u8],
    ) -> Result<()> {
        self.local
            .repair_range(replica, slab_id, shard_index, offset, data)
    }

    fn delete_shard(&self, replica: ReplicaId, slab_id: SlabId, shard_index: u8) -> Result<()> {
        self.local.delete_shard(replica, slab_id, shard_index)
    }
}

#[test]
fn failed_repair_readback_consumes_policy_budget() -> Result<()> {
    assert_failed_repair_throttles_retry(STRIPE_CHUNK_BYTES as u64)
}

#[test]
fn failed_repair_readback_consumes_live_rebalance_budget() -> Result<()> {
    assert_failed_repair_throttles_retry(4 * REBALANCE_BYTES_PER_MBPS)
}

struct RepairReadbackFixture {
    _dir: tempfile::TempDir,
    healer: SelfHealer,
    transport: Arc<RepairReadbackTransport>,
    slab_id: SlabId,
    shard_bytes: u64,
    clock: Arc<ManualClock>,
}

fn repair_readback_fixture(policy_rate: u64, stripe_count: usize) -> Result<RepairReadbackFixture> {
    let single_stripe = stripe_count == 1;
    // The small test layout uses 1 MiB slots. Use the large-device layout for
    // the 32 MiB shard payload plus its segment and stripe headers.
    let disk_capacity = if single_stripe {
        MIN_CONTAINER_CAPACITY
    } else {
        256 << 20
    };
    let dir = tempfile::tempdir()?;
    let store = create_store(dir.path(), "heal.img", 64 << 20, Limits::default())?;
    let transport = Arc::new(RepairReadbackTransport::default());
    let mut targets: Vec<_> = (1..=4)
        .map(|id| make_target(id, &format!("rack-{id}")))
        .collect();
    for (index, target) in targets.iter().enumerate() {
        let disk = format!("disk-{index}");
        transport.local.open_or_format_disk(
            target.replica,
            dir.path().join(format!("{disk}.img")),
            disk_capacity,
            disk,
        )?;
    }
    let mut config = SlabConfig::new(targets.clone());
    config.fault_tolerance = 1;
    let fabric = Arc::new(SlabFabric::new(config, transport.clone())?);
    let slab_id = fabric.active_slab_id();
    for stripe in 0..stripe_count {
        fabric.put(&pattern_bytes(
            2 * STRIPE_CHUNK_BYTES,
            0x807 + stripe as u64,
        ))?;
    }
    fabric.seal_active_slab()?;
    let stripes = fabric.directory().slab_stripes(slab_id);
    assert_eq!(stripes.len(), stripe_count);
    let stripe = &stripes[0];
    let shard_bytes = u64::from(stripe.header.shard_bytes);
    let old_shard = stripe.location.shards.last().unwrap();
    targets
        .iter_mut()
        .find(|target| target.replica.0 == old_shard.replica)
        .unwrap()
        .unhealthy = true;
    let spare = targets
        .iter()
        .find(|target| {
            !stripe
                .location
                .shards
                .iter()
                .any(|s| s.replica == target.replica.0)
        })
        .unwrap();
    *transport.replacement.lock() = Some(spare.replica);
    fabric.update_targets(targets, None)?;

    let clock = ManualClock::arc(10_000);
    let orphan_gc = Arc::new(OrphanShardGc::new(
        Arc::new(ReplState::new(store)),
        OrphanShardGcConfig::default(),
    )?);
    let healer = SelfHealer::new(
        fabric,
        orphan_gc,
        ReconcilePolicy {
            grace_window_secs: 0,
            max_repair_bytes_per_sec: policy_rate,
            verify_checksums_on_scrub: single_stripe,
            ..ReconcilePolicy::default()
        },
        clock.clone(),
    )?
    .with_rebalance_throttle(Arc::new(AtomicU32::new(u32::from(single_stripe))));
    Ok(RepairReadbackFixture {
        _dir: dir,
        healer,
        transport,
        slab_id,
        shard_bytes,
        clock,
    })
}

#[test]
fn retirement_before_publication_does_not_count_as_repair() -> Result<()> {
    let RepairReadbackFixture {
        _dir,
        healer,
        transport,
        slab_id,
        shard_bytes,
        ..
    } = repair_readback_fixture(STRIPE_CHUNK_BYTES as u64, 1)?;
    transport
        .retire_on_readback
        .set(Arc::downgrade(&healer.fabric))
        .unwrap();
    let budget_before = healer.state.lock().bucket.available_bytes();

    let report = healer.sweep()?;

    assert_eq!(report.stripes_degraded, 1);
    assert_eq!(report.stripes_repaired, 0);
    assert_eq!(report.shards_repaired, 0);
    assert_eq!(report.corrupt_shards_healed, 0);
    assert_eq!(report.bytes_repaired, 0);
    assert_eq!(
        transport.appended_bytes.load(Ordering::Relaxed),
        shard_bytes
    );
    assert_eq!(
        healer.state.lock().bucket.available_bytes(),
        budget_before - shard_bytes
    );
    assert!(healer.fabric.directory().locate(slab_id).is_none());
    assert!(healer.fabric.directory().slab_stripes(slab_id).is_empty());
    Ok(())
}

#[test]
fn full_rs_slab_repair_bounds_reconstruction_and_retries_partial_readback() -> Result<()> {
    let stripe_count = SLAB_BYTES as usize / (2 * STRIPE_CHUNK_BYTES);
    let RepairReadbackFixture {
        _dir,
        healer,
        transport,
        slab_id,
        shard_bytes,
        ..
    } = repair_readback_fixture(u64::from(SLAB_BYTES), stripe_count)?;
    let directory = healer.fabric.directory();
    let before = directory.slab_stripes(slab_id);
    assert_eq!(
        before[0].header.profile,
        ErasureProfile::Rs {
            data_shards: 2,
            parity_shards: 1,
        }
    );
    assert_eq!(
        before
            .iter()
            .map(|s| s.header.padded_stripe_bytes)
            .sum::<u32>(),
        SLAB_BYTES
    );
    assert!(
        before
            .iter()
            .all(|s| s.header.shard_bytes as u64 == shard_bytes)
    );
    let shard_idx = before[0].location.shards.len() - 1;
    let replacement = transport.replacement.lock().unwrap();
    transport
        .fail_after_appended_bytes
        .store(shard_bytes, Ordering::Relaxed);

    let failed = healer.sweep()?;
    assert_eq!(failed.shards_repaired, 0);
    assert_eq!(failed.bytes_repaired, 0);
    assert_eq!(
        transport.appended_bytes.load(Ordering::Relaxed),
        2 * shard_bytes
    );
    let after_failure = directory.slab_stripes(slab_id);
    assert_eq!(after_failure.len(), before.len());
    assert!(
        before
            .iter()
            .zip(after_failure)
            .all(|(old, current)| Arc::ptr_eq(old, &current))
    );
    assert_eq!(
        directory.locate(slab_id).as_ref(),
        Some(before[0].location.as_ref())
    );

    transport
        .fail_after_appended_bytes
        .store(u64::MAX, Ordering::Relaxed);
    let repaired = healer.sweep()?;
    assert_eq!(repaired.shards_repaired, 1);
    assert_eq!(repaired.bytes_repaired, u64::from(SLAB_BYTES) / 2);
    // In RS(2,1), each window fetches two intact shards and reconstructs the
    // third. The first readback would see all 64 MiB of source reads if repair
    // reconstructed the whole slab before pushing any payload.
    assert_eq!(
        transport
            .peak_source_bytes_between_readbacks
            .load(Ordering::Relaxed),
        2 * shard_bytes
    );

    let physical = transport
        .local
        .describe_slab(replacement, slab_id)?
        .unwrap();
    let published = directory.slab_stripes(slab_id);
    assert_eq!(published.len(), stripe_count);
    assert_eq!(physical.stripes.len(), stripe_count);
    for (rec, target) in published.iter().zip(physical.stripes) {
        assert_eq!(rec.location.shards[shard_idx].replica, replacement.0);
        assert_eq!(
            rec.header.logical_offset,
            target.frame.header.logical_offset
        );
        assert_eq!(rec.shard_disk_offsets[shard_idx], Some(target.disk_offset));
    }
    Ok(())
}

fn assert_failed_repair_throttles_retry(policy_rate: u64) -> Result<()> {
    let RepairReadbackFixture {
        _dir,
        healer,
        transport,
        shard_bytes,
        clock,
        ..
    } = repair_readback_fixture(policy_rate, 1)?;

    let limiting_rate = policy_rate.min(REBALANCE_BYTES_PER_MBPS);
    assert!(shard_bytes <= limiting_rate);
    let attempts = limiting_rate / shard_bytes;
    for _ in 0..attempts {
        let report = healer.sweep()?;
        assert_eq!(report.brake_triggered, None);
        assert_eq!(report.bytes_repaired, 0);
    }
    let spent = attempts * shard_bytes;
    assert_eq!(transport.appended_bytes.load(Ordering::Relaxed), spent);

    let report = healer.sweep()?;
    assert_eq!(
        report.brake_triggered,
        Some(BrakeReason::BandwidthBudgetExhausted)
    );
    assert_eq!(transport.appended_bytes.load(Ordering::Relaxed), spent);

    clock.advance_secs(1);
    let report = healer.sweep()?;
    assert_eq!(report.brake_triggered, None);
    assert_eq!(report.bytes_repaired, 0);
    assert_eq!(
        transport.appended_bytes.load(Ordering::Relaxed),
        spent + shard_bytes
    );
    Ok(())
}
