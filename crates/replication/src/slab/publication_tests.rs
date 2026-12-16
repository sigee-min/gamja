//! Real-write-path regression tests verifying that new stripe directory records remain staged
//! outside the live `StripeDir` until `MetaWal` append succeeds across normal, remapped, and
//! degraded write paths, and never leak into a post-failure checkpoint or reopened state.
#![forbid(unsafe_code)]

use super::{
    batch::with_between_windows_hook,
    block_transport::BlockTransport,
    cas::CasIndex,
    format::SlabDescribePayload,
    store::{SlabConfig, SlabFabric},
    stripe_commit::with_before_wal_commit_hook,
    transport::{ShardAppendItem, ShardTransport},
    wal::MetaWal,
};
use contracts::{
    replication::ReplicaId,
    slab::{Codec, ContentId, ExtentPtr, SlabId, SlabPort},
};
use model::{Error, ErrorKind, Result, cdc::GearTable};
use placement::replication::ReplicaTarget;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use tempfile::TempDir;

fn make_target(id: u8, node: &str, zone: &str, rack: &str) -> ReplicaTarget {
    ReplicaTarget {
        replica: ReplicaId([id; 16]),
        pool: format!("{:032x}", u128::from(id)),
        node: node.into(),
        zone: Some(zone.into()),
        rack: Some(rack.into()),
        backing_devices: vec![format!("nvme-{id:02}")],
        capacity_bytes: 64 << 20,
        unavailable_bytes: 0,
        weight: 1,
        media_class: placement::MediaClass::Nvme,
        tier_role: placement::TierRole::Hot,
        labels: Default::default(),
        primary_affinity: 100,
        unhealthy: false,
        draining: false,
    }
}

fn make_distinct_chunks(tag: u8, count: usize, len: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|i| {
            let mut buf = vec![tag; len];
            let idx = (i as u32).to_be_bytes();
            buf[0..4].copy_from_slice(&idx);
            buf[len - 4..len].copy_from_slice(&idx);
            buf
        })
        .collect()
}

/// Fill `wal` with replay-valid `(OP_PIN, OP_RELEASE)` frames targeting `live_ptr` until remaining
/// free space is `< target_free_bytes`, leaving enough room for a small baseline `force_checkpoint`
/// while guaranteeing a larger real stripe write batch fails deterministically with
/// `ErrorKind::ResourceExhausted`.
fn fill_wal_leaving_slack(
    wal: &MetaWal,
    cas: &CasIndex,
    live_ptr: ExtentPtr,
    target_free_bytes: u64,
) -> Result<()> {
    while wal.used_bytes().saturating_add(32 * 1024) < wal.capacity_bytes() {
        wal.append_pin_release_padding(cas, live_ptr, 256)?;
    }
    while wal.used_bytes().saturating_add(target_free_bytes) < wal.capacity_bytes() {
        match wal.append_pin_release_padding(cas, live_ptr, 16) {
            Ok(()) => {}
            Err(err) if err.kind() == ErrorKind::ResourceExhausted => break,
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

/// Leave only `24 KiB` of `MetaWal` slack right before publication, i.e. after the pre-I/O
/// `OP_RESERVE_SLAB` allocation fence, so the publication append itself is what fails.
fn exhaust_wal_before_publish(
    fabric: &Arc<SlabFabric>,
    live_ptr: ExtentPtr,
) -> impl FnMut() + 'static {
    let fabric = Arc::clone(fabric);
    move || {
        let wal = fabric.wal.as_ref().expect("MetaWal attached");
        wal.force_checkpoint(
            &fabric.directory,
            &fabric.cas,
            &fabric.pending_deletes,
            None,
        )
        .expect("pre-publication checkpoint");
        fill_wal_leaving_slack(wal, &fabric.cas, live_ptr, 24 * 1024).expect("fill MetaWal ring");
    }
}

struct FailReplicaAppendTransport {
    inner: Arc<BlockTransport>,
    fail_replica: ReplicaId,
    enabled: AtomicBool,
    appended_stripes: AtomicUsize,
}

impl ShardTransport for FailReplicaAppendTransport {
    fn append_stripe(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        segment_header: &[u8],
        stripe_header: &[u8],
        data: &[u8],
    ) -> Result<u64> {
        if self.enabled.load(Ordering::Acquire) && replica == self.fail_replica {
            return Err(Error::OutcomeUnknown(
                "injected replica append failure".into(),
            ));
        }
        let off = self.inner.append_stripe(
            replica,
            slab_id,
            shard_index,
            segment_header,
            stripe_header,
            data,
        )?;
        self.appended_stripes.fetch_add(1, Ordering::AcqRel);
        Ok(off)
    }

    fn append_batch(&self, items: &[ShardAppendItem<'_>]) -> Result<Vec<u64>> {
        if self.enabled.load(Ordering::Acquire)
            && items.iter().any(|item| item.replica == self.fail_replica)
        {
            return Err(Error::OutcomeUnknown(
                "injected replica append_batch failure".into(),
            ));
        }
        let offsets = self.inner.append_batch(items)?;
        self.appended_stripes
            .fetch_add(items.len(), Ordering::AcqRel);
        Ok(offsets)
    }

    fn read_range(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>> {
        self.inner
            .read_range(replica, slab_id, shard_index, offset, len)
    }

    fn repair_range(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        offset: u64,
        data: &[u8],
    ) -> Result<()> {
        self.inner
            .repair_range(replica, slab_id, shard_index, offset, data)
    }

    fn delete_shard(&self, replica: ReplicaId, slab_id: SlabId, shard_index: u8) -> Result<()> {
        self.inner.delete_shard(replica, slab_id, shard_index)
    }

    fn describe_slab(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
    ) -> Result<Option<SlabDescribePayload>> {
        self.inner.describe_slab(replica, slab_id)
    }
}

#[test]
fn real_write_path_wal_append_failure_hides_normal_and_remapped_stripes_across_checkpoint_and_reopen()
-> Result<()> {
    let dir = TempDir::new()?;
    let img = dir.path().join("pub-normal-remap.img");
    let target = make_target(1, "node-1", "zone-a", "rack-1");
    let replica = target.replica;

    let baseline = vec![0x42u8; 4096];
    let baseline_cid = ContentId::from_bytes(&baseline);
    let normal_chunks = make_distinct_chunks(0xA1, 512, 256);
    let remapped_chunks = make_distinct_chunks(0xB2, 512, 256);
    let normal_cids: Vec<ContentId> = normal_chunks
        .iter()
        .map(|c| ContentId::from_bytes(c))
        .collect();
    let remapped_cids: Vec<ContentId> = remapped_chunks
        .iter()
        .map(|c| ContentId::from_bytes(c))
        .collect();

    let baseline_ptr;
    {
        let transport = Arc::new(BlockTransport::new());
        let ring = transport.open_or_format_disk(replica, &img, 32 << 20, "disk-0")?;
        let mut cfg = SlabConfig::new(vec![target.clone()]);
        cfg.meta_ring = Some(ring);
        cfg.cache_budget_bytes = 0;
        let fabric = Arc::new(SlabFabric::new(
            cfg,
            Arc::clone(&transport) as Arc<dyn ShardTransport>,
        )?);

        baseline_ptr = fabric.put(&baseline)?;
        fabric.seal_active_slab()?;
        assert_eq!(fabric.directory.snapshot_all_stripes().len(), 1);

        let wal = fabric.wal.as_ref().expect("MetaWal attached");

        // 1. Real normal write path fails WAL append: stripe must NOT enter live directory or CAS.
        let normal_refs: Vec<(&[u8], _)> = normal_chunks
            .iter()
            .map(|c| (c.as_slice(), GearTable::DEFAULT.sketch(c)))
            .collect();
        let err =
            with_before_wal_commit_hook(exhaust_wal_before_publish(&fabric, baseline_ptr), || {
                fabric.put_batch(&normal_refs)
            })
            .expect_err("normal write must fail on full MetaWal");
        assert_eq!(err.kind(), ErrorKind::ResourceExhausted);
        let live_after_normal = fabric.directory.snapshot_all_stripes();
        assert_eq!(live_after_normal.len(), 1);
        assert_eq!(live_after_normal[0].header.slab_id, baseline_ptr.slab_id);
        for &cid in &normal_cids {
            assert_eq!(fabric.cas.refcount_of(cid), None);
        }

        // 2. Real remapped write path (active slab retired before commit) fails WAL append:
        // remapped stripe must NOT enter live directory or CAS.
        let active_slab = fabric.packer.lock().active_slab_id();
        fabric.retired_slabs.write().insert(active_slab);
        let remapped_refs: Vec<(&[u8], _)> = remapped_chunks
            .iter()
            .map(|c| (c.as_slice(), GearTable::DEFAULT.sketch(c)))
            .collect();
        let err =
            with_before_wal_commit_hook(exhaust_wal_before_publish(&fabric, baseline_ptr), || {
                fabric.put_batch(&remapped_refs)
            })
            .expect_err("remapped write must fail on full MetaWal");
        assert_eq!(err.kind(), ErrorKind::ResourceExhausted);
        let live_after_remap = fabric.directory.snapshot_all_stripes();
        assert_eq!(live_after_remap.len(), 1);
        assert_eq!(live_after_remap[0].header.slab_id, baseline_ptr.slab_id);
        for &cid in &remapped_cids {
            assert_eq!(fabric.cas.refcount_of(cid), None);
        }

        // 3. Checkpoint after definite WAL append failures must persist ONLY the baseline stripe.
        wal.force_checkpoint(
            &fabric.directory,
            &fabric.cas,
            &fabric.pending_deletes,
            None,
        )?;
    }

    // 4. Reopen from disk and verify failed stripes are absent from BOTH directory and CAS.
    let transport2 = Arc::new(BlockTransport::new());
    let ring2 = transport2.open_or_format_disk(replica, &img, 32 << 20, "disk-0")?;
    let mut cfg2 = SlabConfig::new(vec![target]);
    cfg2.meta_ring = Some(ring2);
    cfg2.cache_budget_bytes = 0;
    let reopened = SlabFabric::new(cfg2, Arc::clone(&transport2) as Arc<dyn ShardTransport>)?;

    let reopened_stripes = reopened.directory.snapshot_all_stripes();
    assert_eq!(
        reopened_stripes.len(),
        1,
        "failed normal/remapped stripes must be absent from reopened directory"
    );
    assert_eq!(reopened_stripes[0].header.slab_id, baseline_ptr.slab_id);
    assert_eq!(reopened.cas.refcount_of(baseline_cid), Some(1));
    assert_eq!(reopened.get(&baseline_ptr)?.as_ref(), baseline.as_slice());
    for &cid in normal_cids.iter().chain(remapped_cids.iter()) {
        assert_eq!(
            reopened.cas.refcount_of(cid),
            None,
            "failed normal/remapped extent must be absent from reopened CAS index"
        );
    }
    Ok(())
}

#[test]
fn real_write_path_wal_append_failure_hides_degraded_stripe_across_checkpoint_and_reopen()
-> Result<()> {
    let dir = TempDir::new()?;
    let img1 = dir.path().join("pub-degraded-1.img");
    let img2 = dir.path().join("pub-degraded-2.img");
    let t1 = make_target(1, "node-1", "zone-a", "rack-1");
    let t2 = make_target(2, "node-2", "zone-b", "rack-2");

    let baseline = vec![0x55u8; 4096];
    let baseline_cid = ContentId::from_bytes(&baseline);
    let degraded_chunks = make_distinct_chunks(0xC3, 512, 256);
    let degraded_cids: Vec<ContentId> = degraded_chunks
        .iter()
        .map(|c| ContentId::from_bytes(c))
        .collect();

    let baseline_ptr;
    {
        let block = Arc::new(BlockTransport::new());
        let ring = block.open_or_format_disk(t1.replica, &img1, 32 << 20, "disk-1")?;
        let _ring2 = block.open_or_format_disk(t2.replica, &img2, 32 << 20, "disk-2")?;
        let fault = Arc::new(FailReplicaAppendTransport {
            inner: Arc::clone(&block),
            fail_replica: t1.replica,
            enabled: AtomicBool::new(false),
            appended_stripes: AtomicUsize::new(0),
        });

        let mut cfg = SlabConfig::new(vec![t1.clone(), t2.clone()]);
        cfg.fault_tolerance = 0;
        cfg.primary_hint = Some(t1.replica);
        cfg.meta_ring = Some(ring);
        cfg.cache_budget_bytes = 0;
        let fabric = Arc::new(SlabFabric::new(
            cfg,
            Arc::clone(&fault) as Arc<dyn ShardTransport>,
        )?);

        baseline_ptr = fabric.put(&baseline)?;
        fabric.seal_active_slab()?;
        assert_eq!(fabric.directory.snapshot_all_stripes().len(), 1);

        let wal = fabric.wal.as_ref().expect("MetaWal attached");

        // Ensure the active slab places its shard on `t1` (or fail whichever replica it selects)
        // so `commit_packed_stripes_batch` deterministically takes `degrade_write_failure` and
        // writes a degraded replacement stripe onto the healthy replica before hitting MetaWal.
        let active_slab = fabric.packer.lock().active_slab_id();
        let active_plan = fabric.ensure_plan_for_slab(active_slab)?;
        assert_eq!(active_plan.targets[0].replica, t1.replica);
        fault.enabled.store(true, Ordering::Release);
        let degraded_refs: Vec<(&[u8], _)> = degraded_chunks
            .iter()
            .map(|c| (c.as_slice(), GearTable::DEFAULT.sketch(c)))
            .collect();
        let err =
            with_before_wal_commit_hook(exhaust_wal_before_publish(&fabric, baseline_ptr), || {
                fabric.put_batch(&degraded_refs)
            })
            .expect_err("degraded write must fail on full MetaWal");
        assert_eq!(err.kind(), ErrorKind::ResourceExhausted);
        assert!(
            fabric.unhealthy_replicas.read().contains(&t1.replica),
            "test must exercise the real degrade_write_failure path"
        );

        let live_stripes = fabric.directory.snapshot_all_stripes();
        assert_eq!(live_stripes.len(), 1);
        assert_eq!(live_stripes[0].header.slab_id, baseline_ptr.slab_id);
        for &cid in &degraded_cids {
            assert_eq!(fabric.cas.refcount_of(cid), None);
        }

        wal.force_checkpoint(
            &fabric.directory,
            &fabric.cas,
            &fabric.pending_deletes,
            None,
        )?;
    }

    // Reopen from disk: degraded failed stripe must be absent from BOTH directory and CAS.
    let block2 = Arc::new(BlockTransport::new());
    let ring = block2.open_or_format_disk(t1.replica, &img1, 32 << 20, "disk-1")?;
    let _ring2 = block2.open_or_format_disk(t2.replica, &img2, 32 << 20, "disk-2")?;
    let mut cfg2 = SlabConfig::new(vec![t1, t2]);
    cfg2.meta_ring = Some(ring);
    cfg2.cache_budget_bytes = 0;
    let reopened = SlabFabric::new(cfg2, Arc::clone(&block2) as Arc<dyn ShardTransport>)?;

    let reopened_stripes = reopened.directory.snapshot_all_stripes();
    assert_eq!(
        reopened_stripes.len(),
        1,
        "failed degraded stripe must be absent from reopened directory"
    );
    assert_eq!(reopened_stripes[0].header.slab_id, baseline_ptr.slab_id);
    assert_eq!(reopened.cas.refcount_of(baseline_cid), Some(1));
    assert_eq!(reopened.get(&baseline_ptr)?.as_ref(), baseline.as_slice());
    for &cid in &degraded_cids {
        assert_eq!(
            reopened.cas.refcount_of(cid),
            None,
            "failed degraded extent must be absent from reopened CAS index"
        );
    }
    Ok(())
}

fn make_incompressible_chunk(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed ^ 0x9E37_79B9_7F4A_7C15;
    let mut out = vec![0u8; len];
    for chunk in out.chunks_mut(8) {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let bytes = state.to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
    out
}

#[test]
fn lost_delta_base_between_batch_windows_reencodes_without_orphaned_stripes_across_reopen()
-> Result<()> {
    let dir = TempDir::new()?;
    let img = dir.path().join("lost-delta-base-windows.img");
    let target = make_target(9, "node-9", "zone-a", "rack-1");
    let replica = target.replica;

    // Build a 64 KiB semi-compressible base chunk so it commits as Codec::Zstd and enters
    // DeltaIndex, plus a near-identical variant that Window 1 delta-encodes against it.
    let mut base = vec![0u8; 64 * 1024];
    let mut pattern_state = 0xD1B5_4A32_D192_ED03u64;
    for block in base.chunks_mut(256) {
        pattern_state = pattern_state
            .wrapping_mul(2_862_933_555_777_941_757)
            .wrapping_add(1);
        let pat = pattern_state.to_le_bytes();
        for (i, b) in block.iter_mut().enumerate() {
            *b = pat[i % 4];
        }
    }
    let mut delta_like = base.clone();
    for b in &mut delta_like[32 * 1024..32 * 1024 + 32] {
        *b ^= 0x5A;
    }

    // 18 x 64 KiB = 1.125 MiB > SLAB_STREAM_WINDOW_BYTES (1 MiB) -> forces >= 2 encoding windows
    // and packs stripes during Window 1 before Window 2 begins.
    let mut batch_chunks: Vec<Vec<u8>> = Vec::with_capacity(18);
    batch_chunks.push(delta_like);
    for i in 0..17u64 {
        batch_chunks.push(make_incompressible_chunk(0xB000 + i, 64 * 1024));
    }

    let base_ptr;
    let batch_ptrs;
    let committed_stripes;
    {
        let block = Arc::new(BlockTransport::new());
        let ring = block.open_or_format_disk(replica, &img, 32 << 20, "disk-9")?;
        let transport = Arc::new(FailReplicaAppendTransport {
            inner: Arc::clone(&block),
            fail_replica: ReplicaId([0xFF; 16]),
            enabled: AtomicBool::new(false),
            appended_stripes: AtomicUsize::new(0),
        });
        let mut cfg = SlabConfig::new(vec![target.clone()]);
        cfg.meta_ring = Some(ring);
        cfg.cache_budget_bytes = 0;
        let fabric = Arc::new(SlabFabric::new(
            cfg,
            Arc::clone(&transport) as Arc<dyn ShardTransport>,
        )?);

        base_ptr = fabric.put(&base)?;
        assert_eq!(
            base_ptr.codec,
            Codec::Zstd,
            "base must commit as Codec::Zstd"
        );
        assert_eq!(fabric.cas.refcount_of(base_ptr.content_id), Some(1));

        let batch_refs: Vec<(&[u8], _)> = batch_chunks
            .iter()
            .map(|c| (c.as_slice(), GearTable::DEFAULT.sketch(c)))
            .collect();

        let release_count = Arc::new(AtomicUsize::new(0));
        let release_count_hook = Arc::clone(&release_count);
        let fabric_hook = Arc::clone(&fabric);
        batch_ptrs = with_between_windows_hook(
            move |allow_delta, window_idx, delta_bases| {
                if allow_delta && window_idx == 0 {
                    assert!(
                        delta_bases.contains(&base_ptr.content_id),
                        "Window 1 must stage a delta referencing base before releasing it"
                    );
                    fabric_hook
                        .release(&base_ptr)
                        .expect("concurrent base release between windows must succeed");
                    assert_eq!(fabric_hook.cas.refcount_of(base_ptr.content_id), None);
                    release_count_hook.fetch_add(1, Ordering::AcqRel);
                }
            },
            || fabric.put_batch(&batch_refs),
        )?;

        assert_eq!(release_count.load(Ordering::Acquire), 1);
        assert_eq!(batch_ptrs.len(), batch_chunks.len());
        committed_stripes = fabric.directory.snapshot_all_stripes().len();
        assert_eq!(
            transport.appended_stripes.load(Ordering::Acquire),
            committed_stripes,
            "re-encoding before write must leave zero orphaned stripes outside MetaWal"
        );
        assert_eq!(fabric.cas.refcount_of(base_ptr.content_id), None);
        for (ptr, raw) in batch_ptrs.iter().zip(batch_chunks.iter()) {
            assert_eq!(ptr.delta_base, None);
            assert_eq!(fabric.get(ptr)?.as_ref(), raw.as_slice());
        }
    }

    // Reopen from disk and verify exact data, refcounts, and full reference cleanup.
    {
        let block2 = Arc::new(BlockTransport::new());
        let ring = block2.open_or_format_disk(replica, &img, 32 << 20, "disk-9")?;
        let mut cfg2 = SlabConfig::new(vec![target.clone()]);
        cfg2.meta_ring = Some(ring);
        cfg2.cache_budget_bytes = 0;
        let reopened = SlabFabric::new(cfg2, Arc::clone(&block2) as Arc<dyn ShardTransport>)?;

        assert_eq!(
            reopened.directory.snapshot_all_stripes().len(),
            committed_stripes
        );
        assert_eq!(reopened.cas.refcount_of(base_ptr.content_id), None);
        for (ptr, raw) in batch_ptrs.iter().zip(batch_chunks.iter()) {
            assert_eq!(reopened.get(ptr)?.as_ref(), raw.as_slice());
            assert_eq!(reopened.cas.refcount_of(ptr.content_id), Some(1));
        }

        reopened.release_batch(&batch_ptrs)?;
        assert_eq!(reopened.cas.live_bytes(), 0);
        assert_eq!(reopened.cas.refcount_of(base_ptr.content_id), None);
        for ptr in &batch_ptrs {
            assert_eq!(reopened.cas.refcount_of(ptr.content_id), None);
            assert_eq!(reopened.cas.slab_live_extents(ptr.slab_id), Some(0));
        }
    }

    // Second reopen confirms zero live bytes and zero dangling references persist after cleanup.
    let block3 = Arc::new(BlockTransport::new());
    let ring = block3.open_or_format_disk(replica, &img, 32 << 20, "disk-9")?;
    let mut cfg3 = SlabConfig::new(vec![target]);
    cfg3.meta_ring = Some(ring);
    cfg3.cache_budget_bytes = 0;
    let reopened2 = SlabFabric::new(cfg3, Arc::clone(&block3) as Arc<dyn ShardTransport>)?;
    assert_eq!(reopened2.cas.live_bytes(), 0);
    assert_eq!(reopened2.cas.refcount_of(base_ptr.content_id), None);
    for ptr in &batch_ptrs {
        assert_eq!(reopened2.cas.refcount_of(ptr.content_id), None);
    }
    Ok(())
}
