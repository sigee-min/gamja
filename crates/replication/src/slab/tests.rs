use super::*;
use crate::{slab::cas::CasState, test_support::pattern_bytes};
use contracts::{
    replication::ReplicaId,
    slab::{Codec, ContentId, SlabId, SlabPort},
};
use model::{
    Error, Result,
    binary::{assert_codec_contract, assert_rejects_legacy_json},
};
use parking_lot::Mutex;
use placement::replication::ReplicaTarget;
use std::{
    collections::{BTreeMap, HashSet},
    io::Cursor,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use tempfile::TempDir;
use volume::{
    Limits,
    block_container::{MIN_CONTAINER_CAPACITY, RingWal},
};

pub(super) enum AppendEffect {
    Forward,
    FailBefore(Error),
    FailAfterPersist(Error),
}

pub(super) fn decode_stripe_index(stripe_header: &[u8]) -> u32 {
    SlabShardStripeFrame::decode(stripe_header)
        .expect("valid stripe frame")
        .header
        .stripe_index
}

type AppendHook = Arc<dyn Fn(ReplicaId, SlabId, u8, &[u8]) -> AppendEffect + Send + Sync>;
type AfterAppendHook = Arc<dyn Fn(ReplicaId, SlabId, u8, &[u8]) + Send + Sync>;
type AfterAppendOnceHook = Box<dyn FnOnce(ReplicaId, SlabId, u8, &[u8]) + Send>;
type ReadHook = Arc<dyn Fn(ReplicaId, SlabId, u8) -> Result<()> + Send + Sync>;
type DeleteHook = Arc<dyn Fn(ReplicaId, SlabId, u8) -> Result<()> + Send + Sync>;
type HealthHook = Arc<dyn Fn(ReplicaId) -> bool + Send + Sync>;

#[derive(Default)]
struct FaultHooks {
    on_append: Option<AppendHook>,
    after_append: Option<AfterAppendHook>,
    after_append_once: Option<AfterAppendOnceHook>,
    on_read: Option<ReadHook>,
    on_delete: Option<DeleteHook>,
    is_healthy: Option<HealthHook>,
    local_only: Option<ReplicaId>,
}

/// Narrow test-only forwarding [`ShardTransport`] over a real [`BlockTransport`] for faults,
/// counters and barriers. Inherits default sequential `append_batch` so per-stripe scripted
/// effects apply uniformly to both single- and multi-stripe writes.
pub(super) struct FaultTransport {
    inner: Arc<BlockTransport>,
    hooks: Mutex<FaultHooks>,
    appended_stripes: AtomicUsize,
    delete_calls: AtomicUsize,
    shard_reads: Mutex<BTreeMap<u8, usize>>,
}

impl FaultTransport {
    pub(super) fn new(inner: Arc<BlockTransport>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            hooks: Mutex::new(FaultHooks::default()),
            appended_stripes: AtomicUsize::new(0),
            delete_calls: AtomicUsize::new(0),
            shard_reads: Mutex::new(BTreeMap::new()),
        })
    }

    pub(super) fn as_transport(self: &Arc<Self>) -> Arc<dyn ShardTransport> {
        Arc::clone(self) as Arc<dyn ShardTransport>
    }

    pub(super) fn on_append(
        &self,
        f: impl Fn(ReplicaId, SlabId, u8, &[u8]) -> AppendEffect + Send + Sync + 'static,
    ) {
        self.hooks.lock().on_append = Some(Arc::new(f));
    }

    pub(super) fn clear_on_append(&self) {
        self.hooks.lock().on_append = None;
    }

    pub(super) fn after_append(
        &self,
        f: impl Fn(ReplicaId, SlabId, u8, &[u8]) + Send + Sync + 'static,
    ) {
        self.hooks.lock().after_append = Some(Arc::new(f));
    }

    pub(super) fn after_append_once(
        &self,
        f: impl FnOnce(ReplicaId, SlabId, u8, &[u8]) + Send + 'static,
    ) {
        self.hooks.lock().after_append_once = Some(Box::new(f));
    }

    pub(super) fn on_read(
        &self,
        f: impl Fn(ReplicaId, SlabId, u8) -> Result<()> + Send + Sync + 'static,
    ) {
        self.hooks.lock().on_read = Some(Arc::new(f));
    }

    pub(super) fn on_delete(
        &self,
        f: impl Fn(ReplicaId, SlabId, u8) -> Result<()> + Send + Sync + 'static,
    ) {
        self.hooks.lock().on_delete = Some(Arc::new(f));
    }

    pub(super) fn set_healthy(&self, f: impl Fn(ReplicaId) -> bool + Send + Sync + 'static) {
        self.hooks.lock().is_healthy = Some(Arc::new(f));
    }

    pub(super) fn set_local_only(&self, replica: Option<ReplicaId>) {
        self.hooks.lock().local_only = replica;
    }

    pub(super) fn appended_stripes(&self) -> usize {
        self.appended_stripes.load(Ordering::Acquire)
    }

    pub(super) fn delete_calls(&self) -> usize {
        self.delete_calls.load(Ordering::Acquire)
    }

    pub(super) fn total_reads(&self) -> usize {
        self.shard_reads.lock().values().sum()
    }

    pub(super) fn shard_reads(&self, shard_index: u8) -> usize {
        self.shard_reads
            .lock()
            .get(&shard_index)
            .copied()
            .unwrap_or(0)
    }

    pub(super) fn reset_reads(&self) {
        self.shard_reads.lock().clear();
    }
}

impl ShardTransport for FaultTransport {
    fn append_stripe(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        segment_header: &[u8],
        stripe_header: &[u8],
        data: &[u8],
    ) -> Result<u64> {
        let (on_append, after_append) = {
            let h = self.hooks.lock();
            (h.on_append.clone(), h.after_append.clone())
        };
        let effect = on_append.map_or(AppendEffect::Forward, |f| {
            f(replica, slab_id, shard_index, stripe_header)
        });
        match effect {
            AppendEffect::FailBefore(err) => Err(err),
            AppendEffect::Forward | AppendEffect::FailAfterPersist(_) => {
                let off = self.inner.append_stripe(
                    replica,
                    slab_id,
                    shard_index,
                    segment_header,
                    stripe_header,
                    data,
                )?;
                self.appended_stripes.fetch_add(1, Ordering::AcqRel);
                if let Some(cb) = after_append {
                    cb(replica, slab_id, shard_index, stripe_header);
                }
                let once = self.hooks.lock().after_append_once.take();
                if let Some(cb) = once {
                    cb(replica, slab_id, shard_index, stripe_header);
                }
                match effect {
                    AppendEffect::FailAfterPersist(err) => Err(err),
                    _ => Ok(off),
                }
            }
        }
    }

    fn read_range(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>> {
        let on_read = self.hooks.lock().on_read.clone();
        if let Some(cb) = on_read {
            cb(replica, slab_id, shard_index)?;
        }
        *self.shard_reads.lock().entry(shard_index).or_insert(0) += 1;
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
        self.delete_calls.fetch_add(1, Ordering::AcqRel);
        let on_delete = self.hooks.lock().on_delete.clone();
        if let Some(cb) = on_delete {
            cb(replica, slab_id, shard_index)?;
        }
        self.inner.delete_shard(replica, slab_id, shard_index)
    }

    fn describe_slab(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
    ) -> Result<Option<SlabDescribePayload>> {
        self.inner.describe_slab(replica, slab_id)
    }

    fn is_healthy(&self, replica: ReplicaId) -> bool {
        let hook = self.hooks.lock().is_healthy.clone();
        hook.is_none_or(|f| f(replica)) && self.inner.is_healthy(replica)
    }

    fn list_local_shards(&self) -> Result<Vec<LocalSlabShard>> {
        let local_only = self.hooks.lock().local_only;
        let mut shards = self.inner.list_local_shards()?;
        if let Some(local) = local_only {
            shards.retain(|s| s.replica == local);
        }
        Ok(shards)
    }

    fn read_local_segment_header(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
    ) -> Result<SegmentHeader> {
        self.inner
            .read_local_segment_header(replica, slab_id, shard_index)
    }
}

pub(super) fn make_target_in(
    id: u8,
    zone: &str,
    rack: &str,
    primary_affinity: u8,
) -> ReplicaTarget {
    let mut rep = [0u8; 16];
    rep[15] = id;
    ReplicaTarget {
        replica: ReplicaId(rep),
        pool: format!("{:032x}", u128::from(id)),
        node: format!("node-{id:02}"),
        zone: Some(zone.into()),
        rack: Some(rack.into()),
        backing_devices: vec![format!("nvme-{id:02}")],
        capacity_bytes: 64 << 20,
        unavailable_bytes: 0,
        weight: 1,
        media_class: placement::MediaClass::Nvme,
        tier_role: placement::TierRole::Hot,
        labels: Default::default(),
        primary_affinity,
        draining: false,
        unhealthy: false,
    }
}

pub(super) fn single_target(id: u8) -> ReplicaTarget {
    make_target_in(id, "zone-a", "rack-1", 100)
}

pub(super) fn zone_targets(count: u8, zone: &str) -> Vec<ReplicaTarget> {
    (1..=count)
        .map(|i| make_target_in(i, zone, &format!("rack-{i}"), 100 - i))
        .collect()
}

fn make_target(idx: u8, primary_affinity: u8, unhealthy: bool) -> ReplicaTarget {
    let mut t = make_target_in(
        idx,
        &format!("zone-{}", idx % 3),
        &format!("rack-{}", idx % 4),
        primary_affinity,
    );
    t.unhealthy = unhealthy;
    t
}

pub(super) fn semi_compressible_pair(seed: u64, len: usize) -> (Vec<u8>, Vec<u8>) {
    let mut base = vec![0u8; len];
    let mut state = seed;
    for block in base.chunks_mut(256) {
        state = state
            .wrapping_mul(2_862_933_555_777_941_757)
            .wrapping_add(1);
        let pat = state.to_le_bytes();
        for (i, b) in block.iter_mut().enumerate() {
            *b = pat[i % 4];
        }
    }
    let mut delta = base.clone();
    for b in &mut delta[32 * 1024..32 * 1024 + 32] {
        *b ^= 0x5A;
    }
    (base, delta)
}

fn structured_payload(len: usize, tag: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut seq = 0u64;
    while out.len() < len {
        out.extend_from_slice(b"GAMJA-SLAB-RECORD-");
        out.extend_from_slice(tag);
        out.extend_from_slice(&seq.to_le_bytes());
        out.extend_from_slice(b"-PAYLOAD-PADDING-0123456789ABCDEF;");
        seq += 1;
    }
    out.truncate(len);
    out
}

pub(super) fn open_block_cluster(
    dir: &Path,
    targets: &[ReplicaTarget],
) -> Result<(Arc<BlockTransport>, Arc<RingWal>)> {
    open_block_cluster_sized(dir, targets, MIN_CONTAINER_CAPACITY)
}

pub(super) fn open_block_cluster_sized(
    dir: &Path,
    targets: &[ReplicaTarget],
    capacity_bytes: u64,
) -> Result<(Arc<BlockTransport>, Arc<RingWal>)> {
    let transport = Arc::new(BlockTransport::new());
    let mut ring = None;
    for (idx, t) in targets.iter().enumerate() {
        let r = transport.open_or_format_disk(
            t.replica,
            dir.join(format!("disk-{:02}.img", idx + 1)),
            capacity_bytes,
            format!("disk-{:02}", idx + 1),
        )?;
        if idx == 0 {
            ring = Some(r);
        }
    }
    let ring = ring.ok_or_else(|| Error::InvalidArgument("at least one target required".into()))?;
    Ok((transport, ring))
}

pub(super) fn reopen_single_fabric(
    dir: &Path,
    target: &ReplicaTarget,
) -> Result<(SlabFabric, Arc<BlockTransport>)> {
    let (block, ring) = open_block_cluster(dir, std::slice::from_ref(target))?;
    let mut cfg = SlabConfig::new(vec![target.clone()]);
    cfg.meta_ring = Some(ring);
    cfg.cache_budget_bytes = 0;
    let fabric = SlabFabric::new(cfg, Arc::clone(&block) as Arc<dyn ShardTransport>)?;
    Ok((fabric, block))
}

fn open_test_fabric(
    dir: &TempDir,
    targets: Vec<ReplicaTarget>,
    cache_bytes: usize,
    with_volume: bool,
) -> Result<(SlabFabric, Arc<BlockTransport>)> {
    let (transport, ring) = open_block_cluster(dir.path(), &targets)?;
    let mut cfg = SlabConfig::new(targets);
    cfg.cache_budget_bytes = cache_bytes;
    cfg.meta_ring = Some(ring);
    if with_volume {
        let store = crate::test_support::create_store(
            dir.path(),
            "vol.img",
            16 << 20,
            Limits::for_memory_budget(8 << 20)?,
        )?;
        cfg.volume_store = Some(store);
    }
    let fabric = SlabFabric::new(cfg, Arc::clone(&transport) as Arc<dyn ShardTransport>)?;
    Ok((fabric, transport))
}

#[test]
fn slab_segment_and_stripe_headers_satisfy_codec_contract() {
    let location = contracts::slab::SlabLoc {
        slab_id: SlabId(42),
        primary_node: "node-1".into(),
        primary_replica: [1; 16],
        shards: (0..3)
            .map(|idx| contracts::slab::ShardLoc {
                index: idx,
                replica: [idx + 1; 16],
                node: format!("node-{}", idx + 1),
            })
            .collect(),
    };
    let seg = SegmentHeader {
        version: SegmentHeader::VERSION,
        slab_id: SlabId(42),
        shard_index: 2,
        profile: ErasureProfile::RS_2_1,
        epoch: 7,
        created_at_ms: 1_700_000_000_000,
        location: location.clone(),
    };
    assert_codec_contract(&seg, SegmentHeader::encode, SegmentHeader::decode);
    assert_rejects_legacy_json(SegmentHeader::decode);

    let stripe = StripeHeader {
        version: StripeHeader::VERSION,
        slab_id: SlabId(42),
        stripe_index: 3,
        logical_offset: 65_536 * 3,
        payload_bytes: 54_321,
        padded_stripe_bytes: 65_536,
        shard_bytes: 32_768,
        profile: ErasureProfile::RS_2_1,
    };
    assert_codec_contract(&stripe, StripeHeader::encode, StripeHeader::decode);
    assert_rejects_legacy_json(StripeHeader::decode);

    let frame = SlabShardStripeFrame {
        header: stripe,
        shard_digests: vec![[7u8; 32]; 3],
    };
    assert_codec_contract(
        &frame,
        SlabShardStripeFrame::encode,
        SlabShardStripeFrame::decode,
    );
    let describe = SlabDescribePayload {
        location,
        stripes: vec![SlabShardStripeLocation {
            shard_index: 1,
            disk_offset: 4096,
            frame,
        }],
    };
    assert_codec_contract(
        &describe,
        SlabDescribePayload::encode,
        SlabDescribePayload::decode,
    );
}

#[test]
fn fastcdc_shift_resistant_dedup_and_zero_extent_work() -> Result<()> {
    let dir = TempDir::new()?;
    let targets = vec![
        make_target(1, 100, false),
        make_target(2, 50, false),
        make_target(3, 50, false),
    ];
    let (fabric, _) = open_test_fabric(&dir, targets, 4 << 20, false)?;

    // 1. All-zero chunk -> ZERO_EXTENT (0 stored bytes).
    let zeros = vec![0u8; 64 * 1024];
    let zptr = fabric.put(&zeros)?;
    assert_eq!(zptr.codec, Codec::Zero);
    assert_eq!(zptr.stored_len, 0);
    assert_eq!(zptr.slab_id, SlabId::ZERO);
    assert_eq!(fabric.get(&zptr)?.as_ref(), zeros.as_slice());

    // 2. FastCDC shift-resistant dedup: insert 4 KiB prefix -> tail chunks hit CAS dedup!
    let base = pattern_bytes(512 * 1024, 0xCAFE_BABE);
    let base_ptrs = fabric.put_stream(&mut Cursor::new(&base))?;
    assert!(base_ptrs.len() >= 4);

    let mut shifted = vec![0x7Eu8; 4096];
    shifted.extend_from_slice(&base);
    let dedup_before = fabric.stats().cas_dedup_hits;
    let shifted_ptrs = fabric.put_stream(&mut Cursor::new(&shifted))?;
    let dedup_after = fabric.stats().cas_dedup_hits;

    assert!(
        dedup_after > dedup_before,
        "expected shift-resistant FastCDC tail chunks to hit CAS dedup"
    );
    let reassembled = fabric.get_batch(&shifted_ptrs)?;
    let mut flat = Vec::with_capacity(shifted.len());
    for part in reassembled {
        flat.extend_from_slice(&part);
    }
    assert_eq!(flat, shifted);
    Ok(())
}

#[test]
fn depth_1_super_feature_zstd_delta_and_no_depth_2_chaining() -> Result<()> {
    let dir = TempDir::new()?;
    let targets = vec![make_target(1, 100, false)];
    let (fabric, _) = open_test_fabric(&dir, targets, 4 << 20, false)?;

    // Create a base chunk with rich dictionary content (pseudo-random + >=5% compressible prefix
    // so standalone Zstd encodes as `SlabCodec::Zstd` ~57 KiB while delta vs base compresses >50x smaller).
    let mut base = pattern_bytes(64 * 1024, 0xDEAD_BEEF_1234);
    for (i, b) in base[..8192].iter_mut().enumerate() {
        *b = (i & 0x0F) as u8;
    }
    let base_ptr = fabric.put(&base)?;
    assert_eq!(base_ptr.codec, Codec::Zstd);

    // Mutate only 256 bytes in the middle -> same Super-Features hit ClockCache!
    let mut child1 = base.clone();
    for b in &mut child1[32_000..32_256] {
        *b ^= 0x3C;
    }
    let child1_ptr = fabric.put(&child1)?;
    assert_eq!(
        child1_ptr.codec,
        Codec::Delta,
        "expected Depth-1 Super-Feature Zstd dictionary delta"
    );
    let delta_base = child1_ptr.delta_base.expect("delta_base must be set");
    assert_eq!(delta_base.content_id, base_ptr.content_id);
    assert!(child1_ptr.as_base().is_none());
    assert_eq!(fabric.get(&child1_ptr)?.as_ref(), child1.as_slice());

    // Mutate another small region -> even if delta applies, base MUST remain Depth-0 (never Depth-2!).
    let mut child2 = child1.clone();
    for b in &mut child2[10_000..10_128] {
        *b ^= 0x55;
    }
    let child2_ptr = fabric.put(&child2)?;
    if let Some(b2) = child2_ptr.delta_base {
        assert_ne!(b2.content_id, child1_ptr.content_id);
        assert_eq!(b2.content_id, base_ptr.content_id);
    }
    assert_eq!(fabric.get(&child2_ptr)?.as_ref(), child2.as_slice());
    let _ = &mut base;
    Ok(())
}

#[test]
fn epoch_pinned_live_to_draining_prevents_gc_dedup_resurrection() -> Result<()> {
    let dir = TempDir::new()?;
    let targets = vec![make_target(1, 100, false)];
    let (fabric, _) = open_test_fabric(&dir, targets, 4 << 20, false)?;

    let chunk = structured_payload(32 * 1024, b"epoch-race");
    let ptr1 = fabric.put(&chunk)?;
    let epoch_before = fabric.cas_index().epoch();

    // Simulate GC beginning to drain ptr1.slab_id.
    let _ = fabric.cas_index().begin_drain_slab(ptr1.slab_id);
    let (state, epoch_after, _) = fabric
        .cas_index()
        .inspect_entry(ptr1.content_id)
        .expect("draining entry remains visible as Draining");
    assert_eq!(state, CasState::Draining);
    assert!(epoch_after > epoch_before);

    // Concurrent dedup probe MUST NOT return the draining ExtentPtr!
    assert!(
        fabric.cas_index().pin(ptr1.content_id).is_none(),
        "Draining CAS entry must never satisfy dedup hits"
    );

    // Rotate active slab to a fresh slab and re-write identical payload -> must allocate new slab!
    let _ = fabric.seal_active_slab()?;
    let ptr2 = fabric.put(&chunk)?;
    assert_ne!(ptr2.slab_id, ptr1.slab_id);
    assert_eq!(fabric.get(&ptr2)?.as_ref(), chunk.as_slice());
    Ok(())
}

#[test]
fn adaptive_topology_primary_affinity_degraded_write_and_ec_repair() -> Result<()> {
    let dir = TempDir::new()?;
    // 3-node cluster with node-02 having highest primary_affinity.
    let t1 = make_target(1, 50, false);
    let t2 = make_target(2, 100, false);
    let t3 = make_target(3, 50, false);
    let primary_rep = t2.replica;
    let (fabric, transport) =
        open_test_fabric(&dir, vec![t1.clone(), t2.clone(), t3.clone()], 0, false)?;

    assert_eq!(fabric.current_profile()?, ErasureProfile::RS_2_1);

    // Write structured chunks -> RS(2, 1) with Shard 0 pinned to primary_rep (node-02).
    let data = structured_payload(80 * 1024, b"rs-2-1-test");
    let ptrs = fabric.put_aligned(&data, ALIGNED_FRAME_64K)?;
    let loc = fabric
        .locate(ptrs[0].slab_id)
        .expect("slab location recorded");
    assert_eq!(loc.primary_replica, primary_rep.0);
    assert_eq!(loc.primary_node, "node-02");

    // Corrupt systematic Shard 0 on disk at the start of the stripe payload (silent bit-rot!)
    // -> hedged RS(2,1) repair must recover!
    let rec = fabric
        .directory()
        .lookup_stripe(ptrs[0].slab_id, ptrs[0].byte_offset)?;
    let shard0_rep = ReplicaId(loc.shards[0].replica);
    let stripe_start = rec.shard_disk_offsets[0].unwrap();
    let mut buf = transport.read_range(shard0_rep, ptrs[0].slab_id, 0, stripe_start, 64)?;
    for b in &mut buf {
        *b ^= 0xFF;
    }
    transport.repair_range(shard0_rep, ptrs[0].slab_id, 0, stripe_start, &buf)?;

    let recovered = fabric.get_batch(&ptrs)?;
    let mut joined = Vec::new();
    for r in recovered {
        joined.extend_from_slice(&r);
    }
    assert_eq!(joined, data);
    assert!(fabric.stats().reads.hedged_ec_repairs >= 1);

    // Now mark node-03 unhealthy (2/3 nodes healthy during rolling restart):
    // Auto-degrades to RS(1, 1) (q = 2/2) for zero write downtime!
    let mut t3_down = t3;
    t3_down.unhealthy = true;
    fabric.update_targets(vec![t1, t2, t3_down], None)?;
    assert_eq!(fabric.current_profile()?, ErasureProfile::RS_1_1);
    let during_restart = structured_payload(16 * 1024, b"rolling-restart");
    let degraded_ptr = fabric.put(&during_restart)?;
    assert_eq!(
        fabric.get(&degraded_ptr)?.as_ref(),
        during_restart.as_slice()
    );

    // Delete BOTH shards of degraded_ptr (beyond parity tolerance) -> must fail closed with Error!
    let degraded_loc = fabric.locate(degraded_ptr.slab_id).unwrap();
    for s in &degraded_loc.shards {
        transport.delete_shard(ReplicaId(s.replica), degraded_ptr.slab_id, s.index)?;
    }
    assert!(fabric.get(&degraded_ptr).is_err());
    Ok(())
}

#[test]
fn lrc_12_2_2_and_rs_4_2_repair_with_straggler_quorum() -> Result<()> {
    // 6-node RS(4, 2) with f=1 (q=5) and 16-node LRC(12, 2, 2) with f=2 (q=14).
    let dir6 = TempDir::new()?;
    let targets6: Vec<ReplicaTarget> = (1..=6).map(|i| make_target(i, 100 - i, false)).collect();
    let (fabric6, transport6) = open_test_fabric(&dir6, targets6, 0, false)?;
    assert_eq!(fabric6.current_profile()?, ErasureProfile::RS_4_2);
    let payload6 = structured_payload(64 * 1024, b"rs-4-2");
    let ptr6 = fabric6.put(&payload6)?;
    let loc6 = fabric6.locate(ptr6.slab_id).unwrap();
    // Delete 2 shards (tolerates 2 shard losses!)
    transport6.delete_shard(ReplicaId(loc6.shards[0].replica), ptr6.slab_id, 0)?;
    transport6.delete_shard(ReplicaId(loc6.shards[1].replica), ptr6.slab_id, 1)?;
    assert_eq!(fabric6.get(&ptr6)?.as_ref(), payload6.as_slice());

    let dir16 = TempDir::new()?;
    let targets16: Vec<ReplicaTarget> = (1..=16).map(|i| make_target(i, 100 - i, false)).collect();
    let (fabric16, transport16) = open_test_fabric(&dir16, targets16, 0, false)?;
    assert_eq!(fabric16.current_profile()?, ErasureProfile::LRC_12_2_2);
    let payload16 = structured_payload(128 * 1024, b"lrc-12-2-2");
    let ptr16 = fabric16.put(&payload16)?;
    let loc16 = fabric16.locate(ptr16.slab_id).unwrap();
    // Delete 3 shards (LRC(12,2,2) tolerates up to r+1 = 3 losses across local/global groups)
    transport16.delete_shard(ReplicaId(loc16.shards[0].replica), ptr16.slab_id, 0)?;
    transport16.delete_shard(ReplicaId(loc16.shards[6].replica), ptr16.slab_id, 6)?;
    transport16.delete_shard(ReplicaId(loc16.shards[12].replica), ptr16.slab_id, 12)?;
    assert_eq!(fabric16.get(&ptr16)?.as_ref(), payload16.as_slice());
    assert!(fabric16.stats().reads.hedged_ec_repairs >= 1);

    // Straggler write quorum q = k + f (RS(4,2) with f=1 => q=5):
    // Inject a write failure on 1 non-primary shard; write MUST still succeed at 5/6 acks!
    let dir_strag = TempDir::new()?;
    let targets_s: Vec<ReplicaTarget> = (1..=6).map(|i| make_target(i, 100 - i, false)).collect();
    let (local_s, _) = open_block_cluster(dir_strag.path(), &targets_s)?;
    let fail_target = targets_s[3].replica;
    let strag_transport = FaultTransport::new(local_s);
    strag_transport.on_append(move |rep, _, _, _| {
        if rep == fail_target {
            AppendEffect::FailBefore(Error::OutcomeUnknown("simulated straggler node".into()))
        } else {
            AppendEffect::Forward
        }
    });
    let mut cfg_s = SlabConfig::new(targets_s);
    cfg_s.cache_budget_bytes = 0;
    let fabric_s = SlabFabric::new(cfg_s, strag_transport.as_transport())?;
    let strag_payload = structured_payload(64 * 1024, b"straggler-q-5-of-6");
    let strag_ptr = fabric_s.put(&strag_payload)?;
    assert_eq!(fabric_s.get(&strag_ptr)?.as_ref(), strag_payload.as_slice());
    Ok(())
}

#[test]
fn s3_fifo_bounded_memory_scan_resistance_and_compaction() -> Result<()> {
    let dir = TempDir::new()?;
    let targets = vec![make_target(1, 100, false)];
    // Small 192 KiB cache budget backed by volume::Store.
    let (fabric, transport) = open_test_fabric(&dir, targets, 192 * 1024, true)?;

    // Write 4 incompressible 64 KiB frames (no Zstd shrinkage -> 64 KiB each).
    let chunks: Vec<Vec<u8>> = (1..=4)
        .map(|i| pattern_bytes(64 * 1024, 1000 + i))
        .collect();
    let mut ptrs = Vec::new();
    for c in &chunks {
        let p = fabric.put(c)?;
        assert_eq!(p.codec, Codec::Raw);
        ptrs.push(p);
    }

    // Warm chunk 0 twice so S3-FIFO promotes it on eviction pressure, then scan chunks 1..=3.
    assert_eq!(fabric.get(&ptrs[0])?.as_ref(), chunks[0].as_slice());
    assert_eq!(fabric.get(&ptrs[0])?.as_ref(), chunks[0].as_slice());
    for i in 1..=3 {
        assert_eq!(fabric.get(&ptrs[i])?.as_ref(), chunks[i].as_slice());
    }
    assert!(fabric.read_cache().stats().used_bytes <= 192 * 1024);
    assert!(fabric.read_cache().stats().promotions >= 1);
    let hits_before = fabric.read_cache().stats().hits;
    assert_eq!(fabric.get(&ptrs[0])?.as_ref(), chunks[0].as_slice());
    assert_eq!(fabric.read_cache().stats().hits, hits_before + 1);

    // Compaction bypass read must NOT pollute S3-FIFO.
    let bypassed_before = fabric.read_cache().stats().bypassed;
    let _ = fabric.get_extent_bypass_cache(&ptrs[2])?;
    assert_eq!(fabric.read_cache().stats().bypassed, bypassed_before + 1);

    // Release 3 out of 4 chunks (< 50% live!) and compact eligible slabs.
    fabric.release_batch(&ptrs[0..3])?;
    let old_slab = ptrs[3].slab_id;
    let report = fabric.compact()?;
    assert_eq!(report.compacted_slabs, 1);
    assert_eq!(report.relocated_extents, 1);
    assert!(report.reclaimed_bytes > 0);

    // Old slab segment was deleted, while surviving chunk 3 was relocated and remains readable from disk!
    assert!(
        !transport
            .list_local_shards()?
            .iter()
            .any(|s| s.replica == make_target(1, 100, false).replica
                && s.slab_id == old_slab
                && s.shard_index == 0)
    );
    fabric.read_cache().clear();
    assert_eq!(fabric.get(&ptrs[3])?.as_ref(), chunks[3].as_slice());
    Ok(())
}

#[test]
fn blake3_verification_rejects_corrupt_extent_content_id() -> Result<()> {
    let dir = TempDir::new()?;
    let targets = vec![make_target(1, 100, false)];
    let (fabric, _) = open_test_fabric(&dir, targets, 0, false)?;

    let payload = b"integrity-check-payload".repeat(512);
    let mut ptr = fabric.put(&payload)?;
    // Tamper expected ContentId in ExtentPtr (single-replica cannot repair against fake ContentId)
    ptr.content_id = ContentId([0xAA; 32]);
    let err = fabric.get(&ptr).unwrap_err();
    assert!(matches!(err, Error::Corruption(_)));
    Ok(())
}

#[test]
fn max_slab_bytes_capacity_limit_fails_closed_and_reclaims_after_compaction() -> Result<()> {
    let dir = TempDir::new()?;
    let targets = vec![make_target(1, 100, false)];
    let (transport, ring) = open_block_cluster(dir.path(), &targets)?;
    let mut cfg = SlabConfig::new(targets);
    cfg.fault_tolerance = 0;
    cfg.cache_budget_bytes = 0;
    cfg.max_slab_bytes = Some(128 * 1024);
    cfg.meta_ring = Some(ring);
    let fabric = SlabFabric::new(cfg, transport)?;

    let incompressible = |len: usize, seed: u64| {
        let mut buf = vec![0u8; len];
        for (idx, chunk) in buf.as_chunks_mut::<8>().0.iter_mut().enumerate() {
            *chunk = model::splitmix64((idx as u64).wrapping_add(seed)).to_le_bytes();
        }
        buf
    };
    let p1 = incompressible(56 * 1024, 100);
    let p2 = incompressible(56 * 1024, 100_000);
    let e1 = fabric.put(&p1)?;
    let e2 = fabric.put(&p2)?;

    // Incompressible 64 KiB payload exceeds remaining ~16 KiB headroom and fails closed.
    let over = incompressible(64 * 1024, 999_000);
    let err = fabric.put(&over).unwrap_err();
    assert!(matches!(err, Error::ResourceExhausted(_)));

    // Existing extents stay intact; releasing both and compacting retired slabs reclaims headroom.
    assert_eq!(fabric.get(&e1)?.as_ref(), p1.as_slice());
    fabric.release(&e1)?;
    fabric.release(&e2)?;
    let _ = fabric.seal_active_slab()?;
    let report = fabric.compact()?;
    assert_eq!(report.compacted_slabs, 1);

    let e3 = fabric.put(&over)?;
    assert_eq!(fabric.get(&e3)?.as_ref(), over.as_slice());
    Ok(())
}

#[test]
fn batch_windows_preserve_capacity_order_and_atomic_publication() -> Result<()> {
    use model::cdc::{GearTable, Sketch};

    let dir = TempDir::new()?;
    let targets: Vec<_> = (1..=6).map(|i| make_target(i, 100 - i, false)).collect();
    let open = || -> Result<(SlabFabric, Arc<BlockTransport>)> {
        let (transport, ring) = open_block_cluster(dir.path(), &targets)?;
        let mut cfg = SlabConfig::new(targets.clone());
        cfg.cache_budget_bytes = 0;
        cfg.max_slab_bytes = Some(192 * 1024);
        cfg.meta_ring = Some(ring);
        let fabric = SlabFabric::new(cfg, transport.clone())?;
        Ok((fabric, transport))
    };
    let (fabric, transport) = open()?;
    assert_eq!(fabric.current_profile()?, ErasureProfile::RS_4_2);
    let hit_raw = b"existing batch hit";
    let hit = fabric.put(hit_raw)?;
    let total_before = fabric.cas_index().total_bytes();

    let chunk_len = 128 * 1024;
    let compressible: Vec<_> = (1..=9).map(|byte| vec![byte; chunk_len]).collect();
    let incompressible = [pattern_bytes(chunk_len, 100), pattern_bytes(chunk_len, 200)];
    let mut rejected = vec![
        (hit_raw.as_slice(), Sketch::ZERO),
        (&incompressible[0], Sketch::ZERO),
    ];
    rejected.extend(
        compressible[..7]
            .iter()
            .map(|raw| (raw.as_slice(), Sketch::ZERO)),
    );
    rejected.push((&incompressible[1], Sketch::ZERO));
    rejected.push((hit_raw, Sketch::ZERO));

    // The first 1 MiB window and the next window each fit independently, but their
    // combined encoded payload exceeds capacity. The first window must stay unpublished.
    assert!(matches!(
        fabric.put_batch(&rejected),
        Err(Error::ResourceExhausted(_))
    ));
    assert_eq!(fabric.cas_index().total_bytes(), total_before);
    assert_eq!(fabric.cas_index().slab_live_extents(hit.slab_id), Some(1));
    for &(raw, _) in &rejected[1..rejected.len() - 1] {
        assert_eq!(
            fabric.cas_index().inspect_entry(ContentId::from_bytes(raw)),
            None
        );
    }

    // Raw bytes exceed the storage quota, but their encoded payload fits. The batch
    // mixes a CAS hit, zero extent and an intra-batch duplicate across the window break.
    let zero = [0u8; 16];
    let mut accepted = vec![(hit_raw.as_slice(), Sketch::ZERO)];
    accepted.extend(
        compressible
            .iter()
            .map(|raw| (raw.as_slice(), GearTable::DEFAULT.sketch(raw))),
    );
    accepted.push((&zero, Sketch::ZERO));
    accepted.push(accepted[1]);
    let ptrs = fabric.put_batch(&accepted)?;
    assert_eq!(ptrs.len(), accepted.len());
    assert_eq!(ptrs[0], hit);
    assert_eq!(ptrs[1], ptrs[ptrs.len() - 1]);
    let first_stripe = fabric
        .directory()
        .lookup_stripe(ptrs[1].slab_id, ptrs[1].byte_offset)?;
    let last_miss = ptrs[ptrs.len() - 3];
    let last_stripe = fabric
        .directory()
        .lookup_stripe(last_miss.slab_id, last_miss.byte_offset)?;
    assert_eq!(
        first_stripe.header.stripe_index,
        last_stripe.header.stripe_index
    );
    assert_eq!(ptrs[ptrs.len() - 2].codec, Codec::Zero);
    assert_eq!(fabric.cas_index().slab_live_extents(hit.slab_id), Some(12));

    drop((fabric, transport));
    let (reopened, transport) = open()?;
    assert_eq!(
        reopened.cas_index().slab_live_extents(hit.slab_id),
        Some(12)
    );
    for raw in &incompressible {
        assert_eq!(
            reopened
                .cas_index()
                .inspect_entry(ContentId::from_bytes(raw)),
            None
        );
    }
    let primary = reopened.locate(ptrs[1].slab_id).unwrap().primary_replica;
    assert!(transport.fence_disk(ReplicaId(primary), "test primary unavailable"));
    for (ptr, &(raw, _)) in ptrs.iter().zip(&accepted) {
        assert_eq!(reopened.get(ptr)?.as_ref(), raw);
    }
    assert!(reopened.stats().reads.hedged_ec_repairs > 0);
    reopened.release_batch(&ptrs)?;
    reopened.release(&hit)?;
    assert_eq!(reopened.cas_index().live_bytes(), 0);
    for ptr in ptrs.iter().filter(|ptr| ptr.codec != Codec::Zero) {
        assert_eq!(reopened.cas_index().inspect_entry(ptr.content_id), None);
    }
    Ok(())
}

#[test]
fn intra_batch_duplicate_chunks_dedup_upfront_and_track_exact_refcounts() -> Result<()> {
    let dir = TempDir::new()?;
    let targets = vec![make_target(1, 100, false)];
    let (fabric, _) = open_test_fabric(&dir, targets, 0, false)?;

    let chunk_a = structured_payload(16 * 1024, b"batch-dup-A");
    let chunk_b = structured_payload(16 * 1024, b"batch-dup-B");
    let sk_a = model::cdc::GearTable::DEFAULT.sketch(&chunk_a);
    let sk_b = model::cdc::GearTable::DEFAULT.sketch(&chunk_b);

    let ptrs = fabric.put_batch(&[
        (chunk_a.as_slice(), sk_a),
        (chunk_b.as_slice(), sk_b),
        (chunk_a.as_slice(), sk_a),
        (chunk_a.as_slice(), sk_a),
    ])?;
    assert_eq!(ptrs.len(), 4);
    assert_eq!(ptrs[0], ptrs[2]);
    assert_eq!(ptrs[0], ptrs[3]);
    assert_ne!(ptrs[0], ptrs[1]);
    assert_eq!(
        fabric.cas_index().slab_live_extents(ptrs[0].slab_id),
        Some(4)
    );

    // Releasing 2 of the 3 references to chunk_a keeps it live and readable.
    fabric.release(&ptrs[2])?;
    fabric.release(&ptrs[3])?;
    assert_eq!(
        fabric.cas_index().slab_live_extents(ptrs[0].slab_id),
        Some(2)
    );
    assert_eq!(fabric.get(&ptrs[0])?.as_ref(), chunk_a.as_slice());

    // Releasing the final reference to chunk_a drops its live bytes, while chunk_b stays live.
    fabric.release(&ptrs[0])?;
    assert_eq!(
        fabric.cas_index().slab_live_extents(ptrs[0].slab_id),
        Some(1)
    );
    assert!(
        fabric
            .cas_index()
            .lookup_live_ptr(ptrs[0].content_id)
            .is_none()
    );
    assert_eq!(fabric.get(&ptrs[1])?.as_ref(), chunk_b.as_slice());
    Ok(())
}

#[test]
fn multi_chunk_compaction_preserves_all_live_chunks_and_exact_live_extents() -> Result<()> {
    let dir = TempDir::new()?;
    let targets = vec![make_target(1, 100, false)];
    let (fabric, _) = open_test_fabric(&dir, targets, 0, false)?;

    // Write 6 incompressible 16 KiB chunks in one slab, then release 4 (33% live < 50%).
    let payloads: Vec<Vec<u8>> = (1..=6).map(|i| pattern_bytes(16 * 1024, 700 + i)).collect();
    let batch: Vec<(&[u8], model::cdc::Sketch)> = payloads
        .iter()
        .map(|p| (p.as_slice(), model::cdc::GearTable::DEFAULT.sketch(p)))
        .collect();
    let ptrs = fabric.put_batch(&batch)?;
    let old_slab = ptrs[0].slab_id;
    assert!(ptrs.iter().all(|p| p.slab_id == old_slab));

    // Pin live chunk #4 twice (total 2 logical refs) and #5 once -> 3 live extents before drain.
    let dup4 = fabric.pin(&ptrs[4])?;
    assert_eq!(dup4, ptrs[4]);
    fabric.release_batch(&ptrs[0..4])?;
    assert_eq!(fabric.cas_index().slab_live_extents(old_slab), Some(3));

    // Verify commit_relocated decrements old_usage.live_extents accurately per chunk (never zeroes on 1st!).
    let report = fabric.compact()?;
    assert_eq!(report.compacted_slabs, 1);
    assert_eq!(report.relocated_extents, 2);

    // Both surviving chunks (#4 and #5) must remain readable and have exact refcounts in the new slab!
    assert_eq!(fabric.get(&ptrs[4])?.as_ref(), payloads[4].as_slice());
    assert_eq!(fabric.get(&ptrs[5])?.as_ref(), payloads[5].as_slice());
    let new_p4 = fabric
        .cas_index()
        .lookup_live_ptr(ptrs[4].content_id)
        .unwrap();
    let new_p5 = fabric
        .cas_index()
        .lookup_live_ptr(ptrs[5].content_id)
        .unwrap();
    assert_ne!(new_p4.slab_id, old_slab);
    assert_eq!(new_p4.slab_id, new_p5.slab_id);
    assert_eq!(
        fabric.cas_index().slab_live_extents(new_p4.slab_id),
        Some(3)
    );
    // Old retired slab was removed from CasIndex::slabs completely.
    assert_eq!(fabric.cas_index().slab_usage(old_slab), None);

    // Also verify commit_relocated unit decrement directly on a 2-chunk slab.
    let p_extra1 = fabric.put(&pattern_bytes(8192, 901))?;
    let p_extra2 = fabric.put(&pattern_bytes(8192, 902))?;
    let test_slab = p_extra1.slab_id;
    assert_eq!(p_extra2.slab_id, test_slab);
    assert_eq!(fabric.cas_index().slab_live_extents(test_slab), Some(2));
    let mut fake_new = p_extra1;
    fake_new.slab_id = SlabId(old_slab.0 + 999);
    fabric
        .cas_index()
        .register_slab_bytes(fake_new.slab_id, u64::from(fake_new.stored_len));
    fabric.cas_index().commit_relocated(&p_extra1, fake_new)?;
    // After relocating 1 of 2 chunks, old slab's live_extents MUST be 1 (NOT 0!).
    assert_eq!(fabric.cas_index().slab_live_extents(test_slab), Some(1));
    Ok(())
}

#[test]
fn replica_slab_id_namespacing_is_disjoint_across_nodes() -> Result<()> {
    let dir1 = TempDir::new()?;
    let dir2 = TempDir::new()?;
    let (f1, _) = open_test_fabric(&dir1, vec![make_target(1, 100, false)], 0, false)?;
    let (f2, _) = open_test_fabric(&dir2, vec![make_target(2, 100, false)], 0, false)?;
    let p1 = f1.put(&pattern_bytes(8192, 11))?;
    let p2 = f2.put(&pattern_bytes(8192, 22))?;
    assert_ne!(p1.slab_id.0 >> 32, 0);
    assert_ne!(p2.slab_id.0 >> 32, 0);
    assert_ne!(p1.slab_id.0 >> 32, p2.slab_id.0 >> 32);
    assert_ne!(p1.slab_id, p2.slab_id);
    Ok(())
}

#[test]
fn unhealthy_peer_bypass_skips_dead_systematic_shard_without_stall() -> Result<()> {
    let dir = TempDir::new()?;
    let t1 = make_target(1, 100, false);
    let t2 = make_target(2, 50, false);
    let t3 = make_target(3, 50, false);
    let blocked = t1.replica;
    let blocked_reads = Arc::new(AtomicUsize::new(0));
    let all_targets = vec![t1, t2, t3];
    let (local, _) = open_block_cluster(dir.path(), &all_targets)?;
    let transport = FaultTransport::new(local);
    let counter = Arc::clone(&blocked_reads);
    transport.on_read(move |rep, _, _| {
        if rep == blocked {
            counter.fetch_add(1, Ordering::Relaxed);
            return Err(Error::OutcomeUnknown("blocked peer".into()));
        }
        Ok(())
    });
    transport.set_healthy(move |rep| rep != blocked);
    let mut cfg = SlabConfig::new(all_targets);
    cfg.cache_budget_bytes = 0;
    let fabric = SlabFabric::new(cfg, transport.as_transport())?;
    let data = structured_payload(64 * 1024, b"sf30-bypass");
    let ptr = fabric.put(&data)?;
    let got = fabric.get(&ptr)?;
    assert_eq!(got.as_ref(), data.as_slice());
    assert_eq!(blocked_reads.load(Ordering::Relaxed), 0);
    assert!(fabric.stats().reads.hedged_ec_repairs >= 1);
    Ok(())
}

#[test]
fn sf31_release_after_compaction_with_old_ptr_reclaims_live_bytes() -> Result<()> {
    let dir = TempDir::new()?;
    let (fabric, _) = open_test_fabric(&dir, vec![make_target(1, 100, false)], 0, false)?;
    let drop_a = structured_payload(16 * 1024, b"sf31-drop-a");
    let drop_b = structured_payload(16 * 1024, b"sf31-drop-b");
    let keep = structured_payload(16 * 1024, b"sf31-keep");
    let pa = fabric.put(&drop_a)?;
    let pb = fabric.put(&drop_b)?;
    let old_keep = fabric.put(&keep)?;
    fabric.release(&pa)?;
    fabric.release(&pb)?;
    let _ = fabric.seal_active_slab()?;
    let report = fabric.compact()?;
    assert_eq!(report.compacted_slabs, 1);

    let new_keep = fabric
        .cas_index()
        .lookup_live_ptr(old_keep.content_id)
        .expect("relocated extent live");
    assert_ne!(new_keep.slab_id, old_keep.slab_id);
    fabric.release(&old_keep)?;
    assert_eq!(fabric.cas_index().live_bytes(), 0);
    assert!(
        fabric
            .cas_index()
            .lookup_live_ptr(old_keep.content_id)
            .is_none()
    );
    Ok(())
}

#[test]
fn sf35_fault_tolerant_cluster_fails_closed_instead_of_downgrading_to_single() -> Result<()> {
    let dir = TempDir::new()?;
    let mut t1 = make_target(1, 100, false);
    let mut t2 = make_target(2, 80, true);
    let mut t3 = make_target(3, 60, true);
    let err = plan_placement(
        SlabId(1),
        &[t1.clone(), t2.clone(), t3.clone()],
        None,
        None,
        1,
    )
    .unwrap_err();
    assert!(matches!(err, Error::ResourceExhausted(_)));

    let (fabric, _) = open_test_fabric(
        &dir,
        vec![
            t1.clone(),
            make_target(2, 80, false),
            make_target(3, 60, false),
        ],
        0,
        false,
    )?;
    t2.unhealthy = true;
    t3.unhealthy = true;
    t1.unhealthy = false;
    fabric.update_targets(vec![t1, t2, t3], None)?;
    assert!(matches!(
        fabric.put(b"must-fail-closed-without-quorum"),
        Err(Error::ResourceExhausted(_))
    ));
    Ok(())
}

#[test]
fn sf47_directory_handles_out_of_order_and_duplicate_stripe_offsets() -> Result<()> {
    let dir = StripeDir::new();
    let loc = Arc::new(contracts::slab::SlabLoc {
        slab_id: SlabId(9),
        primary_node: "node-01".into(),
        primary_replica: [1; 16],
        shards: vec![],
    });
    let mk_rec = |offset: u32, idx: u32, payload_bytes: u32| StripeRecord {
        header: StripeHeader {
            version: StripeHeader::VERSION,
            slab_id: SlabId(9),
            stripe_index: idx,
            logical_offset: offset,
            payload_bytes,
            padded_stripe_bytes: 65536,
            shard_bytes: 65536,
            profile: ErasureProfile::Single,
        },
        location: Arc::clone(&loc),
        shard_disk_offsets: vec![Some(u64::from(offset))],
        shard_digests: vec![model::ChunkId([0; 32])],
    };
    dir.insert(mk_rec(65536, 1, 100));
    dir.insert(mk_rec(0, 0, 200));
    dir.insert(mk_rec(0, 0, 300));
    let s0 = dir.lookup_stripe(SlabId(9), 0)?;
    let s1 = dir.lookup_stripe(SlabId(9), 65536)?;
    assert_eq!(s0.header.payload_bytes, 300);
    assert_eq!(s1.header.payload_bytes, 100);
    assert_eq!(dir.snapshot_all_stripes().len(), 2);
    Ok(())
}

#[test]
fn sf27_cold_survivor_discovers_slab_directory_and_recovers_from_rs21_node_loss() -> Result<()> {
    let dir = TempDir::new()?;
    let targets = vec![
        make_target(1, 100, false),
        make_target(2, 50, false),
        make_target(3, 50, false),
    ];
    let (local, _) = open_block_cluster(dir.path(), &targets)?;
    let dead_replica = targets[0].replica;
    let survivor_replica = targets[1].replica;
    let mut cfg1 = SlabConfig::new(targets.clone());
    cfg1.primary_hint = Some(dead_replica);
    cfg1.fault_tolerance = 1;
    let writer = SlabFabric::new(cfg1, Arc::clone(&local) as Arc<dyn ShardTransport>)?;
    assert_eq!(writer.current_profile()?, ErasureProfile::RS_2_1);

    let payload = pattern_bytes(96 * 1024, 0x2727_2727);
    let ptr = writer.put(&payload)?;
    for s in 0..3u8 {
        local.delete_shard(dead_replica, ptr.slab_id, s)?;
    }

    let survivor_targets = vec![
        make_target(1, 100, true),
        make_target(2, 50, false),
        make_target(3, 50, false),
    ];
    let mut cfg2 = SlabConfig::new(survivor_targets);
    cfg2.primary_hint = Some(survivor_replica);
    cfg2.fault_tolerance = 1;
    let survivor = SlabFabric::new(cfg2, Arc::clone(&local) as Arc<dyn ShardTransport>)?;
    assert_eq!(survivor.get(&ptr)?.as_ref(), payload.as_slice());

    assert_eq!(survivor.current_profile()?, ErasureProfile::RS_1_1);
    let ptr2 = survivor.put(b"post-failover-rs11-write")?;
    assert_eq!(survivor.get(&ptr2)?.as_ref(), b"post-failover-rs11-write");
    Ok(())
}

fn toggle_fail_write_transport(
    inner: Arc<BlockTransport>,
) -> (Arc<FaultTransport>, Arc<Mutex<HashSet<ReplicaId>>>) {
    let failing = Arc::new(Mutex::new(HashSet::new()));
    let transport = FaultTransport::new(inner);
    let failing_hook = Arc::clone(&failing);
    transport.on_append(move |rep, _, _, _| {
        if failing_hook.lock().contains(&rep) {
            AppendEffect::FailBefore(Error::OutcomeUnknown("transient peer write error".into()))
        } else {
            AppendEffect::Forward
        }
    });
    (transport, failing)
}

#[test]
fn rs11_two_node_transient_peer_failure_returns_resource_exhausted_without_poisoning() -> Result<()>
{
    let dir = TempDir::new()?;
    let targets = vec![make_target(1, 100, false), make_target(2, 50, false)];
    let primary = targets[0].replica;
    let peer = targets[1].replica;
    let (local, _) = open_block_cluster(dir.path(), &targets)?;
    let (transport, failing) = toggle_fail_write_transport(local);
    let mut cfg = SlabConfig::new(targets);
    cfg.primary_hint = Some(primary);
    cfg.fault_tolerance = 1;
    cfg.cache_budget_bytes = 0;
    let fabric = SlabFabric::new(cfg, transport.as_transport())?;
    assert_eq!(fabric.current_profile()?, ErasureProfile::RS_1_1);

    // Simulate transient peer RPC failure: must return ResourceExhausted (not OutcomeUnknown)
    // and leave targets and unhealthy_replicas unpoisoned.
    *failing.lock() = HashSet::from([peer]);
    let data = pattern_bytes(32 * 1024, 0x1122_3344);
    let err = fabric.put(&data).unwrap_err();
    assert!(
        matches!(err, Error::ResourceExhausted(_)),
        "expected ResourceExhausted, got {err:?}"
    );
    assert!(fabric.unhealthy_replicas_snapshot().is_empty());
    assert!(fabric.config.read().targets.iter().all(|t| !t.unhealthy));
    assert_eq!(fabric.current_profile()?, ErasureProfile::RS_1_1);

    // Once the peer recovers, the next write succeeds without needing update_targets.
    failing.lock().clear();
    let ptr = fabric.put(&data)?;
    assert_eq!(fabric.get(&ptr)?.as_ref(), data.as_slice());
    Ok(())
}

#[test]
fn rs21_three_node_degrades_on_single_failure_and_fails_closed_on_two_failures_without_poisoning()
-> Result<()> {
    let dir = TempDir::new()?;
    let targets = vec![
        make_target(1, 100, false),
        make_target(2, 50, false),
        make_target(3, 50, false),
    ];
    let primary = targets[0].replica;
    let peer2 = targets[1].replica;
    let peer3 = targets[2].replica;
    let (local, _) = open_block_cluster(dir.path(), &targets)?;
    let (transport, failing) = toggle_fail_write_transport(local);
    let mut cfg = SlabConfig::new(targets);
    cfg.primary_hint = Some(primary);
    cfg.fault_tolerance = 1;
    cfg.cache_budget_bytes = 0;
    let fabric = SlabFabric::new(cfg, transport.as_transport())?;
    assert_eq!(fabric.current_profile()?, ErasureProfile::RS_2_1);

    // Two simultaneous peer failures leave 1 <= fault_tolerance (1) healthy nodes:
    // must fail closed with ResourceExhausted without poisoning any target.
    *failing.lock() = HashSet::from([peer2, peer3]);
    let data = pattern_bytes(32 * 1024, 0x6677_8899);
    let err = fabric.put(&data).unwrap_err();
    assert!(
        matches!(err, Error::ResourceExhausted(_)),
        "expected ResourceExhausted, got {err:?}"
    );
    assert!(fabric.unhealthy_replicas_snapshot().is_empty());
    assert!(fabric.config.read().targets.iter().all(|t| !t.unhealthy));
    assert_eq!(fabric.current_profile()?, ErasureProfile::RS_2_1);

    // Single peer failure still degrades cleanly from RS(2,1) to RS(1,1).
    *failing.lock() = HashSet::from([peer3]);
    let ptr = fabric.put(&data)?;
    assert_eq!(fabric.current_profile()?, ErasureProfile::RS_1_1);
    assert!(fabric.unhealthy_replicas_snapshot().contains(&peer3));
    assert!(!fabric.unhealthy_replicas_snapshot().contains(&peer2));
    assert_eq!(fabric.get(&ptr)?.as_ref(), data.as_slice());

    // A second failure after degrading to RS(1,1) also fails closed with ResourceExhausted
    // without poisoning peer2.
    *failing.lock() = HashSet::from([peer2, peer3]);
    let err2 = fabric.put(b"second-failure-after-degrade").unwrap_err();
    assert!(
        matches!(err2, Error::ResourceExhausted(_)),
        "expected ResourceExhausted, got {err2:?}"
    );
    assert!(!fabric.unhealthy_replicas_snapshot().contains(&peer2));
    assert_eq!(fabric.current_profile()?, ErasureProfile::RS_1_1);
    Ok(())
}

#[test]
fn multi_stripe_append_batch_and_pin_release_batch_coalesce_cleanly() -> Result<()> {
    let dir = TempDir::new()?;
    let targets = vec![
        make_target(1, 100, false),
        make_target(2, 50, false),
        make_target(3, 50, false),
    ];

    let (ptrs, chunks) = {
        let (local, ring) = open_block_cluster(dir.path(), &targets)?;
        let mut cfg = SlabConfig::new(targets.clone());
        cfg.fault_tolerance = 1;
        cfg.cache_budget_bytes = 0;
        cfg.meta_ring = Some(ring);
        let fabric = SlabFabric::new(cfg, Arc::clone(&local) as Arc<dyn ShardTransport>)?;
        let chunks: Vec<Vec<u8>> = (1..=8)
            .map(|i| pattern_bytes(64 * 1024, 5000 + i))
            .collect();
        let batch: Vec<(&[u8], model::cdc::Sketch)> = chunks
            .iter()
            .map(|c| (c.as_slice(), model::cdc::GearTable::DEFAULT.sketch(c)))
            .collect();
        let ptrs = fabric.put_batch(&batch)?;
        let pinned = fabric.pin_batch(&ptrs[0..4])?;
        assert_eq!(pinned, ptrs[0..4]);
        fabric.release_batch(&ptrs[0..4])?;
        (ptrs, chunks)
    };

    let (local2, ring2) = open_block_cluster(dir.path(), &targets)?;
    let mut cfg2 = SlabConfig::new(targets);
    cfg2.fault_tolerance = 1;
    cfg2.cache_budget_bytes = 0;
    cfg2.meta_ring = Some(ring2);
    let reopened = SlabFabric::new(cfg2, local2)?;
    let got = reopened.get_batch(&ptrs)?;
    for (actual, expected) in got.iter().zip(chunks.iter()) {
        assert_eq!(actual.as_ref(), expected.as_slice());
    }
    Ok(())
}

#[test]
fn sf90_placement_policy_and_local_shard_scan_and_repair_range() -> Result<()> {
    let dir = TempDir::new()?;
    let mut targets: Vec<ReplicaTarget> = (1..=6)
        .map(|i| {
            let mut t = make_target(i, 100 - i, false);
            t.zone = Some(if i <= 3 {
                "zone-a".into()
            } else {
                "zone-b".into()
            });
            t.rack = Some(format!("rack-{}", (i - 1) % 3));
            t
        })
        .collect();
    let (local, _) = open_block_cluster(dir.path(), &targets)?;
    // Put zone-a + manual rs_2_1 -> selects 3 nodes inside zone-a (even though 6 nodes exist).
    let policy = placement::PlacementPolicy {
        required_zone: Some("zone-a".into()),
        erasure_policy: contracts::replication::ErasurePolicy::Manual(
            contracts::replication::ErasureScheme::RS_2_1,
        ),
        failure_domain: Some(placement::FailureDomain::Rack),
        ..placement::PlacementPolicy::default()
    };

    let mut cfg = SlabConfig::new(targets.clone());
    cfg.fault_tolerance = 1;
    cfg.placement_policy.store(Arc::new(policy));
    let fabric = SlabFabric::new(cfg, Arc::clone(&local) as Arc<dyn ShardTransport>)?;
    assert_eq!(fabric.current_profile()?, ErasureProfile::RS_2_1);

    let data = pattern_bytes(128 * 1024, 777);
    let ptr = fabric.put(&data)?;
    assert_eq!(fabric.directory().slab_count(), 1);
    let ids = fabric.directory().list_slab_ids(None, 8);
    assert_eq!(ids, vec![ptr.slab_id]);
    let stripes = fabric.directory().slab_stripes(ptr.slab_id);
    assert_eq!(stripes.len(), 1);
    let loc = &stripes[0].location;
    assert_eq!(loc.shards.len(), 3);
    for s in &loc.shards {
        let rep = ReplicaId(s.replica);
        let tgt = targets.iter().find(|t| t.replica == rep).unwrap();
        assert_eq!(tgt.zone.as_deref(), Some("zone-a"));
    }

    let discovered = local.list_local_shards()?;
    assert_eq!(discovered.len(), 3);
    // Corrupt shard 1 on disk, reconstruct via SlabFabric, and repair_range in-place.
    let disk_off = stripes[0].shard_disk_offsets[1].unwrap();
    let shard_len = stripes[0].header.shard_bytes as usize;
    let rep1 = ReplicaId(loc.shards[1].replica);
    local.repair_range(rep1, ptr.slab_id, 1, disk_off, &vec![0xAA; shard_len])?;
    let recon = fabric.reconstruct_stripe_shards(&stripes[0], &[])?;
    assert_eq!(recon.originally_valid, vec![true, false, true]);
    local.repair_range(rep1, ptr.slab_id, 1, disk_off, &recon.shards[1])?;
    let recon_after = fabric.reconstruct_stripe_shards(&stripes[0], &[])?;
    assert_eq!(recon_after.originally_valid, vec![true, true, true]);
    assert_eq!(
        fabric.get_extent_bypass_cache(&ptr)?.as_ref(),
        data.as_slice()
    );
    targets.clear();
    Ok(())
}

#[test]
fn block_transport_round_trip_and_ring_wal_reopen_recovery() -> Result<()> {
    use volume::block_container::{BlockContainer, BlockContainerFormat, RingLane};

    let dir = TempDir::new()?;
    let mut targets = Vec::new();
    let mut paths = Vec::new();
    let transport = Arc::new(BlockTransport::new());
    let mut primary_ring = None;
    for i in 1..=3u8 {
        let mut target = make_target(i, 100 - i, false);
        target.pool = format!("{:032x}", i as u128);
        let img = dir.path().join(format!("disk-{i}.img"));
        let container = BlockContainer::format_file(
            &img,
            16 << 20,
            BlockContainerFormat {
                pool_id: [i; 16],
                replica_id: target.replica.0,
                disk_id: format!("disk-{i}"),
                slab_slot_bytes: None,
            },
        )?;
        if i == 1 {
            primary_ring = Some(Arc::clone(container.ring_wal(RingLane::MetaWal)));
        }
        transport.register_disk(
            target.replica,
            Arc::clone(container.slab_region()),
            format!("disk-{i}"),
        );
        paths.push((target.replica, img));
        targets.push(target);
    }

    let mut cfg = SlabConfig::new(targets.clone());
    cfg.primary_hint = Some(targets[0].replica);
    cfg.meta_ring = primary_ring;
    cfg.cache_budget_bytes = 0;

    let fabric = SlabFabric::new(cfg, Arc::clone(&transport) as Arc<dyn ShardTransport>)?;
    let payload = structured_payload(96 * 1024, b"block-transport-roundtrip");
    let ptr = fabric.put(&payload)?;
    assert_eq!(fabric.get(&ptr)?.as_ref(), payload.as_slice());

    let described = transport
        .describe_slab(targets[0].replica, ptr.slab_id)?
        .expect("slab describe present");
    assert_eq!(described.location.slab_id, ptr.slab_id);
    assert!(!transport.list_local_shards()?.is_empty());
    let seg_hdr = transport.read_local_segment_header(targets[0].replica, ptr.slab_id, 0)?;
    assert_eq!(seg_hdr.slab_id, ptr.slab_id);

    drop(fabric);
    drop(transport);

    // Reopen all containers & replay RingLane::MetaWal from scratch.
    let transport2 = Arc::new(BlockTransport::new());
    let mut reopened_primary = None;
    for (idx, (rep, img)) in paths.iter().enumerate() {
        let c = BlockContainer::open(img)?;
        if idx == 0 {
            reopened_primary = Some(Arc::clone(c.ring_wal(RingLane::MetaWal)));
        }
        transport2.register_disk(
            *rep,
            Arc::clone(c.slab_region()),
            format!("disk-{}", idx + 1),
        );
    }
    let mut cfg2 = SlabConfig::new(targets);
    cfg2.primary_hint = Some(paths[0].0);
    cfg2.meta_ring = reopened_primary;
    cfg2.cache_budget_bytes = 0;
    let fabric2 = SlabFabric::new(cfg2, Arc::clone(&transport2) as Arc<dyn ShardTransport>)?;
    assert_eq!(fabric2.get(&ptr)?.as_ref(), payload.as_slice());
    Ok(())
}

#[test]
fn multi_disk_3x4_node_id_disjointness_and_even_primary_striping() -> Result<()> {
    let mut targets = Vec::new();
    for node_idx in 1..=3u8 {
        for disk_idx in 0..4u8 {
            let idx = (node_idx - 1) * 4 + disk_idx + 1;
            let mut t = make_target(idx, if node_idx == 1 { 100 } else { 50 }, false);
            t.node = format!("node-{node_idx:02}");
            t.zone = Some(format!("zone-{node_idx}"));
            t.rack = Some(format!("rack-{node_idx}"));
            targets.push(t);
        }
    }

    let mut primary_counts: std::collections::HashMap<ReplicaId, usize> =
        std::collections::HashMap::new();
    let hint = Some(targets[0].replica);
    for seq in 1..=12u64 {
        let plan = plan_placement(SlabId(seq), &targets, None, hint, 1)?;
        assert_eq!(plan.targets.len(), 3);
        let distinct_nodes: std::collections::HashSet<&str> =
            plan.targets.iter().map(|t| t.node.as_str()).collect();
        assert_eq!(distinct_nodes.len(), 3, "shards must be node-disjoint");
        assert_eq!(plan.targets[0].node, "node-01");
        *primary_counts.entry(plan.targets[0].replica).or_default() += 1;
    }

    assert_eq!(primary_counts.len(), 4);
    for target in targets.iter().take(4) {
        assert_eq!(
            primary_counts.get(&target.replica).copied(),
            Some(3),
            "each primary-node disk must host 3 of 12 slabs"
        );
    }
    Ok(())
}

#[test]
fn block_transport_per_disk_eio_fences_only_failing_disk_and_ec_recovers() -> Result<()> {
    use volume::block_container::{BlockContainer, BlockContainerFormat, RingLane};

    let dir = TempDir::new()?;
    let fenced_events: Arc<parking_lot::Mutex<Vec<(ReplicaId, String)>>> =
        Arc::new(parking_lot::Mutex::new(Vec::new()));
    let hook_events = Arc::clone(&fenced_events);
    let transport = Arc::new(BlockTransport::with_on_disk_fenced(Arc::new(
        move |replica, reason| {
            hook_events.lock().push((replica, reason.to_owned()));
        },
    )));

    // Node 1 has two disks (d0, d1), Node 2 & Node 3 each have 1 disk.
    let mut d0 = make_target(1, 100, false);
    d0.node = "node-01".into();
    let mut d1 = make_target(2, 50, false);
    d1.node = "node-01".into();
    let d2 = make_target(3, 50, false);
    let d3 = make_target(4, 50, false);
    let all = vec![d0.clone(), d1.clone(), d2.clone(), d3.clone()];

    let mut primary_ring = None;
    for (idx, t) in all.iter().enumerate() {
        let img = dir.path().join(format!("eio-{idx}.img"));
        let c = BlockContainer::format_file(
            &img,
            16 << 20,
            BlockContainerFormat {
                pool_id: [idx as u8 + 1; 16],
                replica_id: t.replica.0,
                disk_id: format!("disk-{idx}"),
                slab_slot_bytes: None,
            },
        )?;
        if idx == 0 {
            primary_ring = Some(Arc::clone(c.ring_wal(RingLane::MetaWal)));
        }
        transport.register_disk(
            t.replica,
            Arc::clone(c.slab_region()),
            format!("disk-{idx}"),
        );
    }

    let mut cfg = SlabConfig::new(all);
    cfg.primary_hint = Some(d0.replica);
    cfg.meta_ring = primary_ring;
    cfg.cache_budget_bytes = 0;
    let fabric = SlabFabric::new(cfg, Arc::clone(&transport) as Arc<dyn ShardTransport>)?;
    let payload = structured_payload(80 * 1024, b"per-disk-eio-fence");
    let ptr = fabric.put(&payload)?;

    // Inject EIO on d0 (which hosts Shard 0); d1/d2/d3 must remain healthy.
    transport.inject_disk_eio(d0.replica);
    let err = transport
        .read_range(d0.replica, ptr.slab_id, 0, 0, 4)
        .unwrap_err();
    assert_eq!(err.kind(), model::ErrorKind::Io);
    assert!(transport.is_disk_fenced(d0.replica));
    assert!(!transport.is_healthy(d0.replica));
    assert!(!transport.is_disk_fenced(d1.replica));
    assert!(transport.is_healthy(d1.replica));
    assert_eq!(fenced_events.lock().len(), 1);
    assert_eq!(fenced_events.lock()[0].0, d0.replica);

    // Sibling disk d1 can still serve direct appends.
    let off = transport.append_stripe(d1.replica, SlabId(999), 0, b"seg", b"str", b"ok")?;
    assert_eq!(
        transport.read_range(d1.replica, SlabId(999), 0, off, 2)?,
        b"ok"
    );

    // EC reconstruction across peer shards d2 + d3 still serves `ptr` without reading d0.
    assert_eq!(fabric.get(&ptr)?.as_ref(), payload.as_slice());
    Ok(())
}

fn collect_all_files(root: &Path, out: &mut Vec<std::path::PathBuf>) -> Result<()> {
    for entry in std::fs::read_dir(root)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_all_files(&path, out)?;
        } else {
            out.push(path);
        }
    }
    Ok(())
}

#[test]
fn wave17b_embedded_slabfabric_crash_recovery_zero_external_files() -> Result<()> {
    let dir = TempDir::new()?;
    let img = dir.path().join("embedded-node.img");
    let p1 = structured_payload(24 * 1024, b"w17b-embed-1");
    let p2 = pattern_bytes(32 * 1024, 0x17B1);

    let (e1, e2) = {
        let store = crate::test_support::create_store(
            dir.path(),
            "embedded-node.img",
            16 << 20,
            Limits::for_memory_budget(8 << 20)?,
        )?;
        let fabric =
            SlabFabric::open_embedded_container(store.block_container(), Some(Arc::clone(&store)))?;
        let e1 = fabric.put(&p1)?;
        let e2 = fabric.put(&p2)?;
        let _ = fabric.pin(&e1)?;
        (e1, e2)
    };

    // Verify 0 external `.slab` or `.wal` files exist anywhere on disk (only the single container image).
    let mut files = Vec::new();
    collect_all_files(dir.path(), &mut files)?;
    assert_eq!(files, vec![img.clone()]);
    assert!(files.iter().all(|f| {
        f.extension()
            .is_none_or(|ext| ext != "slab" && ext != "wal")
    }));

    // Reopen Store + SlabFabric from the single embedded BlockContainer image and verify full recovery.
    let reopened_store = Arc::new(volume::Store::open(
        std::slice::from_ref(&img),
        Limits::for_memory_budget(8 << 20)?,
    )?);
    let reopened = SlabFabric::open_embedded_container(
        reopened_store.block_container(),
        Some(Arc::clone(&reopened_store)),
    )?;
    assert_eq!(reopened.get(&e1)?.as_ref(), p1.as_slice());
    assert_eq!(reopened.get(&e2)?.as_ref(), p2.as_slice());
    assert_eq!(reopened.cas_index().slab_live_extents(e1.slab_id), Some(3));
    Ok(())
}

#[test]
fn wave17b_meta_wal_auto_checkpoint_above_50_pct_and_logged_slabs_compaction() -> Result<()> {
    let dir = TempDir::new()?;
    let img = dir.path().join("wal-churn.img");
    let keeper_payload = pattern_bytes(20 * 1024, 0x17B2_0001);

    let (keeper_ptr, checkpoints_seen) = {
        let store = crate::test_support::create_store(
            dir.path(),
            "wal-churn.img",
            16 << 20,
            Limits::for_memory_budget(8 << 20)?,
        )?;
        let fabric =
            SlabFabric::open_embedded_container(store.block_container(), Some(Arc::clone(&store)))?;
        let cap = fabric.meta_wal_capacity_bytes();
        assert!(
            cap > 0,
            "embedded RingLane::MetaWal must have positive capacity"
        );

        // Write one surviving extent in its own slab, then drive >100% of ring capacity through
        // repeated pin/release + slab create/release/compact churn so automatic >50% checkpointing
        // must fire multiple times and persist into `volume_store`.
        let keeper_ptr = fabric.put(&keeper_payload)?;
        let _ = fabric.seal_active_slab()?;

        // Each pin + release frame occupies at least one 4 KiB page in RingWal (data_capacity ~504 KiB => ~126 pages).
        // Drive 90 cycles of (put -> seal -> release -> compact) + pin/release churn (~250+ WAL frames > 2x ring capacity).
        for round in 0..90u64 {
            let _ = fabric.pin(&keeper_ptr)?;
            fabric.release(&keeper_ptr)?;
            if round % 10 == 0 {
                let tmp = pattern_bytes(8 * 1024, 0x9000 + round);
                let tmp_ptr = fabric.put(&tmp)?;
                let _ = fabric.seal_active_slab()?;
                fabric.release(&tmp_ptr)?;
                let rep = fabric.compact()?;
                assert_eq!(rep.compacted_slabs, 1);
            }
            // Ring occupancy must never stay past 50% after an operation completes.
            assert!(
                fabric.meta_wal_used_bytes().saturating_mul(2) <= cap,
                "RingLane::MetaWal exceeded 50% watermark at round {round}: used={} cap={cap}",
                fabric.meta_wal_used_bytes()
            );
        }

        let ckpt_seq = fabric.meta_wal_checkpoint_seq();
        assert!(
            ckpt_seq > 0,
            "automatic >50% MetaWal checkpoint must advance checkpoint_seq"
        );
        assert_eq!(
            fabric.meta_wal_logged_slab_count(),
            fabric.directory().slab_count(),
            "logged_slabs must be compacted strictly to live slabs only"
        );
        assert_eq!(
            fabric.retired_slab_count(),
            0,
            "compaction must leave 0 leaked retired_slabs entries"
        );
        (keeper_ptr, ckpt_seq)
    };

    assert!(checkpoints_seen > 0);
    // Reopen Store + SlabFabric after crash/restart -> volume_store checkpoint + ring tail must restore keeper_ptr.
    let reopened_store = Arc::new(volume::Store::open(
        std::slice::from_ref(&img),
        Limits::for_memory_budget(8 << 20)?,
    )?);
    let reopened = SlabFabric::open_embedded_container(
        reopened_store.block_container(),
        Some(Arc::clone(&reopened_store)),
    )?;
    assert_eq!(
        reopened.get(&keeper_ptr)?.as_ref(),
        keeper_payload.as_slice()
    );
    assert_eq!(
        reopened.cas_index().slab_live_extents(keeper_ptr.slab_id),
        Some(1)
    );
    assert_eq!(
        reopened.meta_wal_logged_slab_count(),
        reopened.directory().slab_count()
    );
    Ok(())
}

#[test]
fn reconstruct_probed_stripe_reuses_verified_inputs_and_rejects_mismatched_record() -> Result<()> {
    let dir = TempDir::new()?;
    let targets = zone_targets(3, "zone-a");
    let (local, _) = open_block_cluster(dir.path(), &targets)?;
    let transport = FaultTransport::new(Arc::clone(&local));
    let mut cfg = SlabConfig::new(targets);
    cfg.fault_tolerance = 1;
    let fabric = SlabFabric::new(cfg, transport.as_transport())?;
    fabric.put(&pattern_bytes(60 * 1024, 11))?;
    fabric.put(&pattern_bytes(60 * 1024, 29))?;
    let slab_id = fabric.seal_active_slab()?;
    let stripes = fabric.directory().slab_stripes(slab_id);
    assert_eq!(stripes.len(), 2);

    let victim_off = stripes[0].shard_disk_offsets[1].unwrap();
    let shard_len = stripes[0].header.shard_bytes as usize;
    let rep1 = ReplicaId(stripes[0].location.shards[1].replica);
    local.repair_range(rep1, slab_id, 1, victim_off, &vec![0x5A; shard_len])?;

    transport.reset_reads();
    let probed = fabric.probe_stripe_shards(&stripes[0])?;
    assert_eq!(transport.total_reads(), 3);
    assert_eq!(
        probed.states(),
        &[
            ShardProbeState::Healthy,
            ShardProbeState::Corrupt,
            ShardProbeState::Healthy,
        ]
    );

    // Mismatched stripe record must fail closed without touching transport.
    transport.reset_reads();
    let mismatch = fabric.reconstruct_probed_stripe(&stripes[1], probed);
    assert!(matches!(mismatch, Err(Error::InvalidArgument(_))));
    assert_eq!(transport.total_reads(), 0);

    // Same-identity record with different digest metadata must fail closed even on the
    // all-healthy fast path (without touching transport or returning stale buffers).
    let healthy_probe = fabric.probe_stripe_shards(&stripes[1])?;
    assert_eq!(
        healthy_probe.states(),
        &[
            ShardProbeState::Healthy,
            ShardProbeState::Healthy,
            ShardProbeState::Healthy,
        ]
    );
    let mut forged_digest = (*stripes[1]).clone();
    forged_digest.shard_digests[0].0[0] ^= 0xFF;
    transport.reset_reads();
    let digest_mismatch = fabric.reconstruct_probed_stripe(&forged_digest, healthy_probe);
    assert!(matches!(digest_mismatch, Err(Error::InvalidArgument(_))));
    assert_eq!(transport.total_reads(), 0);

    // Same-identity record with same total shard count but different erasure profile must fail closed.
    let healthy_probe = fabric.probe_stripe_shards(&stripes[1])?;
    let mut forged_profile = (*stripes[1]).clone();
    forged_profile.header.profile = ErasureProfile::Rs {
        data_shards: 1,
        parity_shards: 2,
    };
    forged_profile.header.padded_stripe_bytes = forged_profile.header.shard_bytes;
    forged_profile.header.payload_bytes = forged_profile
        .header
        .payload_bytes
        .min(forged_profile.header.shard_bytes);
    assert!(forged_profile.validated_shards().is_ok());
    transport.reset_reads();
    let profile_mismatch = fabric.reconstruct_probed_stripe(&forged_profile, healthy_probe);
    assert!(matches!(profile_mismatch, Err(Error::InvalidArgument(_))));
    assert_eq!(transport.total_reads(), 0);

    // Matching stripe reconstructs using verified probe buffers with zero extra reads.
    let probed = fabric.probe_stripe_shards(&stripes[0])?;
    transport.reset_reads();
    let recon = fabric.reconstruct_probed_stripe(&stripes[0], probed)?;
    assert_eq!(transport.total_reads(), 0);
    assert_eq!(recon.originally_valid, vec![true, false, true]);
    assert_eq!(
        model::ChunkId::from_bytes(&recon.shards[1]),
        stripes[0].shard_digests[1]
    );
    Ok(())
}

#[test]
fn reconstruct_probed_stripe_reads_hint_skipped_candidate_at_recovery_threshold() -> Result<()> {
    let dir = TempDir::new()?;
    let targets = zone_targets(3, "zone-a");
    let (local, _) = open_block_cluster(dir.path(), &targets)?;
    let transport = FaultTransport::new(Arc::clone(&local));
    let mut cfg = SlabConfig::new(targets);
    cfg.fault_tolerance = 1; // RS(2, 1): threshold = 2 shards
    let fabric = SlabFabric::new(cfg, transport.as_transport())?;
    fabric.put(&pattern_bytes(60 * 1024, 41))?;
    let slab_id = fabric.seal_active_slab()?;
    let stripes = fabric.directory().slab_stripes(slab_id);
    assert_eq!(stripes.len(), 1);
    let record = &stripes[0];

    // Corrupt shard 1 and mark shard 2's replica with a stale/false health hint while keeping
    // its underlying data readable. Only shard 0 is verified during probing (1 < threshold 2).
    let victim_off = record.shard_disk_offsets[1].unwrap();
    let shard_len = record.header.shard_bytes as usize;
    let rep1 = ReplicaId(record.location.shards[1].replica);
    let rep2 = ReplicaId(record.location.shards[2].replica);
    local.repair_range(rep1, slab_id, 1, victim_off, &vec![0xA5; shard_len])?;
    transport.set_healthy(move |rep| rep != rep2);
    transport.reset_reads();

    let probed = fabric.probe_stripe_shards(record)?;
    assert_eq!(
        probed.states(),
        &[
            ShardProbeState::Healthy,
            ShardProbeState::Corrupt,
            ShardProbeState::Unavailable,
        ]
    );
    assert_eq!(transport.shard_reads(0), 1);
    assert_eq!(transport.shard_reads(1), 1);
    assert_eq!(transport.shard_reads(2), 0);

    // Reconstruction needs one more candidate: it must perform a first verified read of the
    // hint-skipped shard 2 without re-fetching shard 0 or shard 1.
    let recon = fabric.reconstruct_probed_stripe(record, probed)?;
    assert_eq!(transport.shard_reads(0), 1);
    assert_eq!(transport.shard_reads(1), 1);
    assert_eq!(transport.shard_reads(2), 1);
    assert_eq!(recon.originally_valid, vec![true, false, true]);
    assert_eq!(
        model::ChunkId::from_bytes(&recon.shards[1]),
        record.shard_digests[1]
    );

    // When verified shards already meet the threshold (after repairing shard 1), reconstruction
    // must not touch the hint-skipped shard 2.
    local.repair_range(rep1, slab_id, 1, victim_off, &recon.shards[1])?;
    transport.reset_reads();
    let probed = fabric.probe_stripe_shards(record)?;
    assert_eq!(
        probed.states(),
        &[
            ShardProbeState::Healthy,
            ShardProbeState::Healthy,
            ShardProbeState::Unavailable,
        ]
    );
    let recon = fabric.reconstruct_probed_stripe(record, probed)?;
    assert_eq!(transport.shard_reads(0), 1);
    assert_eq!(transport.shard_reads(1), 1);
    assert_eq!(transport.shard_reads(2), 0);
    assert_eq!(recon.originally_valid, vec![true, true, false]);
    assert_eq!(
        model::ChunkId::from_bytes(&recon.shards[2]),
        record.shard_digests[2]
    );
    Ok(())
}
