//! A seeded schedule over the real slab path: a deposed writer, holders whose
//! ledger lags, silent disks, a member that takes a disk over, restarts, pins,
//! collection and the store limit. The draws are the simulator's.
use super::{OwnOrder, Row, compacted, looked, noise, rep_id};
use crate::{
    BlockTransport, ShardTransport, SlabConfig, SlabFabric,
    simulation::Simulation,
    slab::{Answer, CasIndex, LocalSlabShard, SlabDescribePayload},
};
use contracts::{
    replication::ReplicaId,
    slab::{ExtentPtr, SlabPort, SlabRef, SlabShardIo, StoreId},
};
use model::{Error, Result};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
};
use volume::block_container::{MIN_CONTAINER_CAPACITY, RingLane, RingWal};

const NODES: u8 = 4;

/// Every disk of the cluster, one per node, as the node `own` reaches them.
struct World {
    own: u8,
    disks: Arc<Vec<Arc<BlockTransport>>>,
    /// A bit per node that answers nothing.
    silent: Arc<AtomicU8>,
}

impl World {
    fn disk(&self, replica: ReplicaId) -> Result<&BlockTransport> {
        let node = (1..=NODES)
            .find(|&node| rep_id(node) == replica)
            .ok_or(Error::NotFound)?;
        if node != self.own && self.silent.load(Ordering::Acquire) & (1 << node) != 0 {
            return Err(Error::Io(std::io::Error::other("silent")));
        }
        Ok(&self.disks[usize::from(node - 1)])
    }
}

impl SlabShardIo for World {
    fn append_stripe(
        &self,
        replica: ReplicaId,
        slab: SlabRef,
        shard: u8,
        segment: &[u8],
        stripe: &[u8],
        data: &[u8],
    ) -> Result<u64> {
        let disk = self.disk(replica)?;
        disk.append_stripe(replica, slab, shard, segment, stripe, data)
    }
    fn copy_stripe(
        &self,
        replica: ReplicaId,
        slab: SlabRef,
        shard: u8,
        segment: &[u8],
        stripe: &[u8],
        data: &[u8],
    ) -> Result<u64> {
        let disk = self.disk(replica)?;
        disk.copy_stripe(replica, slab, shard, segment, stripe, data)
    }
    fn read_range(
        &self,
        replica: ReplicaId,
        slab: SlabRef,
        shard: u8,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>> {
        self.disk(replica)?
            .read_range(replica, slab, shard, offset, len)
    }
    fn repair_range(
        &self,
        replica: ReplicaId,
        slab: SlabRef,
        shard: u8,
        offset: u64,
        data: &[u8],
    ) -> Result<()> {
        self.disk(replica)?
            .repair_range(replica, slab, shard, offset, data)
    }
}

impl ShardTransport for World {
    fn bind_allocations(&self, cas: Arc<CasIndex>) {
        self.disks[usize::from(self.own - 1)].bind_allocations(cas);
    }
    fn delete_shard(&self, replica: ReplicaId, slab: SlabRef, shard: u8) -> Result<u64> {
        self.disk(replica)?.delete_shard(replica, slab, shard)
    }
    fn is_local_disk(&self, replica: ReplicaId) -> bool {
        replica == rep_id(self.own)
    }
    fn describe_slab(
        &self,
        replica: ReplicaId,
        slab: SlabRef,
    ) -> Result<Option<SlabDescribePayload>> {
        self.disk(replica)?.describe_slab(replica, slab)
    }
    fn survey_slab(&self, replica: ReplicaId, slab: SlabRef) -> Result<Answer> {
        self.disk(replica)?.survey_slab(replica, slab)
    }
    fn list_slabs(&self, replica: ReplicaId, after: SlabRef) -> Result<Vec<SlabRef>> {
        self.disk(replica)?.list_slabs(replica, after)
    }
    fn list_local_shards(&self) -> Result<Vec<LocalSlabShard>> {
        self.disks[usize::from(self.own - 1)].list_local_shards()
    }
}

struct Cluster {
    _dir: tempfile::TempDir,
    disks: Arc<Vec<Arc<BlockTransport>>>,
    logs: Vec<(Arc<RingWal>, StoreId)>,
    silent: Arc<AtomicU8>,
    targets: Vec<placement::replication::ReplicaTarget>,
}

impl Cluster {
    fn new() -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let (mut disks, mut logs) = (Vec::new(), Vec::new());
        for node in 1..=NODES {
            let name = format!("node{node}.img");
            let limits = volume::Limits::default();
            let size = MIN_CONTAINER_CAPACITY;
            let store = crate::test_support::create_store(dir.path(), &name, size, limits)?;
            let transport = BlockTransport::new();
            let container = store.block_container();
            transport.register_container(rep_id(node), container);
            let ring = Arc::clone(container.ring_wal(RingLane::MetaWal));
            logs.push((ring, container.store_id()));
            disks.push(Arc::new(transport));
        }
        let image = dir.path().join("target.img");
        let image = SlabFabric::open_embedded_image(image, MIN_CONTAINER_CAPACITY, None)?;
        let targets = (1..=NODES)
            .map(|node| {
                let mut target = image.targets_snapshot()[0].clone();
                (target.replica, target.node) = (rep_id(node), format!("n{node}"));
                (target.pool, target.backing_devices) =
                    (node.to_string().repeat(32), vec![format!("d{node}")]);
                target
            })
            .collect();
        Ok(Self {
            _dir: dir,
            disks: Arc::new(disks),
            logs,
            silent: Arc::default(),
            targets,
        })
    }

    /// Node `own`, writing new slabs to the disks of `writes`.
    fn open(&self, own: u8, writes: &[u8], limit: Option<u64>) -> Result<Arc<SlabFabric>> {
        let targets = self.targets.iter().filter(|target| {
            let mut wanted = writes.iter().map(|&node| rep_id(node));
            wanted.any(|replica| replica == target.replica)
        });
        let mut config = SlabConfig::new(targets.cloned().collect());
        config.meta_ring = Some(self.logs[usize::from(own - 1)].clone());
        config.max_slab_bytes = limit;
        let world = World {
            own,
            disks: Arc::clone(&self.disks),
            silent: Arc::clone(&self.silent),
        };
        Ok(Arc::new(SlabFabric::new(config, Arc::new(world))?))
    }

    /// Node 1 takes the lead over what was decided.
    fn lead(
        &self,
        limit: Option<u64>,
        decided: Vec<Row>,
    ) -> Result<(Arc<SlabFabric>, Arc<OwnOrder>)> {
        let node = self.open(1, &[1, 2], limit)?;
        node.update_targets(self.targets.clone(), None)?;
        let order = OwnOrder {
            decided: decided.into(),
            ..Default::default()
        };
        let order = OwnOrder::led_by(&node, order);
        node.restore_body_counts()?;
        Ok((node, order))
    }

    /// Stored bytes of the stripes of `slab` on any disk, each counted once:
    /// read from the disks themselves, whoever answers.
    fn stored(&self, slab: SlabRef) -> Result<u64> {
        let mut stripes = BTreeMap::new();
        for (node, disk) in (1..=NODES).zip(self.disks.iter()) {
            let found = disk.describe_slab(rep_id(node), slab)?;
            for stripe in found.iter().flat_map(|found| &found.stripes) {
                let header = &stripe.frame.header;
                stripes.insert(header.logical_offset, u64::from(header.payload_bytes));
            }
        }
        Ok(stripes.values().sum())
    }

    /// Every slab some disk holds.
    fn slabs(&self) -> Result<BTreeSet<SlabRef>> {
        let mut all = BTreeSet::new();
        for disk in self.disks.iter() {
            all.extend(disk.list_local_shards()?.iter().map(|s| s.slab_id));
        }
        Ok(all)
    }

    /// No counted slab is sized below what its disks hold.
    fn check(&self, node: &SlabFabric, trace: &Simulation) -> Result<()> {
        for slab in self.slabs()? {
            if let Some((total, _)) = node.cas_index().slab_usage(slab)
                && total > 0
            {
                assert!(total >= self.stored(slab)?, "{slab:?} {trace:?}");
            }
        }
        Ok(())
    }

    /// What the counted slabs hold, a whole slab for one without a size.
    fn counted(&self, node: &SlabFabric) -> Result<u64> {
        let mut bytes = 0;
        for slab in self.slabs()? {
            if node.cas_index().slab_usage(slab).is_some() {
                bytes += self.stored(slab)?;
            }
        }
        Ok(bytes)
    }
}

/// What a run went through, to show the schedule reached the cases.
#[derive(Default)]
struct Reached {
    sized: u32,
    unsized_retired: u32,
    late_refused: u32,
    taken_over: u32,
    refused_for_room: u32,
    accepted_under_limit: u32,
}

fn run(seed: u64, reached: &mut Reached) -> Result<()> {
    let sim = Simulation::new(seed, "4 slab nodes");
    let draw = |below: u64| sim.delay(0, below).as_millis() as u64;
    let cluster = Cluster::new()?;
    let writer = cluster.open(2, &[2, 3], None)?;
    let holders = [cluster.open(3, &[3], None)?, cluster.open(4, &[4], None)?];
    let limit = seed.is_multiple_of(3).then_some(60_000);
    let (mut node, mut order) = cluster.lead(limit, Vec::new())?;
    let mut pinned = Vec::<(ExtentPtr, Vec<u8>)>::new();
    let mut body = 0u8;
    let mut put = |at: &SlabFabric, len: u64| {
        body = body.wrapping_add(1);
        let bytes = noise(body, 700 + len as usize);
        at.put(&bytes).map(|ptr| (ptr, bytes))
    };
    let mut written = Vec::new();
    for _ in 0..3 {
        written.push(put(&writer, draw(4000))?);
    }
    for step in 0..40 {
        let event = draw(11);
        sim.action(&format!("step {step} event {event}"));
        match event {
            // The deposed writer goes on: late appends and growth.
            0 => match put(&writer, draw(4000)) {
                Ok(done) => written.push(done),
                Err(_) => reached.late_refused += 1,
            },
            1 => {
                writer.seal_active_slab()?;
            }
            // Ledgers catch up; until then a holder is unsealed.
            2 => {
                let decided = order.decided.lock().clone();
                writer.project_moves(&decided)?;
            }
            3 => {
                let decided = order.decided.lock().clone();
                holders[draw(2) as usize].project_moves(&decided)?;
            }
            4 => {
                let node = 2 + draw(3) as u8;
                cluster.silent.fetch_xor(1 << node, Ordering::AcqRel);
            }
            5 => {
                looked(&node)?;
                reached.sized += u32::from(node.cas_index().total_bytes().is_some());
            }
            6 => {
                let before: u64 = node.unsized_slabs().values().sum();
                if compacted(&node).is_ok() {
                    let after: u64 = node.unsized_slabs().values().sum();
                    reached.unsized_retired += u32::from(after < before);
                }
            }
            7 => {
                let decided = order.decided.lock().clone();
                drop((node, order));
                (node, order) = cluster.lead(limit, decided)?;
                for (ptr, _) in &pinned {
                    let slab = node.resolve(ptr).slab_id;
                    assert!(
                        node.cas_index().slab_live_extents(slab).is_some(),
                        "{sim:?}"
                    );
                }
            }
            // A reference, decided or refused; never accepted and lost.
            8 => {
                let (ptr, bytes) = &written[draw(written.len() as u64) as usize];
                if let Ok(held) = node.pin_batch(&[*ptr]) {
                    pinned.push((held[0], bytes.clone()));
                }
            }
            // A newcomer takes disk 3 over onto its own.
            9 => {
                if let Some((ptr, _)) = written.first() {
                    let replaced = [(rep_id(3), rep_id(4))].into();
                    let mut proof = holders[1].member_proof(replaced, [rep_id(2)].into())?;
                    reached.taken_over += u32::from(proof.prove(*ptr).is_ok());
                }
            }
            // A put under the store limit.
            _ => {
                let before = cluster.counted(&node)?;
                match put(&node, draw(4000)) {
                    Ok((ptr, bytes)) => {
                        reached.accepted_under_limit += u32::from(limit.is_some());
                        if let Some(limit) = limit {
                            assert!(before + bytes.len() as u64 <= limit, "{sim:?}");
                        }
                        node.release(&ptr)?;
                    }
                    Err(Error::ResourceExhausted(_)) => reached.refused_for_room += 1,
                    Err(_) => {}
                }
            }
        }
        cluster.check(&node, &sim)?;
    }
    // Every reference that was accepted still reads back once the disks answer
    // and the placement names them healthy again.
    cluster.silent.store(0, Ordering::Release);
    node.update_targets(cluster.targets.clone(), None)?;
    for (ptr, bytes) in &pinned {
        assert_eq!(
            node.get_extent_bypass_cache(ptr)?.as_ref(),
            bytes,
            "{sim:?}"
        );
    }
    Ok(())
}

#[test]
fn a_seeded_slab_schedule_never_undercounts_or_loses_a_reference() -> Result<()> {
    let mut reached = Reached::default();
    for seed in 4700..4732 {
        run(seed, &mut reached)
            .map_err(|error| Error::conflict(format!("seed {seed}: {error}")))?;
    }
    let Reached {
        sized,
        unsized_retired,
        late_refused,
        taken_over,
        refused_for_room,
        accepted_under_limit,
    } = reached;
    eprintln!(
        "sized={sized} unsized_retired={unsized_retired} late_refused={late_refused} taken_over={taken_over} refused_for_room={refused_for_room} accepted_under_limit={accepted_under_limit}"
    );
    assert!(sized > 0 && unsized_retired > 0 && late_refused > 0 && taken_over > 0);
    assert!(refused_for_room > 0 && accepted_under_limit > 0);
    Ok(())
}
