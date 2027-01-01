use super::*;
use crate::test_support::rep_id;
use contracts::slab::SlabRef;
#[cfg(feature = "tier2-slab")]
use contracts::slab::forward::{MoveLedger, Plan, Write};
#[cfg(feature = "tier2-slab")]
use model::Error;
use std::sync::Arc;

#[cfg(all(feature = "tier2-slab", debug_assertions, feature = "test-diagnostics"))]
mod slab_schedule;

/// Bytes no codec shortens.
#[cfg(feature = "tier2-slab")]
fn noise(seed: u8, len: usize) -> Vec<u8> {
    (0u32..)
        .flat_map(|i| model::ChunkId::from_bytes(&[&[seed], &i.to_be_bytes()[..]].concat()).0)
        .take(len)
        .collect()
}

/// Conditions any disk of class `disk_class` meets.
#[cfg(feature = "tier2-slab")]
fn conditions(profile_id: String, disk_class: String) -> contracts::ops::StorageProfile {
    contracts::ops::StorageProfile {
        profile_id,
        revision: 1,
        disk_class,
        required_tags: Default::default(),
        strict_tier: false,
        tier_role: contracts::ops::StorageTier::Hot,
        protection: contracts::ops::StorageProtectionPolicy::Adaptive,
        rf1_risk_ack: None,
        min_distinct_nodes: None,
        updated_at_ms: 0,
    }
}

/// One whole sweep, as the online collector pages it.
#[cfg(feature = "tier2-slab")]
fn compacted(fabric: &crate::SlabFabric) -> Result<usize> {
    let (report, _) =
        fabric.compact_page(&mut Default::default(), usize::MAX, &mut Default::default())?;
    Ok(report.compacted_slabs)
}

#[cfg(feature = "tier2-slab")]
#[test]
fn a_fragment_answers_only_to_its_whole_identity() -> Result<()> {
    use crate::SlabFabric;
    use contracts::{
        replication::ReconcilePolicy,
        slab::{
            SlabPort,
            forward::{PAGE_BYTES, open_bit, open_key},
        },
    };
    use volume::block_container::MIN_CONTAINER_CAPACITY;

    let dir = tempfile::tempdir()?;
    let store = crate::test_support::create_store(
        dir.path(),
        "queue.img",
        MIN_CONTAINER_CAPACITY,
        volume::Limits::default(),
    )?;
    let image =
        |name| SlabFabric::open_embedded_image(dir.path().join(name), MIN_CONTAINER_CAPACITY, None);
    let owner = image("owner.img")?;
    let body = b"stored fragment";
    let ptr = owner.put(body)?;
    owner.seal_active_slab()?;
    let disk = owner.transport();
    let slots = disk.list_local_shards()?;
    let shard = &slots[0];
    // The same slot under another generation is another slab: nothing is read or removed.
    let other = SlabRef {
        generation: ptr.slab_id.generation.next()?,
        ..ptr.slab_id
    };
    let (held_by, index) = (shard.replica, shard.shard_index);
    assert!(disk.read_range(held_by, other, index, 0, 1).is_err());
    disk.delete_shard(held_by, other, index)?;
    assert_eq!(disk.list_local_shards()?, slots);
    #[cfg(all(debug_assertions, feature = "test-diagnostics"))]
    let delayed = {
        use crate::{
            Network,
            simulation::{Link, Simulation},
        };
        let sim = Simulation::new(97, "delayed slab messages");
        sim.link(held_by, rep_id(2), Link::DuplicateNext);
        let target = disk.clone();
        sim.send(
            held_by,
            rep_id(2),
            Arc::new(move |_| {
                assert!(
                    target
                        .append_stripe(held_by, ptr.slab_id, index, b"s", b"t", body)
                        .is_err()
                );
                assert!(
                    target
                        .repair_range(held_by, ptr.slab_id, index, 0, b"X")
                        .is_err()
                );
            }),
        );
        sim
    };
    let listing = |slab| {
        let (page, bit) = open_bit(slab);
        let mut bits = vec![0xff; PAGE_BYTES];
        // A lagging copy first sees this retirement together with 320 later ones.
        bits[PAGE_BYTES - 40..].fill(0);
        bits[bit / 8] &= !(1 << (bit % 8));
        [(open_key(page), Some(bits))]
    };
    let listed = |slab| owner.project_moves(&listing(slab));
    owner.retire_listed()?;
    listed(other)?;
    let mut handoff = owner.member_proof(Default::default(), Default::default())?;
    handoff.prove(ptr)?;
    handoff.validate()?;
    listed(ptr.slab_id)?;
    assert_eq!(disk.list_local_shards()?, slots);
    owner.release(&ptr)?;
    let mut held = std::collections::BTreeMap::new();
    owner.compact_page(&mut Default::default(), slots.len(), &mut held)?;
    assert_eq!(held["slab_pin"], body.len() as u64);
    owner.retire_listed()?;
    assert_eq!(disk.list_local_shards()?, slots);
    assert_eq!(owner.get_extent_bypass_cache(&ptr)?.as_ref(), body);
    owner.leave_disks([held_by].into(), Default::default());
    assert!(handoff.validate().is_err());
    owner.leave_disks(Default::default(), Default::default());
    drop(handoff);
    owner.retire_listed()?;
    assert!(disk.list_local_shards()?.is_empty());

    #[cfg(all(debug_assertions, feature = "test-diagnostics"))]
    {
        use crate::Timer;
        let new = owner.put(body)?;
        owner.release(&ptr)?;
        delayed.run_until(100);
        assert_eq!(owner.get(&new)?.as_ref(), body);
        assert_eq!(owner.cas_index().refcount_of(ptr.content_id), Some(1));
        owner.release(&new)?;
        owner.seal_active_slab()?;
        listed(new.slab_id)?;
    }

    let hook = Hook::default();
    let writer = Arc::new(SlabFabric::new(
        crate::SlabConfig::new(owner.targets_snapshot()),
        Arc::new(Newcomer {
            on_io: hook.clone(),
            ..Newcomer::new(1, disk, Arc::clone(disk))
        }),
    )?);
    let reading = writer.put(body)?;
    writer.seal_active_slab()?;
    let reading_owner = writer.clone();
    *hook.lock() = Some(Box::new(move || {
        reading_owner.release(&reading).unwrap();
        reading_owner
            .project_moves(&listing(reading.slab_id))
            .unwrap();
    }));
    assert_eq!(writer.get_extent_bypass_cache(&reading)?.as_ref(), body);
    writer.retire_listed()?;
    assert!(disk.list_local_shards()?.is_empty());
    let racing = Arc::downgrade(&writer);
    *hook.lock() = Some(Box::new(move || {
        if let Some(fabric) = racing.upgrade() {
            fabric.leave_disks([rep_id(1)].into(), Default::default());
        }
    }));
    assert!(writer.put(b"refused at publication").is_err());
    let kept =
        || Ok::<_, model::Error>((writer.left_behind_shards(), disk.list_local_shards()?.len()));
    writer.end_closings()?;
    assert_eq!(kept()?, (1, 1));
    let _lane = OwnOrder::lead(&writer);
    writer.end_closings()?;
    assert_eq!(kept()?, (0, 0));
    // An append abandoned on a published slab goes with that slab's move.
    writer.leave_disks(Default::default(), Default::default());
    let live = writer.put(body)?;
    let published = disk.list_local_shards()?[0].size_bytes;
    let racing = Arc::downgrade(&writer);
    *hook.lock() = Some(Box::new(move || {
        if let Some(fabric) = racing.upgrade() {
            fabric.leave_disks([rep_id(1)].into(), Default::default());
        }
    }));
    assert!(writer.put(b"refused at publication").is_err());
    writer.leave_disks(Default::default(), Default::default());
    writer.end_closings()?;
    let spare = writer.put(&model::ChunkId::from_bytes(body).0)?;
    writer.release(&spare)?;
    writer.seal_active_slab()?;
    assert_eq!(compacted(&writer)?, 2);
    assert_ne!(writer.resolve(&live), live);
    assert_eq!(writer.get_extent_bypass_cache(&live)?.as_ref(), body);
    let after = disk.list_local_shards()?;
    assert!(after.len() == 1 && after[0].size_bytes == published);
    writer.release(&live)?;
    compacted(&writer)?;

    // A repair removes nothing: the old fragment stays, and a repair that
    // returns to its disk writes over it.
    let disks = Arc::new(crate::BlockTransport::new());
    let targets: Vec<_> = (1..=4)
        .map(|n| {
            let (name, image) = (format!("r{n}"), dir.path().join(format!("r{n}.img")));
            disks.open_or_format_disk(rep_id(n), image, MIN_CONTAINER_CAPACITY, &name)?;
            let mut target = owner.targets_snapshot()[0].clone();
            (target.replica, target.node) = (rep_id(n), name.clone());
            (target.pool, target.backing_devices) = (n.to_string().repeat(32), vec![name]);
            Ok(target)
        })
        .collect::<Result<_>>()?;
    let fabric = Arc::new(SlabFabric::new(
        crate::SlabConfig::new(targets.clone()),
        disks.clone(),
    )?);
    let ptr = fabric.put(b"repaired fragment")?;
    fabric.seal_active_slab()?;
    let holders = || {
        let held = fabric.directory().locate(ptr.slab_id);
        let held = held.map(|at| at.shards.iter().map(|s| ReplicaId(s.replica)).collect());
        held.unwrap_or_else(Vec::new)
    };
    let fragments = || crate::ShardTransport::list_local_shards(&*disks);
    let policy = ReconcilePolicy {
        grace_window_secs: 0,
        max_unhealthy_node_bps: 10_000,
        ..Default::default()
    };
    let healer = crate::SelfHealer::with_system_clock(fabric.clone(), policy)?;
    let repair = |down: &[ReplicaId]| -> Result<()> {
        let mut targets = targets.clone();
        for target in &mut targets {
            target.unhealthy = down.contains(&target.replica);
        }
        fabric.update_targets(targets, None)?;
        assert_eq!(healer.sweep()?.stripes_repaired, 1);
        Ok(())
    };
    let (first, written) = (holders(), fragments()?);
    repair(&first[..1])?;
    let moved = holders();
    let mut down = vec![moved[0]];
    let spare = |disk: &ReplicaId| !first.contains(disk) && !moved.contains(disk);
    down.extend(targets.iter().map(|t| t.replica).filter(spare));
    repair(&down)?;
    assert_eq!(holders(), first);
    let after = fragments()?;
    assert!(written.iter().all(|fragment| after.contains(fragment)));
    assert_eq!(
        (after.len(), fabric.left_behind_shards()),
        (written.len() + 1, 2)
    );
    assert_eq!(
        fabric.get_extent_bypass_cache(&ptr)?.as_ref(),
        b"repaired fragment"
    );

    let full = Arc::new(image("full.img")?);
    let _lane = OwnOrder::lead(&full);
    let live = full.put(body)?;
    full.release(&full.put(&model::ChunkId::from_bytes(body).0)?)?;
    full.seal_active_slab()?;
    let mut held = Vec::new();
    while let Ok(p) = full.put(&(held.len() + 1).to_be_bytes()) {
        full.seal_active_slab()?;
        held.push(p);
    }
    assert!(compacted(&full).is_err());
    assert_eq!(full.get_extent_bypass_cache(&live)?.as_ref(), body);
    full.release(&held.pop().unwrap())?;
    assert!(compacted(&full)? >= 2);
    assert_eq!(full.get_extent_bypass_cache(&live)?.as_ref(), body);
    for (i, p) in held.iter().enumerate() {
        assert_eq!(
            full.get_extent_bypass_cache(p)?.as_ref(),
            (i + 1).to_be_bytes()
        );
    }
    full.put(b"writable again")?;
    assert_ne!(full.resolve(&live).slab_id, live.slab_id);
    full.release(&live)?;
    assert_eq!(
        full.cas_index().refcount_of(live.content_id).unwrap_or(0),
        0
    );

    let container = store.block_container();
    let ring = container.ring_wal(volume::block_container::RingLane::MetaWal);
    let mut cfg = crate::SlabConfig::new(owner.targets_snapshot());
    cfg.meta_ring = Some((Arc::clone(ring), container.store_id()));
    let open = |cfg| SlabFabric::new(cfg, Arc::clone(owner.transport()));
    let written = open(cfg.clone())?;
    let first = written.slab_ref(contracts::slab::SlabId(1));
    // Stop after a second append, before its publication.
    let live = written.put(body)?;
    disk.append_stripe(held_by, live.slab_id, index, &[], b"frame", body)?;
    drop(written);
    let reopened = Arc::new(open(cfg.clone())?);
    let next = reopened.slab_ref(contracts::slab::SlabId(1));
    let _lane = OwnOrder::lead(&reopened);
    compacted(&reopened)?;
    assert_eq!(reopened.get_extent_bypass_cache(&live)?.as_ref(), body);
    let after = disk.list_local_shards()?;
    assert_eq!(after.len(), slots.len());
    assert_eq!(after[0].size_bytes, slots[0].size_bytes);
    drop(reopened);
    assert_eq!(
        (next.store, next.generation),
        (first.store, first.generation.next()?)
    );
    cfg.meta_ring = Some((Arc::clone(ring), contracts::slab::StoreId([7; 16])));
    assert!(open(cfg).is_err());
    Ok(())
}

#[cfg(feature = "tier2-slab")]
#[test]
fn a_move_cut_after_any_row_is_read_and_completed() -> Result<()> {
    use contracts::slab::{
        SlabId, SlabPort,
        forward::{PAGE_BYTES, Piece, encode_row, open_bit, open_key, row_key},
    };
    let dir = tempfile::tempdir()?;
    let profile = conditions("one-node".into(), "nvme".into());
    let bodies = [noise(1, 100), noise(2, 100), noise(3, 2000)];
    let open = |cut, bound| {
        crate::SlabFabric::open_embedded_image(
            dir.path().join(format!("{cut}-{bound}.img")),
            volume::block_container::MIN_CONTAINER_CAPACITY,
            None,
        )
    };
    // The second move writes six rows.
    for (cut, bound) in (0..=6).flat_map(|cut| [(cut, false), (cut, true)]) {
        let fabric = Arc::new(open(cut, bound)?);
        let mut targets = fabric.targets_snapshot();
        targets[0].labels = [("disk_class".into(), "nvme".into())].into();
        fabric.update_targets(targets, None)?;
        let order = OwnOrder::lead(&fabric);
        let mut kept = Vec::new();
        for (seed, body) in (10..).zip(&bodies) {
            let dead = noise(seed, 8000);
            let write = || fabric.put_batch(&[body, &dead].map(|b| (&b[..], Default::default())));
            let ptrs = match bound {
                true => {
                    let scope = fabric.prepare_profile_write_scope(&profile)?;
                    crate::slab::with_profile_write_scope(scope, write)?
                }
                false => write()?,
            };
            kept.push(ptrs[0]);
            fabric.release(&ptrs[1])?;
            fabric.seal_active_slab()?;
        }
        compacted(&fabric)?;
        fabric.release(&kept[2])?;
        *order.cut.lock() = Some(cut);
        assert!(compacted(&fabric).is_err());
        for (ptr, body) in kept.iter().zip(&bodies).take(2) {
            assert_eq!(fabric.get_extent_bypass_cache(ptr)?.as_ref(), body);
            let held = fabric.slab_storage_profile(fabric.resolve(ptr).slab_id);
            assert_eq!(held.as_ref(), bound.then_some(&profile));
        }
        fabric.release(&kept[0])?;
        let count = fabric.cas_index().refcount_of(kept[0].content_id);
        assert_eq!(count.unwrap_or(0), 0, "cut {cut}");
        compacted(&fabric)?;
        assert_eq!(
            fabric.get_extent_bypass_cache(&kept[1])?.as_ref(),
            bodies[1]
        );
        fabric.release(&kept[1])?;
        compacted(&fabric)?;
        assert!(
            fabric.transport().list_local_shards()?.is_empty(),
            "cut {cut}"
        );

        // A member that learns of two moves at once takes its entry to the end.
        let live = fabric.put(b"moved twice")?;
        let scope = fabric.prepare_profile_write_scope(&profile)?;
        let twin = crate::slab::with_profile_write_scope(scope, || fabric.put(b"moved twice"))?;
        let [third, first, second] = [999, 1000, 1001].map(|n| fabric.slab_ref(SlabId(n)));
        let row = |source, from, to| {
            let piece = Piece {
                content: live.content_id,
                from,
                to,
                at: 0,
            };
            (row_key((source, from)), Some(encode_row(&[piece])))
        };
        let moves = [
            row(live.slab_id, live.byte_offset, first),
            row(first, 0, second),
            row(twin.slab_id, twin.byte_offset, third),
        ];
        fabric.project_moves(&moves)?;
        fabric.pin_batch(&[live, live])?;
        fabric.release(&live)?;
        // It lets go of the rest only after the order retired every place of both copies.
        let mut gone: Vec<_> = moves.iter().map(|(key, _)| (key.clone(), None)).collect();
        gone.extend(
            [live.slab_id, twin.slab_id, first, second, third].map(|slab| {
                let (page, bit) = open_bit(slab);
                let mut bits = vec![0xff; PAGE_BYTES];
                bits[bit / 8] &= !(1 << (bit % 8));
                (open_key(page), Some(bits))
            }),
        );
        fabric.project_moves(&gone)?;
        let count = || fabric.cas_index().refcount_of(live.content_id);
        assert_eq!(count(), Some(3));
        fabric.release_batch(&[twin, live, live])?;
        assert_eq!(count().unwrap_or(0), 0);
        drop(fabric);
        let count = open(cut, bound)?.cas_index().refcount_of(live.content_id);
        assert_eq!(count.unwrap_or(0), 0);
    }
    Ok(())
}

#[cfg(feature = "tier2-slab")]
type Row = (Vec<u8>, Option<Vec<u8>>);

/// A lane-0 order that only these members project. A cut takes that many rows
/// of the next decision and then fails it.
#[cfg(feature = "tier2-slab")]
#[derive(Default)]
struct OwnOrder {
    members: Vec<std::sync::Weak<crate::SlabFabric>>,
    cut: parking_lot::Mutex<Option<usize>>,
    owners: Vec<contracts::slab::ExtentPtr>,
    shard: u32,
    unled: std::sync::atomic::AtomicBool,
    /// Decisions made whole before `cut` applies.
    skip: parking_lot::Mutex<usize>,
    decided: parking_lot::Mutex<Vec<Row>>,
    /// Runs once, while a retirement is being decided.
    retiring: Hook,
}

#[cfg(feature = "tier2-slab")]
impl OwnOrder {
    fn lead(fabric: &Arc<crate::SlabFabric>) -> Arc<Self> {
        Self::led_by(fabric, Self::default())
    }

    /// The order goes on under `fabric`, which first projects what it decided.
    fn led_by(fabric: &Arc<crate::SlabFabric>, mut order: Self) -> Arc<Self> {
        fabric.project_moves(&order.decided.lock()).unwrap();
        order.members.push(Arc::downgrade(fabric));
        let order = Arc::new(order);
        let lane: Arc<dyn MoveLedger> = order.clone();
        fabric.install_ledger(0, Arc::downgrade(&lane));
        order
    }
}

#[cfg(feature = "tier2-slab")]
impl MoveLedger for OwnOrder {
    fn visit_owners(
        &self,
        visit: &mut dyn FnMut(contracts::slab::ExtentPtr) -> Result<()>,
    ) -> Result<()> {
        self.owners.iter().try_for_each(|&owner| visit(owner))
    }

    fn plan(&self) -> Result<Option<Plan>> {
        if self.unled.load(std::sync::atomic::Ordering::Acquire) {
            return Ok(None);
        }
        let epoch = contracts::slab::publication::Epoch {
            shard: self.shard,
            term: None,
        };
        Ok(Some(Plan {
            epoch,
            configuration: None,
        }))
    }
    fn decide(&self, _: &Plan, rows: &[Write]) -> Result<()> {
        if rows
            .iter()
            .any(|row| row.key == contracts::slab::forward::RETIRED_KEY)
            && let Some(hook) = self.retiring.lock().take()
        {
            hook();
        }
        let mut skip = self.skip.lock();
        let cut = match *skip {
            0 => self.cut.lock().take(),
            _ => {
                *skip -= 1;
                None
            }
        };
        drop(skip);
        let rows = rows.iter().map(|r| (r.key.clone(), r.after.clone()));
        let rows: Vec<_> = rows.take(cut.unwrap_or(usize::MAX)).collect();
        self.decided.lock().extend(rows.iter().cloned());
        for member in self.members.iter().filter_map(std::sync::Weak::upgrade) {
            member.project_moves(&rows)?;
        }
        match cut {
            Some(_) => Err(model::Error::Conflict("cut".into())),
            None => Ok(()),
        }
    }
    fn closed(&self) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }
}

#[cfg(feature = "tier2-slab")]
type Hook = Arc<parking_lot::Mutex<Option<Box<dyn FnOnce() + Send>>>>;

/// The newcomer's own disk answers as `rep_id(id)`; every other replica is a peer's.
#[cfg(feature = "tier2-slab")]
struct Newcomer {
    /// Runs once, inside the next append or read.
    on_io: Hook,
    id: u8,
    own: Arc<dyn crate::ShardTransport>,
    peer: Arc<dyn crate::ShardTransport>,
    lies: Arc<parking_lot::Mutex<Lies>>,
}

/// What the peer's disk refuses, leaves out or answers wrongly.
#[cfg(feature = "tier2-slab")]
#[derive(Default)]
struct Lies {
    /// Takes no append.
    refuses: bool,
    /// Lists nothing.
    silent: bool,
    hidden: Vec<SlabRef>,
    rebound: Option<SlabRef>,
    long: Option<Long>,
    /// The peer has not projected any seal.
    unsealed: bool,
    /// The peer serves as many surveys as it takes.
    busy: bool,
}

/// More slabs than a disk here can hold, each shown as one real slab is.
#[cfg(feature = "tier2-slab")]
struct Long {
    shown: crate::slab::format::SlabDescribePayload,
    ids: std::collections::BTreeSet<SlabRef>,
    /// Pages still answered before the list goes silent.
    pages: Option<usize>,
    /// A slab no holder answers for.
    mute: Option<SlabRef>,
    /// A slab shown with two lines of one stripe that differ.
    torn: Option<SlabRef>,
    described: std::collections::BTreeMap<SlabRef, u32>,
    /// What one disk says instead; `false` is no answer.
    answer: fn(ReplicaId, &mut crate::slab::format::SlabDescribePayload) -> bool,
}

#[cfg(feature = "tier2-slab")]
impl Newcomer {
    fn new(
        id: u8,
        own: &Arc<dyn crate::ShardTransport>,
        peer: Arc<dyn crate::ShardTransport>,
    ) -> Self {
        Self {
            on_io: Default::default(),
            id,
            own: Arc::clone(own),
            peer,
            lies: Default::default(),
        }
    }
    fn route(&self, replica: ReplicaId) -> (&dyn crate::ShardTransport, ReplicaId) {
        if replica == rep_id(self.id) {
            (&*self.own, rep_id(1))
        } else {
            (&*self.peer, replica)
        }
    }
}

#[cfg(feature = "tier2-slab")]
impl contracts::slab::SlabShardIo for Newcomer {
    fn append_stripe(
        &self,
        replica: ReplicaId,
        slab: SlabRef,
        shard: u8,
        segment: &[u8],
        stripe: &[u8],
        data: &[u8],
    ) -> Result<u64> {
        if let Some(hook) = self.on_io.lock().take() {
            hook();
        }
        if replica != rep_id(self.id) && self.lies.lock().refuses {
            return Err(model::Error::Io(std::io::Error::other("refused")));
        }
        let (disk, replica) = self.route(replica);
        disk.append_stripe(replica, slab, shard, segment, stripe, data)
    }
    fn read_range(
        &self,
        replica: ReplicaId,
        slab: SlabRef,
        shard: u8,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>> {
        let (disk, replica) = self.route(replica);
        if let Some(hook) = self.on_io.lock().take() {
            hook();
        }
        disk.read_range(replica, slab, shard, offset, len)
    }
    fn repair_range(
        &self,
        replica: ReplicaId,
        slab: SlabRef,
        shard: u8,
        offset: u64,
        data: &[u8],
    ) -> Result<()> {
        let (disk, replica) = self.route(replica);
        disk.repair_range(replica, slab, shard, offset, data)
    }
}

#[cfg(feature = "tier2-slab")]
impl crate::ShardTransport for Newcomer {
    fn delete_shard(&self, replica: ReplicaId, slab: SlabRef, shard: u8) -> Result<u64> {
        let (disk, replica) = self.route(replica);
        disk.delete_shard(replica, slab, shard)
    }
    fn list_local_shards(&self) -> Result<Vec<crate::slab::transport::LocalSlabShard>> {
        self.own.list_local_shards()
    }
    fn is_local_disk(&self, replica: ReplicaId) -> bool {
        replica == rep_id(self.id)
    }
    fn describe_slab(
        &self,
        replica: ReplicaId,
        slab: SlabRef,
    ) -> Result<Option<crate::slab::format::SlabDescribePayload>> {
        let lies = replica == rep_id(3);
        let away = replica != rep_id(self.id);
        if let Some(long) = &mut self.lies.lock().long
            && away
            && long.ids.contains(&slab)
        {
            if long.mute == Some(slab) {
                return Err(model::Error::Io(std::io::Error::other("refused")));
            }
            *long.described.entry(slab).or_default() += 1;
            let mut found = long.shown.clone();
            found.location.slab_id = slab;
            for stripe in &mut found.stripes {
                stripe.frame.header.slab_id = slab;
            }
            if long.torn == Some(slab) {
                let mut other = found.stripes[0].clone();
                other.frame.header.payload_bytes += 1;
                found.stripes.push(other);
            }
            if !(long.answer)(replica, &mut found) {
                return Err(model::Error::Io(std::io::Error::other("refused")));
            }
            return Ok(Some(found));
        }
        let (disk, replica) = self.route(replica);
        let mut found = disk.describe_slab(replica, slab)?;
        if let Some(found) = &mut found
            && lies
            && self.lies.lock().rebound == Some(slab)
        {
            found.binding = crate::slab::format::SlabBinding::General;
        }
        Ok(found)
    }
    fn survey_slab(&self, replica: ReplicaId, slab: SlabRef) -> Result<crate::slab::Answer> {
        let away = replica != rep_id(self.id);
        if away && self.lies.lock().busy {
            return Ok(crate::slab::Answer::Busy);
        }
        let sealed = if !away {
            let (disk, replica) = self.route(replica);
            let crate::slab::Answer::Held(held) = disk.survey_slab(replica, slab)? else {
                return Ok(crate::slab::Answer::Busy);
            };
            held.sealed
        } else {
            !self.lies.lock().unsealed
        };
        let found = self.describe_slab(replica, slab)?;
        Ok(crate::slab::Answer::Held(crate::slab::Survey {
            sealed,
            found,
        }))
    }
    /// One entry a page, always beside one the last page ended with.
    fn list_slabs(&self, replica: ReplicaId, after: SlabRef) -> Result<Vec<SlabRef>> {
        let (disk, replica) = self.route(replica);
        let mut lies = self.lies.lock();
        if let Some(long) = &mut lies.long {
            use std::ops::Bound::{Excluded, Unbounded};
            if long.pages == Some(0) {
                return Err(model::Error::Io(std::io::Error::other("refused")));
            }
            let above = long.ids.range((Excluded(after), Unbounded));
            let page: Vec<_> = above
                .take(contracts::slab::SLAB_LIST_PAGE)
                .copied()
                .collect();
            long.pages = long.pages.map(|left| left - usize::from(!page.is_empty()));
            return Ok(page);
        }
        if lies.silent {
            return Err(model::Error::Io(std::io::Error::other("refused")));
        }
        let mut page = disk.list_slabs(replica, after)?;
        page.retain(|slab| !lies.hidden.contains(slab));
        page.truncate(1);
        page.push(after);
        Ok(page)
    }
}

#[cfg(feature = "tier2-slab")]
#[test]
fn a_newcomer_proves_a_body_only_once_its_own_disk_holds_it() -> Result<()> {
    use crate::{BodyRefusal, SlabFabric};
    use contracts::slab::{ExtentPtr, SlabPort};

    let dir = tempfile::tempdir()?;
    let size = volume::block_container::MIN_CONTAINER_CAPACITY;
    let open = |name| SlabFabric::open_embedded_image(dir.path().join(name), size, None);
    let (old, new) = (open("old.img")?, open("new.img")?);
    let ptr = old.put(b"held fragment")?;
    old.seal_active_slab()?;
    let shard = old.transport().list_local_shards()?[0].clone();
    let transport = Newcomer::new(2, new.transport(), Arc::clone(old.transport()));
    let mut inventory = old.targets_snapshot();
    let mut entering = inventory[0].clone();
    (entering.replica, entering.node) = (rep_id(2), "new".into());
    (entering.pool, entering.backing_devices) = ("2".repeat(32), vec!["new".into()]);
    inventory.push(entering);
    let joined = Arc::new(transport);
    let cfg = crate::SlabConfig::new(inventory.clone());
    let joined_fabric = SlabFabric::new(cfg, joined.clone())?;
    let prove = |ptr| {
        let replaced = [(shard.replica, rep_id(2))].into();
        let mut proof = joined_fabric.member_proof(replaced, Default::default())?;
        proof.prove(ptr)?;
        proof.validate()
    };
    let refused = |ptr| matches!(prove(ptr), Err(e) if BodyRefusal::of(&e).is_some_and(|r| r.slab == ptr.slab_id));
    let other = ExtentPtr {
        slab_id: SlabRef {
            generation: ptr.slab_id.generation.next()?,
            ..ptr.slab_id
        },
        ..ptr
    };
    assert!(refused(other));
    // Fetched from the replaced member, then held without it.
    prove(ptr)?;
    joined_fabric.get_extent_bypass_cache(&ptr)?;
    old.transport()
        .delete_shard(shard.replica, ptr.slab_id, shard.shard_index)?;
    prove(ptr)?;
    // The written disk is gone: a read and the next newcomer find the holder.
    let held = joined_fabric.get_extent_bypass_cache(&ptr)?;
    assert_eq!(&held[..], b"held fragment");
    let next = Newcomer::new(3, open("next.img")?.transport(), joined.clone());
    let mut inventory_next = inventory[..1].to_vec();
    inventory_next[0].replica = rep_id(3);
    let next = SlabFabric::new(crate::SlabConfig::new(inventory_next), Arc::new(next))?;
    let replaced = [(shard.replica, rep_id(3))].into();
    next.member_proof(replaced, [rep_id(2)].into())?
        .prove(ptr)?;
    // A holder nobody accounts for refuses the proof, never a silent pass.
    let fabric = |replica| -> Result<SlabFabric> {
        let mut targets = old.targets_snapshot();
        targets[0].replica = replica;
        let transport = Newcomer::new(2, new.transport(), Arc::clone(old.transport()));
        SlabFabric::new(crate::SlabConfig::new(targets), Arc::new(transport))
    };
    let alone = fabric(rep_id(2))?;
    let unknown = alone
        .member_proof(Default::default(), Default::default())?
        .prove(ptr);
    assert!(BodyRefusal::of(&unknown.unwrap_err()).is_some_and(|r| r.shard.is_some()));
    // A leaving disk takes nothing new, not even into the open slab.
    let targets = inventory.clone();
    let hook = Hook::default();
    let pair = |fault_tolerance| {
        let transport = Newcomer {
            on_io: hook.clone(),
            ..Newcomer::new(2, new.transport(), Arc::clone(old.transport()))
        };
        let mut config = crate::SlabConfig::new(targets.clone());
        config.fault_tolerance = fault_tolerance;
        SlabFabric::new(config, Arc::new(transport))
    };
    let strict = pair(1)?;
    strict.block_placement();
    strict.leave_disks([shard.replica].into(), Default::default());
    assert!(strict.is_placement_blocked());
    strict.update_targets(targets.clone(), None)?;
    assert!(strict.put(b"one disk is no pair").is_err());
    // A disk that its member node does not list yet takes nothing either.
    let listed = |disk| [("new".to_owned(), [disk].into())].into();
    strict.leave_disks(Default::default(), listed(rep_id(3)));
    assert!(strict.put(b"an unlisted disk").is_err());
    strict.leave_disks(Default::default(), listed(rep_id(2)));
    strict.put(b"a listed disk")?;
    let joint = Arc::new(pair(0)?);
    let placed = |body: &[u8]| -> Result<_> {
        let ptr = joint.put(body)?;
        let location = joint.directory().locate(ptr.slab_id);
        let disks = location.map(|l| l.shards.iter().map(|s| s.replica).collect::<Vec<_>>());
        Ok((ptr.slab_id, disks))
    };
    let before = placed(b"before the joint entry")?;
    // Planned on both disks, published after one of them left: refused.
    let (racing, leaving) = (Arc::downgrade(&joint), shard.replica);
    *hook.lock() = Some(Box::new(move || {
        if let Some(fabric) = racing.upgrade() {
            fabric.leave_disks([leaving].into(), Default::default());
        }
    }));
    assert!(joint.put(b"planned before the joint entry").is_err());
    let after = placed(b"during the joint phase")?;
    assert_eq!(before.1, Some(vec![shard.replica.0, rep_id(2).0]));
    assert_eq!(after.1, Some(vec![rep_id(2).0]));
    assert_ne!(before.0, after.0);
    // Absent only when every holder answered.
    assert!(matches!(
        joined_fabric.get_extent_bypass_cache(&other),
        Err(model::Error::NotFound)
    ));
    let silent = fabric(rep_id(7))?.get_extent_bypass_cache(&other);
    assert!(matches!(silent, Err(model::Error::OutcomeUnknown(_))));
    // One changed byte on its own disk is another body.
    let held = new.transport().describe_slab(rep_id(1), ptr.slab_id)?;
    let at = held.ok_or(model::Error::NotFound)?.stripes[0].disk_offset;
    new.transport()
        .repair_range(rep_id(1), ptr.slab_id, shard.shard_index, at, b"X")?;
    assert!(refused(ptr));
    // The replaced member releases a shard only once every lane names one known
    // voter disk and that disk shows the stripe; a body published before and
    // ordered later is taken over first. Mirrored slabs above stay.
    let early = old.put(b"proven at the change")?;
    let late = old.put(b"published before, ordered after")?;
    old.seal_active_slab()?;
    assert_eq!(early.slab_id, late.slab_id);
    prove(early)?;
    let retiring = Newcomer::new(1, old.transport(), joined);
    let retiring = SlabFabric::new(crate::SlabConfig::new(inventory), Arc::new(retiring))?;
    let lane = |replaced, holder, listed| {
        let store = contracts::slab::StoreId([2; 16]);
        contracts::replication::Configuration {
            order: 2,
            final_order: Some(2),
            voters: [(rep_id(2), store)].into(),
            disks: [(rep_id(2), [(listed, store)].into())].into(),
            joint: Default::default(),
            learners: Default::default(),
            retiring: None,
            retired: [rep_id(1)].into(),
            replaced: [(replaced, holder)].into(),
        }
    };
    let release = |lanes: &[_]| retiring.release_replaced(lanes);
    let done = lane(shard.replica, rep_id(2), rep_id(2));
    let pending = lane(rep_id(9), rep_id(2), rep_id(2));
    assert_eq!(release(&[done.clone(), pending])?, 0);
    let unknown = lane(shard.replica, rep_id(8), rep_id(2));
    assert_eq!(release(&[unknown])?, 0);
    let silent = lane(shard.replica, rep_id(7), rep_id(7));
    assert_eq!(release(&[silent])?, 0);
    assert_eq!(release(std::slice::from_ref(&done))?, 0);
    prove(late)?;
    // Both a corrupt successor payload and an incomplete source listing keep the original.
    let successor = new.transport();
    let at = successor
        .describe_slab(rep_id(1), late.slab_id)?
        .unwrap()
        .stripes[0]
        .disk_offset;
    let saved = successor.read_range(rep_id(1), late.slab_id, 0, at, 1)?;
    successor.repair_range(rep_id(1), late.slab_id, 0, at, &[!saved[0]])?;
    assert_eq!(release(std::slice::from_ref(&done))?, 0);
    successor.repair_range(rep_id(1), late.slab_id, 0, at, &saved)?;
    let held = old.transport().describe_slab(rep_id(1), late.slab_id)?;
    let stripes = held.ok_or(model::Error::NotFound)?.stripes;
    let frame = stripes[0].disk_offset + u64::from(stripes[0].frame.header.shard_bytes) + 4;
    let write = |byte: &[u8]| {
        old.transport()
            .repair_range(rep_id(1), late.slab_id, 0, frame, byte)
    };
    let intact = old
        .transport()
        .read_range(rep_id(1), late.slab_id, 0, frame, 1)?;
    write(&[!intact[0]])?;
    assert_eq!(release(std::slice::from_ref(&done))?, 0);
    write(&intact)?;
    assert_eq!(release(&[done])?, 1);
    Ok(())
}

#[cfg(feature = "tier2-slab")]
#[test]
fn a_put_refused_for_wal_room_leaves_nothing_behind() -> Result<()> {
    use crate::SlabFabric;
    use contracts::slab::{ContentId, SlabPort};

    let dir = tempfile::tempdir()?;
    let size = volume::block_container::MIN_CONTAINER_CAPACITY;
    let open = || SlabFabric::open_embedded_image(dir.path().join("slab.img"), size, None);
    // Indexed bytes, and the references held in the slab of the chunk every put shares.
    let held = |f: &SlabFabric| {
        let cas = f.cas_index();
        let entry = cas.inspect_entry(ContentId::from_bytes(&[7; 96]));
        let refs = entry.and_then(|(_, _, slab)| cas.slab_live_extents(slab));
        (cas.live_bytes(), cas.total_bytes(), refs.unwrap_or(0))
    };
    let put = |f: &SlabFabric, i: u32| {
        let new = (0..64u32).map(|j| [i.to_le_bytes(), j.to_le_bytes()].concat().repeat(12));
        let chunks: Vec<_> = std::iter::once(vec![7; 96]).chain(new).collect();
        let slices: Vec<_> = chunks
            .iter()
            .map(|c| (&c[..], Default::default()))
            .collect();
        f.put_batch(&slices)
    };
    let (fabric, mut i, mut last) = (open()?, 0, Vec::new());
    let mut accepted = held(&fabric);
    let refused = loop {
        match put(&fabric, i) {
            Ok(ptrs) => (last, accepted) = (ptrs, held(&fabric)),
            Err(error) => break error,
        }
        i += 1;
    };
    assert!(matches!(refused, Error::ResourceExhausted(_)), "{refused}");
    assert_eq!(held(&fabric), accepted);
    let used = fabric.meta_wal_used_bytes();
    for retry in 1..9 {
        assert!(put(&fabric, i + retry).is_err());
    }
    assert_eq!(
        (held(&fabric), fabric.meta_wal_used_bytes()),
        (accepted, used)
    );
    // Releases are what make room, so they do not wait for it.
    fabric.release_batch(&last[..1])?;
    accepted = held(&fabric);
    drop(fabric);
    assert_eq!(held(&open()?), accepted);
    Ok(())
}

#[cfg(feature = "tier2-slab")]
#[test]
fn a_new_primary_moves_each_slab_only_under_its_own_binding() -> Result<()> {
    use crate::{BlockTransport, SlabFabric, slab::with_profile_write_scope};
    use contracts::{
        ops::{StorageProfile, StorageProtectionPolicy},
        slab::SlabPort,
    };
    use std::collections::{BTreeMap, BTreeSet};
    use volume::block_container::{MIN_CONTAINER_CAPACITY, RingLane};

    let dir = tempfile::tempdir()?;
    let disks = |numbers: &[u8]| -> Result<_> {
        let (transport, mut stores) = (BlockTransport::new(), Vec::new());
        for &n in numbers {
            let (name, limits) = (format!("{n}.img"), volume::Limits::default());
            let size = MIN_CONTAINER_CAPACITY;
            let store = crate::test_support::create_store(dir.path(), &name, size, limits)?;
            transport.register_container(rep_id(n), store.block_container());
            stores.push(store);
        }
        let container = stores[0].block_container();
        let ring = Arc::clone(container.ring_wal(RingLane::MetaWal));
        let log = (ring, container.store_id());
        let transport: Arc<dyn crate::ShardTransport> = Arc::new(transport);
        Ok((transport, log, stores))
    };
    // The writer's bodies all lie on the two disks of the peer.
    let (own, peer) = (disks(&[1])?, disks(&[2, 3])?);
    // The largest profile there is, and the revision that replaced it.
    let name = |n: usize| format!("{n:0>128}");
    let first = StorageProfile {
        required_tags: (2..34).map(|n| (name(n), name(n))).collect(),
        strict_tier: true,
        protection: StorageProtectionPolicy::Replicated {
            factor: 2,
            write_quorum: 2,
        },
        min_distinct_nodes: Some(2),
        updated_at_ms: u64::MAX,
        ..conditions(name(0), name(1))
    };
    let next = StorageProfile {
        revision: 2,
        required_tags: Default::default(),
        ..first.clone()
    };
    let image = dir.path().join("target.img");
    let image = SlabFabric::open_embedded_image(image, MIN_CONTAINER_CAPACITY, None)?;
    let targets = [1, 2, 3].map(|n| {
        let mut target = image.targets_snapshot()[0].clone();
        (target.replica, target.node) = (rep_id(n), format!("n{n}"));
        (target.pool, target.backing_devices) = (n.to_string().repeat(32), vec![format!("d{n}")]);
        target.labels = first.required_tags.clone();
        target.labels.extend([("disk_class".into(), name(1))]);
        target
    });
    let open = |targets: &[_], log: &(_, _), disks| -> Result<Arc<SlabFabric>> {
        let mut config = crate::SlabConfig::new(targets.to_vec());
        config.meta_ring = Some(log.clone());
        Ok(Arc::new(SlabFabric::new(config, disks)?))
    };
    let put = |fabric: &SlabFabric, profile: Option<&StorageProfile>, bodies: &[&[u8]]| {
        let chunks: Vec<_> = bodies.iter().map(|b| (*b, Default::default())).collect();
        let write = || fabric.put_batch(&chunks);
        let ptrs = match profile {
            Some(p) => with_profile_write_scope(fabric.prepare_profile_write_scope(p)?, write)?,
            None => write()?,
        };
        fabric.seal_active_slab()?;
        Ok::<_, model::Error>(ptrs)
    };

    // One content in three places, each beside more bytes nobody refers to, and
    // a bound and a general slab that nothing refers to at all.
    let writer = open(&targets[1..], &peer.1, Arc::clone(&peer.0))?;
    let live = noise(1, 3000);
    let (mut kept, mut gone) = (Vec::new(), Vec::new());
    for (seed, profile) in (10..).zip([Some(&first), Some(&next), None]) {
        let ptrs = put(&writer, profile, &[&live, &noise(seed, 9000)])?;
        writer.release(&ptrs[1])?;
        kept.push(ptrs[0]);
    }
    for (seed, profile) in (20..).zip([Some(&first), None]) {
        let ptrs = put(&writer, profile, &[&noise(seed, 5000)])?;
        writer.release(&ptrs[0])?;
        gone.push(ptrs[0].slab_id);
    }

    let joined = Newcomer::new(1, &own.0, Arc::clone(&peer.0));
    let (lies, joined) = (Arc::clone(&joined.lies), Arc::new(joined));
    let node = open(&targets, &own.1, joined.clone())?;
    // A follower counts a second copy in its own place, a takeover the others.
    node.pin(&kept[1])?;
    let order = OwnOrder {
        members: vec![Arc::downgrade(&writer)],
        owners: kept.clone(),
        ..Default::default()
    };
    let order = OwnOrder::led_by(&node, order);
    node.restore_body_counts()?;
    node.restore_body_counts()?;
    let index = |node: &SlabFabric| {
        let cas = node.cas_index();
        let count = cas.refcount_of(kept[0].content_id).unwrap_or(0);
        (count, cas.total_bytes(), cas.live_bytes())
    };
    let read = |node: &SlabFabric| {
        for ptr in &kept {
            assert_eq!(node.get_extent_bypass_cache(ptr).unwrap().as_ref(), live);
        }
    };
    let shared = |node: &SlabFabric| -> Result<()> {
        let hit = node.put(&live)?;
        assert_eq!(hit, node.resolve(&kept[2]));
        node.release(&hit)
    };
    // Fragments on every disk, by slab.
    let slots = || -> Result<BTreeMap<SlabRef, usize>> {
        let mut slots = BTreeMap::new();
        for disks in [&own.0, &peer.0] {
            for shard in disks.list_local_shards()? {
                *slots.entry(shard.slab_id).or_default() += 1;
            }
        }
        Ok(slots)
    };
    let sweep = |node: &SlabFabric| -> Result<_> {
        let mut held = BTreeMap::new();
        node.compact_page(&mut Default::default(), usize::MAX, &mut held)?;
        Ok(held)
    };
    assert_eq!(index(&node), (3, None, 9000));

    // No list, a holder that names another binding, and a pin: only the
    // general slab moves, and only its copy answers for another write.
    lies.lock().silent = true;
    lies.lock().rebound = Some(kept[0].slab_id);
    shared(&node)?;
    let mut pin = node.member_proof(Default::default(), Default::default())?;
    pin.prove(kept[1])?;
    assert_eq!(sweep(&node)?.get("slab_pin"), Some(&9000));
    assert_eq!(index(&node), (3, None, 9000));
    let at = |node: &SlabFabric| -> Vec<_> { kept.iter().map(|p| node.resolve(p)).collect() };
    assert_eq!(at(&node)[..2], kept[..2]);
    assert_ne!(at(&node)[2], kept[2]);
    assert!(gone.iter().all(|slab| slots().unwrap()[slab] == 2));
    shared(&node)?;
    drop(pin);

    // A stop before the first decision keeps every place over a restart.
    *lies.lock() = Lies {
        hidden: gone.clone(),
        ..Default::default()
    };
    read(&node);
    let before = at(&node);
    *order.cut.lock() = Some(0);
    assert!(sweep(&node).is_err());
    let reopen = |node: Arc<SlabFabric>, order: Arc<OwnOrder>| -> Result<_> {
        drop(node);
        let node = open(&targets, &own.1, joined.clone())?;
        let order = OwnOrder {
            members: vec![Arc::downgrade(&writer)],
            owners: kept.clone(),
            decided: order.decided.lock().clone().into(),
            ..Default::default()
        };
        let order = OwnOrder::led_by(&node, order);
        node.restore_body_counts()?;
        Ok((node, order))
    };
    let (node, order) = reopen(node, order)?;
    assert_eq!(at(&node), before);
    // What it only read before is not known again until a pass asks for it.
    assert_eq!(index(&node), (3, None, 9000));
    let bound = |node: &SlabFabric| -> Vec<_> {
        let slabs = at(node).into_iter().map(|p| p.slab_id);
        slabs.map(|slab| node.slab_storage_profile(slab)).collect()
    };
    let bindings = [Some(first.clone()), Some(next.clone()), None];

    // Where its conditions are not met a slab stays; the others go on.
    let mut plain = targets.to_vec();
    for target in &mut plain[1..] {
        target.labels.retain(|tag, _| tag == "disk_class");
    }
    node.update_targets(plain, None)?;
    assert_eq!(sweep(&node)?.get("placement"), Some(&9000));
    assert_eq!(at(&node)[0], kept[0]);
    assert_ne!(at(&node)[1], kept[1]);
    assert_eq!(index(&node), (3, Some(12_000 + 2 * 3000), 9000));
    assert_eq!(bound(&node), bindings);
    assert!(gone.iter().all(|slab| slots().unwrap()[slab] == 2));
    read(&node);

    // Met again and listed in full, only what is referred to is left.
    node.update_targets(targets.to_vec(), None)?;
    *lies.lock() = Default::default();
    assert_eq!(sweep(&node)?.get("placement"), None);
    let (node, _order) = reopen(node, order)?;
    // Two copies as bound, and what three disks give a general slab.
    let slabs = at(&node).into_iter().map(|p| p.slab_id);
    let left: BTreeMap<_, _> = slabs.zip([2, 2, 3]).collect();
    assert_eq!((left.len(), slots()?), (3, left));
    // Proven only once the new primary has read the lists again.
    assert_eq!(index(&node), (3, None, 9000));
    sweep(&node)?;
    assert_eq!(index(&node), (3, Some(9000), 9000));
    assert_eq!(bound(&node), bindings);
    shared(&node)?;
    read(&node);

    // A bound write that misses its quorum is no write, and leaves nothing.
    lies.lock().refuses = true;
    assert!(put(&node, Some(&first), &[&noise(30, 3000)]).is_err());
    assert_eq!(index(&node), (3, Some(9000), 9000));
    lies.lock().refuses = false;
    let empty = |ptrs: &[_]| -> Result<()> {
        node.release_batch(ptrs)?;
        sweep(&node)?;
        node.end_closings()?;
        assert_eq!((index(&node), slots()?), ((0, Some(0), 0), BTreeMap::new()));
        Ok(())
    };
    writer.release_batch(&kept)?;
    empty(&kept)?;
    // Where a slot is full it goes on in another slab of the same binding.
    let large: Vec<_> = (31..36).map(|seed| noise(seed, 300_000)).collect();
    let chunks: Vec<_> = large.iter().map(|body| &body[..]).collect();
    let ptrs = put(&node, Some(&first), &chunks)?;
    let slabs: BTreeSet<_> = ptrs.iter().map(|ptr| ptr.slab_id).collect();
    assert!(slabs.len() > 1);
    for slab in slabs {
        assert_eq!(node.slab_storage_profile(slab).as_ref(), Some(&first));
        assert_eq!(slots()?[&slab], 2);
    }
    for (ptr, body) in ptrs.iter().zip(&large) {
        assert_eq!(node.get_extent_bypass_cache(ptr)?.as_ref(), body);
    }
    empty(&ptrs)?;
    // A log that names a second binding for one slab is refused.
    put(&node, Some(&first), &[&live])?;
    drop(node);
    let ring = &own.1.0;
    let other = ring.replay()?.into_iter().rev().find_map(|(_, mut frame)| {
        let id = first.profile_id.as_bytes();
        let at = frame.windows(id.len()).position(|held| held == id)?;
        frame[at] = b'1';
        Some(frame)
    });
    ring.append_frame(&other.unwrap())?;
    let refused = open(&targets, &own.1, joined).err().unwrap().to_string();
    assert!(refused.contains("under two bindings"), "{refused}");
    Ok(())
}

/// A new primary with its own disk, beside a peer whose list is as long as asked.
#[cfg(feature = "tier2-slab")]
struct Rig {
    _dir: tempfile::TempDir,
    own: Disk,
    targets: Vec<placement::replication::ReplicaTarget>,
    lies: Arc<parking_lot::Mutex<Lies>>,
    peer: Disk,
    /// A pointer into the one real slab every listed one is shown as.
    ptr: contracts::slab::ExtentPtr,
}

#[cfg(feature = "tier2-slab")]
type Disk = (
    Arc<dyn crate::ShardTransport>,
    (
        Arc<volume::block_container::RingWal>,
        contracts::slab::StoreId,
    ),
    Arc<volume::Store>,
);

/// Stored bytes each listed slab shows.
#[cfg(feature = "tier2-slab")]
const SHOWN: u64 = 700;

#[cfg(feature = "tier2-slab")]
impl Rig {
    fn new(count: u64, shown: u64) -> Result<Self> {
        use crate::{BlockTransport, SlabFabric};
        use contracts::slab::SlabPort;
        use volume::block_container::{MIN_CONTAINER_CAPACITY, RingLane};

        let dir = tempfile::tempdir()?;
        let disk = |name: &str, n: u8, size: u64| -> Result<Disk> {
            let limits = volume::Limits::default();
            let store = crate::test_support::create_store(dir.path(), name, size, limits)?;
            let transport = BlockTransport::new();
            transport.register_container(rep_id(n), store.block_container());
            let container = store.block_container();
            let ring = Arc::clone(container.ring_wal(RingLane::MetaWal));
            let log = (ring, container.store_id());
            Ok((Arc::new(transport), log, store))
        };
        let (own, peer) = (disk("own.img", 1, 4 << 30)?, disk("peer.img", 2, 1 << 30)?);
        let image = dir.path().join("target.img");
        let image = SlabFabric::open_embedded_image(image, MIN_CONTAINER_CAPACITY, None)?;
        let targets: Vec<_> = [1u8, 2]
            .map(|i| {
                let mut target = image.targets_snapshot()[0].clone();
                (target.replica, target.node) = (rep_id(i), format!("n{i}"));
                (target.pool, target.backing_devices) =
                    (i.to_string().repeat(32), vec![format!("d{i}")]);
                target
            })
            .into();
        let mut config = crate::SlabConfig::new(targets[1..].to_vec());
        config.meta_ring = Some(peer.1.clone());
        let writer = SlabFabric::new(config, Arc::clone(&peer.0))?;
        let ptr = writer.put(&noise(9, SHOWN as usize))?;
        writer.seal_active_slab()?;
        let mut held = writer.transport().describe_slab(rep_id(2), ptr.slab_id)?;
        let held = held.as_mut().ok_or(model::Error::NotFound)?;
        for stripe in &mut held.stripes {
            stripe.frame.header.payload_bytes = shown as u32;
        }
        let long = Long {
            shown: held.clone(),
            ids: Default::default(),
            pages: None,
            mute: None,
            torn: None,
            described: Default::default(),
            answer: |_, _| true,
        };
        let lies = Lies {
            long: Some(long),
            ..Default::default()
        };
        let rig = Self {
            _dir: dir,
            own,
            targets,
            lies: Arc::new(parking_lot::Mutex::new(lies)),
            peer,
            ptr,
        };
        rig.lengthen(count);
        Ok(rig)
    }

    fn id(&self, index: u64) -> SlabRef {
        SlabRef {
            slot: contracts::slab::SlabId(self.ptr.slab_id.slot.0 + 1000 + index),
            ..self.ptr.slab_id
        }
    }

    /// The peer lists `count` slabs.
    fn lengthen(&self, count: u64) {
        let ids = (0..count).map(|i| self.id(i));
        self.long(|long| long.ids.extend(ids));
    }

    fn open(&self, change: impl FnOnce(&mut crate::SlabConfig)) -> Result<Arc<crate::SlabFabric>> {
        let mut node = Newcomer::new(1, &self.own.0, Arc::clone(&self.peer.0));
        node.lies = Arc::clone(&self.lies);
        let mut config = crate::SlabConfig::new(self.targets.clone());
        config.meta_ring = Some(self.own.1.clone());
        change(&mut config);
        Ok(Arc::new(crate::SlabFabric::new(config, Arc::new(node))?))
    }

    /// Opened and taken over, going on with what `decided` holds.
    fn lead(
        &self,
        change: impl FnOnce(&mut crate::SlabConfig),
        decided: Vec<Row>,
    ) -> Result<(Arc<crate::SlabFabric>, Arc<OwnOrder>)> {
        let node = self.open(change)?;
        let order = OwnOrder {
            decided: decided.into(),
            ..Default::default()
        };
        let order = OwnOrder::led_by(&node, order);
        node.restore_body_counts()?;
        Ok((node, order))
    }

    fn long<T>(&self, with: impl FnOnce(&mut Long) -> T) -> T {
        with(self.lies.lock().long.as_mut().expect("a long list"))
    }

    /// A pointer into the `index`th listed slab.
    fn listed(&self, index: u64) -> contracts::slab::ExtentPtr {
        contracts::slab::ExtentPtr {
            slab_id: self.id(index),
            ..self.ptr
        }
    }
}

/// A pass that reads the lists and weighs no slab.
#[cfg(feature = "tier2-slab")]
fn looked(node: &crate::SlabFabric) -> Result<Option<u64>> {
    node.compact_page(&mut Default::default(), 0, &mut Default::default())?;
    Ok(node.cas_index().total_bytes())
}

/// Put one body into its own slab: the pointer and the bytes it recorded.
#[cfg(feature = "tier2-slab")]
fn own_put(node: &crate::SlabFabric, seed: u8) -> Result<(contracts::slab::ExtentPtr, u64)> {
    use contracts::slab::SlabPort;
    let ptr = node.put(&noise(seed, SHOWN as usize))?;
    node.seal_active_slab()?;
    let stripes = node.directory().slab_stripes(ptr.slab_id);
    let bytes = stripes.iter().map(|s| u64::from(s.header.payload_bytes));
    Ok((ptr, bytes.sum()))
}

#[cfg(feature = "tier2-slab")]
#[test]
fn a_long_peer_list_takes_no_log_room_and_proves_usage_only_when_read() -> Result<()> {
    use contracts::slab::SlabPort;

    let rig = Rig::new(43_780, SHOWN)?;
    let (node, order) = rig.lead(|_| {}, Vec::new())?;
    let total = |node: &crate::SlabFabric| node.cas_index().total_bytes();
    let sum = || rig.long(|long| long.described.values().sum::<u32>());
    let unlogged = |node: &crate::SlabFabric| -> Result<_> {
        let used = node.meta_wal_used_bytes();
        loop {
            let before = sum();
            looked(node)?;
            assert!(sum() - before <= 512, "a page asks about a bounded number");
            if sum() == before {
                break;
            }
        }
        assert_eq!(node.meta_wal_used_bytes(), used, "a list takes no log room");
        Ok(node.cas_index().total_bytes())
    };
    let asked = |times| rig.long(|long| long.described.values().filter(|&&n| n == times).count());
    assert_eq!(total(&node), None, "before the first pass");
    let (held, mut own) = own_put(&node, 1)?;
    // Silent part way: nothing is proven, and writes and reads go on.
    rig.long(|long| long.pages = Some(3));
    assert_eq!(unlogged(&node)?, None);
    let (other, more) = own_put(&node, 2)?;
    own += more;
    assert_eq!(node.get_extent_bypass_cache(&held)?.len(), SHOWN as usize);
    rig.long(|long| long.pages = None);
    assert_eq!(
        unlogged(&node)?,
        Some(43_780 * SHOWN + own),
        "resumed after the last entry"
    );
    let mut collected = 0;
    for count in [43_780, 43_781, 65_537] {
        rig.lengthen(count);
        // Another takeover proves it again from the start; 65 pages are one more
        // than a pass reads.
        node.restore_body_counts()?;
        assert_eq!(total(&node), None);
        let all = Some((count - collected) * SHOWN + own);
        assert_eq!(unlogged(&node)?, all);
        assert_eq!(asked(1) as u64, count, "none skipped, none asked twice");
        // Collection goes on beside writes.
        let (report, _) =
            node.compact_page(&mut Default::default(), 64, &mut Default::default())?;
        assert_eq!(report.compacted_slabs, 64);
        collected += 64;
        assert_eq!(total(&node), Some((count - collected) * SHOWN + own));
    }
    // The next snapshot of the log holds no candidate either.
    let many = vec![held; 256];
    loop {
        let used = node.meta_wal_used_bytes();
        node.pin_batch(&many)?;
        node.release_batch(&many)?;
        if node.meta_wal_used_bytes() < used {
            break;
        }
    }
    assert!(node.meta_wal_used_bytes() < node.meta_wal_capacity_bytes() / 16);
    // A restart keeps no candidate.
    drop(node);
    assert_eq!(total(&*rig.open(|_| {})?), None, "nor before a takeover");
    let decided = order.decided.lock().clone();
    let (node, order) = rig.lead(|_| {}, decided)?;
    assert_eq!(total(&node), None);
    assert_eq!(unlogged(&node)?, Some((65_537 - collected) * SHOWN + own));
    assert_eq!(asked(2) as u64, 65_537 - collected);
    let (last, _) = own_put(&node, 3)?;
    node.release_batch(&[held, other, last])?;
    drop(order);
    Ok(())
}

#[cfg(feature = "tier2-slab")]
#[test]
fn a_listed_slab_is_retired_only_when_sized_and_named_nowhere() -> Result<()> {
    use contracts::slab::SlabPort;

    let rig = Rig::new(40, SHOWN)?;
    let (node, order) = rig.lead(|_| {}, Vec::new())?;
    let kept = |node: &crate::SlabFabric, index| {
        node.cas_index().slab_live_extents(rig.id(index)).is_some()
    };
    let total = |node: &crate::SlabFabric| node.cas_index().total_bytes();
    // A second lane names slab 2 and is not led yet: nothing is retired.
    let second = Arc::new(OwnOrder {
        shard: 1,
        owners: vec![rig.listed(2)],
        unled: true.into(),
        ..Default::default()
    });
    let lane: Arc<dyn MoveLedger> = second.clone();
    node.install_ledger(1, Arc::downgrade(&lane));
    node.restore_body_counts()?;
    assert_eq!(compacted(&node)?, 0);
    assert!(order.decided.lock().is_empty());
    second
        .unled
        .store(false, std::sync::atomic::Ordering::Release);
    // Slab 0 has no answering holder. Slab 1 takes a reference after the takeover
    // and the list, in the frame a lane's acquisition receipt projects.
    rig.long(|long| (long.mute, long.torn) = (Some(rig.id(0)), Some(rig.id(4))));
    assert_eq!(looked(&node)?, None);
    // Its own content: a shared copy elsewhere would take the pin instead.
    let content_id = contracts::slab::ContentId::from_bytes(b"pinned");
    let acquired = contracts::slab::ExtentPtr {
        content_id,
        ..rig.listed(1)
    };
    node.apply_acquisition([1; 32], acquired)?;
    // Only the size of slab 0 is unknown and nothing names it: it goes with the
    // others. Slab 4, whose lines contradict each other, stays.
    assert_eq!(compacted(&node)?, 37);
    assert!(!kept(&node, 0) && kept(&node, 1) && kept(&node, 2) && !kept(&node, 3));
    assert!(kept(&node, 4));
    assert_eq!(node.unsized_slabs(), [("contradiction", 1)].into());
    assert_eq!(total(&node), None, "slab 4 is not sized");
    // The reference alone holds its slab over a restart, before any list.
    drop(node);
    let decided = order.decided.lock().clone();
    let (node, order) = rig.lead(|_| {}, decided)?;
    assert!(kept(&node, 1));
    assert_eq!(node.cas_index().refcount_of(content_id), Some(1));
    rig.long(|long| (long.mute, long.torn) = (None, None));
    // The reference confirms slab 1, which is recorded and counted once. Slab 2
    // keeps the count the second lane's owner put into this store's log.
    assert_eq!(looked(&node)?, Some(3 * SHOWN));
    assert_eq!(node.directory().slab_stripes(rig.id(1)).len(), 1);
    assert_eq!(compacted(&node)?, 1);
    assert_eq!(total(&node), Some(2 * SHOWN));
    assert!(kept(&node, 1) && kept(&node, 2) && !kept(&node, 0));
    // A drain changes nothing; a disk that goes silent, comes back or leaves
    // ends the proof at once.
    let mut targets = rig.targets.clone();
    targets[1].draining = true;
    node.update_targets(targets.clone(), None)?;
    assert_eq!(total(&node), Some(2 * SHOWN));
    targets[1].unhealthy = true;
    node.update_targets(targets, None)?;
    assert_eq!(total(&node), None);
    node.update_targets(rig.targets.clone(), None)?;
    assert_eq!(total(&node), None);
    assert_eq!(looked(&node)?, Some(2 * SHOWN));
    node.leave_disks([rep_id(2)].into(), Default::default());
    assert_eq!(total(&node), None);
    drop(order);
    Ok(())
}

/// The shown slab also has a fragment on disk 3, which alone holds one more
/// stripe; `speaks` is whether disk 3 answers.
#[cfg(feature = "tier2-slab")]
fn longer_copy(
    disk: ReplicaId,
    found: &mut crate::slab::format::SlabDescribePayload,
    speaks: bool,
) -> bool {
    let mut other = found.location.shards[0].clone();
    (other.index, other.replica) = (1, rep_id(3).0);
    found.location.shards.push(other);
    for stripe in &mut found.stripes {
        stripe.frame.header.profile = crate::slab::format::ErasureProfile::RS_1_1;
        stripe
            .frame
            .shard_digests
            .push(stripe.frame.shard_digests[0]);
    }
    if disk == rep_id(3) {
        let mut more = found.stripes[0].clone();
        more.shard_index = 1;
        more.frame.header.stripe_index += 1;
        more.frame.header.logical_offset += more.frame.header.payload_bytes;
        found.stripes[0].shard_index = 1;
        found.stripes.push(more);
    }
    disk != rep_id(3) || speaks
}

/// A listed slab is sized from every holder or not at all.
#[cfg(feature = "tier2-slab")]
#[test]
fn a_listed_slab_is_sized_from_every_holder() -> Result<()> {
    type Answer = fn(ReplicaId, &mut crate::slab::format::SlabDescribePayload) -> bool;
    let cases: [(&str, Answer, Option<u64>); 7] = [
        ("all answer", |_, _| true, Some(SHOWN)),
        ("silent", |_, _| false, None),
        (
            "a line repeated",
            |_, found| {
                found.stripes.push(found.stripes[0].clone());
                true
            },
            Some(SHOWN),
        ),
        (
            "two lines of one stripe differ",
            |_, found| {
                let mut other = found.stripes[0].clone();
                other.frame.header.payload_bytes += 1;
                found.stripes.push(other);
                true
            },
            None,
        ),
        (
            "not the fragment count of the profile",
            |_, found| {
                let first = found.location.shards[0].clone();
                found.location.shards.push(first);
                for stripe in &mut found.stripes {
                    let digest = stripe.frame.shard_digests[0];
                    stripe.frame.shard_digests.push(digest);
                }
                true
            },
            None,
        ),
        (
            "the other copy is longer",
            |disk, found| longer_copy(disk, found, true),
            Some(2 * SHOWN),
        ),
        (
            "a named holder is silent",
            |disk, found| longer_copy(disk, found, false),
            None,
        ),
    ];
    let rig = Rig::new(1, SHOWN)?;
    for (case, answer, total) in cases {
        rig.long(|long| long.answer = answer);
        let (node, order) = rig.lead(|_| {}, Vec::new())?;
        assert_eq!(looked(&node)?, total, "{case}");
        drop(order);
    }
    Ok(())
}

#[cfg(feature = "tier2-slab")]
#[test]
fn listed_bytes_hold_the_capacity_limit_as_recorded_ones_do() -> Result<()> {
    use contracts::slab::{SLAB_BYTES, SlabPort};

    let rig = Rig::new(10, SHOWN)?;
    let (node, order) = rig.lead(|_| {}, Vec::new())?;
    let (first, own) = own_put(&node, 1)?;
    node.release(&first)?;
    drop((node, order));
    let limit = |rig: &Rig, most| {
        rig.lead(
            |config: &mut crate::SlabConfig| config.max_slab_bytes = Some(most),
            Vec::new(),
        )
    };
    let refused = |result: Result<_>| matches!(result, Err(Error::ResourceExhausted(_)));
    // Room for two more bodies: below, at and over the limit.
    let (node, order) = limit(&rig, 10 * SHOWN + 3 * own)?;
    assert!(refused(own_put(&node, 2)), "lists unread: no bound");
    looked(&node)?;
    let (second, _) = own_put(&node, 2)?;
    own_put(&node, 3)?;
    assert!(refused(own_put(&node, 4)));
    assert_eq!(node.get_extent_bypass_cache(&second)?.len(), SHOWN as usize);
    node.release(&second)?;
    drop((node, order));
    // A slab of unknown size counts as a whole one.
    rig.long(|long| long.mute = Some(rig.id(0)));
    let (node, order) = limit(&rig, 9 * SHOWN + u64::from(SLAB_BYTES) + 4 * own)?;
    looked(&node)?;
    own_put(&node, 5)?;
    assert!(refused(own_put(&node, 6)));
    drop((node, order));
    rig.long(|long| long.mute = None);
    // Remote disks and no move lane: no list is ever read, a set limit takes nothing.
    let node = rig.open(|config| config.max_slab_bytes = Some(u64::MAX))?;
    looked(&node)?;
    assert!(refused(own_put(&node, 7)));
    drop(node);
    // No logical limit: the image's own allocator refuses once no slot is free,
    // and what it holds stays.
    let node = rig.open(|config| {
        config.max_slab_bytes = Some(0);
        config.targets.truncate(1);
    })?;
    let mut bodies = Vec::new();
    let (live, refusal) = loop {
        let live = node.cas_index().live_bytes();
        match own_put(&node, 100 + bodies.len() as u8) {
            Ok((ptr, _)) => bodies.push(ptr),
            Err(error) => break (live, error.to_string()),
        }
    };
    assert!(refusal.contains("no free slots"), "{refusal}");
    assert_eq!(node.cas_index().live_bytes(), live);
    for body in &bodies {
        assert_eq!(node.get_extent_bypass_cache(body)?.len(), SHOWN as usize);
    }
    node.release_batch(&bodies)?;
    drop(node);
    // The logical check against the store's size: looser until the lists are
    // read, then refused.
    let rig = Rig::new(200, 32 << 20)?;
    let store = Arc::clone(&rig.own.2);
    let (node, order) = rig.lead(|config| config.volume_store = Some(store), Vec::new())?;
    let (held, _) = own_put(&node, 1)?;
    looked(&node)?;
    assert!(refused(own_put(&node, 2)));
    assert_eq!(node.get_extent_bypass_cache(&held)?.len(), SHOWN as usize);
    node.release(&held)?;
    drop(order);
    Ok(())
}

/// A reference that comes in while its slab's retirement is being decided is
/// refused, never accepted and then lost.
#[cfg(feature = "tier2-slab")]
#[test]
fn a_late_reference_is_refused_before_it_is_decided() -> Result<()> {
    use contracts::slab::SlabPort;

    let rig = Rig::new(1, SHOWN)?;
    let (node, order) = rig.lead(|_| {}, Vec::new())?;
    assert_eq!(looked(&node)?, Some(SHOWN));
    let late = Arc::new(parking_lot::Mutex::new(None));
    let (seen, writer, ptr) = (late.clone(), node.clone(), rig.listed(0));
    *order.retiring.lock() = Some(Box::new(move || {
        *seen.lock() = Some(writer.pin_batch(&[ptr]).map(|_| ()));
    }));
    assert_eq!(compacted(&node)?, 1);
    assert!(matches!(late.lock().take(), Some(Err(Error::Conflict(_)))));
    assert!(node.cas_index().slab_live_extents(rig.id(0)).is_none());
    // The same slot in its next generation is another slab.
    let mut next = rig.id(0);
    next.generation = next.generation.next()?;
    rig.long(|long| long.ids.insert(next));
    assert_eq!(looked(&node)?, Some(SHOWN));
    assert!(node.cas_index().slab_live_extents(next).is_some());
    assert!(node.cas_index().slab_live_extents(rig.id(0)).is_none());
    Ok(())
}

#[cfg(feature = "tier2-slab")]
#[test]
fn a_reference_let_go_after_retirement_is_dropped_by_the_next_pass() -> Result<()> {
    use contracts::slab::SlabPort;

    let rig = Rig::new(0, SHOWN)?;
    let writer = rig.open(|_| {})?;
    let mut config = crate::SlabConfig::new(rig.targets.clone());
    config.meta_ring = Some(rig.peer.1.clone());
    let follower = Arc::new(crate::SlabFabric::new(config, Arc::clone(&rig.peer.0))?);
    let order = OwnOrder {
        members: vec![Arc::downgrade(&follower)],
        ..Default::default()
    };
    let order = OwnOrder::led_by(&writer, order);
    let (stays, goes) = (noise(1, 500), noise(2, 6000));
    let ptrs = writer.put_batch(&[&stays, &goes].map(|b| (&b[..], Default::default())))?;
    writer.seal_active_slab()?;
    let slab = ptrs[0].slab_id;
    follower.pin_batch(&ptrs)?;
    writer.release(&ptrs[1])?;
    assert_eq!(compacted(&writer)?, 1);
    let held = || -> Result<bool> {
        let shards = follower.transport().list_local_shards()?;
        Ok(shards.iter().any(|shard| shard.slab_id == slab))
    };
    assert!(held()?, "the late reference holds the retired slab");
    follower.release(&ptrs[1])?;
    let decided = order.decided.lock().len();
    compacted(&follower)?;
    assert!(!held()?);
    assert_eq!(
        order.decided.lock().len(),
        decided,
        "no other move followed"
    );
    Ok(())
}

/// A busy holder and one behind on the seal give no size, and once they answer
/// every slab gets one.
#[cfg(feature = "tier2-slab")]
#[test]
fn a_holder_that_is_busy_or_behind_only_delays_the_size() -> Result<()> {
    let rig = Rig::new(3, SHOWN)?;
    let (node, order) = rig.lead(|_| {}, Vec::new())?;
    rig.lies.lock().busy = true;
    assert_eq!(looked(&node)?, None);
    assert!(node.unsized_slabs().is_empty(), "busy concludes nothing");
    assert_eq!(compacted(&node)?, 0);
    (rig.lies.lock().busy, rig.lies.lock().unsealed) = (false, true);
    assert_eq!(looked(&node)?, None);
    assert_eq!(node.unsized_slabs(), [("silent_holder", 3)].into());
    rig.lies.lock().unsealed = false;
    assert_eq!(looked(&node)?, Some(3 * SHOWN));
    assert!(node.unsized_slabs().is_empty());
    drop(order);
    Ok(())
}

#[cfg(feature = "tier2-slab")]
#[test]
fn a_slab_with_more_holders_than_a_page_is_sized_over_pages_and_anew_on_takeover() -> Result<()> {
    let mut rig = Rig::new(1, SHOWN)?;
    for i in 0..600u16 {
        let mut target = rig.targets[1].clone();
        let mut replica = [1; 16];
        replica[14..].copy_from_slice(&i.to_be_bytes());
        (target.replica, target.node) = (ReplicaId(replica), format!("m{i}"));
        (target.pool, target.backing_devices) =
            (format!("{:032x}", 256 + i), vec![format!("e{i}")]);
        rig.targets.push(target);
    }
    let (node, order) = rig.lead(|_| {}, Vec::new())?;
    let asked = || rig.long(|long| long.described.values().sum::<u32>());
    let (mut taken_over, mut size) = (false, None);
    for _ in 0..40 {
        let before = asked();
        size = looked(&node)?;
        let page = asked() - before;
        assert!(page <= 512, "{page}");
        if size.is_some() {
            break;
        }
        // Part way through the slab: a takeover keeps none of it.
        if page == 512 && !taken_over {
            taken_over = true;
            node.restore_body_counts()?;
        }
    }
    assert!(taken_over);
    assert_eq!(size, Some(SHOWN));
    assert!(asked() >= 512 + 601, "{}", asked());
    drop(order);
    Ok(())
}

/// Retiring a slab of unknown size, cut after any row of any step and reopened,
/// is completed.
#[cfg(feature = "tier2-slab")]
#[test]
fn an_unsized_retirement_cut_after_any_row_is_completed_after_reopen() -> Result<()> {
    let mut fired = 0;
    for (step, rows) in (0..4).flat_map(|step| (0..3).map(move |rows| (step, rows))) {
        let rig = Rig::new(1, SHOWN)?;
        rig.long(|long| long.mute = Some(rig.id(0)));
        let (node, order) = rig.lead(|_| {}, Vec::new())?;
        (*order.skip.lock(), *order.cut.lock()) = (step, Some(rows));
        let _ = compacted(&node);
        fired += u32::from(order.cut.lock().is_none());
        drop(node);
        let decided = order.decided.lock().clone();
        let (node, order) = rig.lead(|_| {}, decided)?;
        let kept = || node.cas_index().slab_live_extents(rig.id(0)).is_some();
        for _ in 0..3 {
            compacted(&node)?;
        }
        assert!(!kept(), "step {step} rows {rows}");
        assert_eq!(looked(&node)?, Some(0), "step {step} rows {rows}");
        drop(order);
    }
    assert!(fired >= 6, "{fired}");
    Ok(())
}
