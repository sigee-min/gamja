use super::*;
use crate::test_support::rep_id;
use contracts::slab::SlabRef;
#[cfg(feature = "tier2-slab")]
use contracts::slab::forward::{MoveLedger, Plan, Write};
use std::sync::Arc;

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
            id: 1,
            own: Arc::clone(disk),
            peer: Arc::clone(disk),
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
    let lane: Arc<dyn MoveLedger> = Arc::new(OwnOrder(Arc::downgrade(&writer), Default::default()));
    writer.install_ledger(0, Arc::downgrade(&lane));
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
    // A handoff pin makes its slab's move wait, never the move of another one.
    let spare = writer.put(&model::ChunkId::from_bytes(body).0)?;
    let other = writer.put(b"second fragment")?;
    writer.release(&spare)?;
    writer.seal_active_slab()?;
    let mut pin = writer.member_proof(Default::default(), Default::default())?;
    pin.prove(live)?;
    assert_eq!(compacted(&writer)?, 1);
    assert_eq!(writer.resolve(&live), live);
    drop(pin);
    assert_eq!(compacted(&writer)?, 1);
    assert_ne!(writer.resolve(&live), live);
    assert_eq!(writer.get_extent_bypass_cache(&live)?.as_ref(), body);
    let after = disk.list_local_shards()?;
    assert!(after.len() == 2 && after.iter().all(|slot| slot.size_bytes == published));
    writer.release(&live)?;
    writer.release(&other)?;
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
    let lane: Arc<dyn MoveLedger> = Arc::new(OwnOrder(Arc::downgrade(&full), Default::default()));
    full.install_ledger(0, Arc::downgrade(&lane));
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
    let lane: Arc<dyn MoveLedger> =
        Arc::new(OwnOrder(Arc::downgrade(&reopened), Default::default()));
    reopened.install_ledger(0, Arc::downgrade(&lane));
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
        forward::{Piece, encode_row, row_key},
    };
    let dir = tempfile::tempdir()?;
    let noise = |seed: u8, len| -> Vec<u8> {
        (0u32..)
            .flat_map(|i| model::ChunkId::from_bytes(&[&[seed], &i.to_be_bytes()[..]].concat()).0)
            .take(len)
            .collect()
    };
    let bodies = [noise(1, 100), noise(2, 100), noise(3, 2000)];
    // The second move writes six rows.
    for cut in 0..=6 {
        let fabric = Arc::new(crate::SlabFabric::open_embedded_image(
            dir.path().join(format!("{cut}.img")),
            volume::block_container::MIN_CONTAINER_CAPACITY,
            None,
        )?);
        let order = Arc::new(OwnOrder(Arc::downgrade(&fabric), Default::default()));
        let lane: Arc<dyn MoveLedger> = order.clone();
        fabric.install_ledger(0, Arc::downgrade(&lane));
        let mut kept = Vec::new();
        for (seed, body) in (10..).zip(&bodies) {
            kept.push(fabric.put(body)?);
            fabric.release(&fabric.put(&noise(seed, 8000))?)?;
            fabric.seal_active_slab()?;
        }
        compacted(&fabric)?;
        fabric.release(&kept[2])?;
        *order.1.lock() = Some(cut);
        assert!(compacted(&fabric).is_err());
        for (ptr, body) in kept.iter().zip(&bodies).take(2) {
            assert_eq!(fabric.get_extent_bypass_cache(ptr)?.as_ref(), body);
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
        let [first, second] = [1000, 1001].map(|n| fabric.slab_ref(SlabId(n)));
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
        ];
        fabric.project_moves(&moves)?;
        fabric.release(&live)?;
        let count = fabric.cas_index().refcount_of(live.content_id);
        assert_eq!(count.unwrap_or(0), 0);
    }
    Ok(())
}

/// A lane-0 order that only this fabric projects. A cut takes that many rows
/// of the next decision and then fails it.
#[cfg(feature = "tier2-slab")]
struct OwnOrder(
    std::sync::Weak<crate::SlabFabric>,
    parking_lot::Mutex<Option<usize>>,
);

#[cfg(feature = "tier2-slab")]
impl MoveLedger for OwnOrder {
    fn visit_owners(
        &self,
        _: &mut dyn FnMut(contracts::slab::ExtentPtr) -> Result<()>,
    ) -> Result<()> {
        Ok(())
    }

    fn plan(&self) -> Result<Option<Plan>> {
        let epoch = contracts::slab::publication::Epoch {
            shard: 0,
            term: None,
        };
        Ok(Some(Plan {
            epoch,
            configuration: None,
        }))
    }
    fn decide(&self, _: &Plan, rows: &[Write]) -> Result<()> {
        let cut = self.1.lock().take();
        let rows = rows.iter().map(|r| (r.key.clone(), r.after.clone()));
        let rows: Vec<_> = rows.take(cut.unwrap_or(usize::MAX)).collect();
        self.0
            .upgrade()
            .map_or(Ok(()), |f| f.project_moves(&rows))?;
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
}

#[cfg(feature = "tier2-slab")]
impl Newcomer {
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
        let (disk, replica) = self.route(replica);
        disk.describe_slab(replica, slab)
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
    let transport = Newcomer {
        on_io: Default::default(),
        id: 2,
        own: Arc::clone(new.transport()),
        peer: Arc::clone(old.transport()),
    };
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
    let next = Newcomer {
        on_io: Default::default(),
        id: 3,
        own: open("next.img")?.transport().clone(),
        peer: joined.clone(),
    };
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
        let transport = Newcomer {
            on_io: Default::default(),
            id: 2,
            own: Arc::clone(new.transport()),
            peer: Arc::clone(old.transport()),
        };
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
            id: 2,
            own: Arc::clone(new.transport()),
            peer: Arc::clone(old.transport()),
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
    let retiring = Newcomer {
        on_io: Default::default(),
        id: 1,
        own: Arc::clone(old.transport()),
        peer: joined,
    };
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
