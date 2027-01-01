//! What a member proves about the bodies assigned to it before it counts as a copy.
#![forbid(unsafe_code)]

use super::{
    SlabFabric,
    cas_pins::SlabWritePinGuard,
    format::{SlabShardStripeLocation, StripeHeader},
    store::PlacementGeneration,
    transport::{BUSY, LocalSlabShard},
};
use crate::BodyRefusal;
use contracts::{
    replication::{Configuration, Disks, ReplicaId},
    slab::{Codec, ExtentPtr, SlabLoc},
};
use model::{ChunkId, Error, Result, crypto::ct_eq};
use std::collections::{BTreeMap, BTreeSet};

/// Local shards one release pass asks its successors about.
const RELEASE_PAGE: usize = 64;

/// Every body handed to [`MemberProof::prove`] was read back from this member's
/// device with its identity and digest checked.
pub struct MemberProof<'a> {
    fabric: &'a SlabFabric,
    generation: PlacementGeneration,
    pins: SlabWritePinGuard<'a>,
    /// Disks this member takes over, each with its destination disk here.
    replaced: BTreeMap<ReplicaId, ReplicaId>,
    /// Holders whose fragments are theirs to prove.
    others: BTreeSet<ReplicaId>,
    taken: usize,
}

impl MemberProof<'_> {
    /// Hold the fragments of `ptr` that are placed on this member's disks or, for
    /// a newcomer, on the disks it replaces: a missing one is fetched from its
    /// holders, installed and read back.
    pub fn prove(&mut self, ptr: ExtentPtr) -> Result<()> {
        for part in ptr
            .delta_base
            .map(|base| base.into_ptr())
            .into_iter()
            .chain([ptr])
        {
            part.validate()?;
            if part.codec == Codec::Zero {
                continue;
            }
            let part = self.fabric.resolve(&part);
            self.pins.pin(part.slab_id)?;
            self.taken += self.fabric.hold(part, self)?;
        }
        Ok(())
    }

    /// Refuse when the placement changed while the bodies were read.
    pub fn validate(&self) -> Result<()> {
        if !self.replaced.is_empty() {
            model::log::info(
                "replication",
                "Fragments of the replaced member were taken over.",
                &[model::log::Field::u64("fragments", self.taken as u64)],
            );
        }
        self.fabric.validate_placement_generation(&self.generation)
    }
}

impl SlabFabric {
    /// Make every disk the membership lists reachable before a proof asks it.
    pub fn name_disks(&self, disks: &BTreeMap<ReplicaId, Disks>) -> &Self {
        self.transport.name_disks(disks);
        self
    }

    pub fn member_proof(
        &self,
        replaced: BTreeMap<ReplicaId, ReplicaId>,
        mut others: BTreeSet<ReplicaId>,
    ) -> Result<MemberProof<'_>> {
        others.extend(self.targets_snapshot().iter().map(|target| target.replica));
        Ok(MemberProof {
            generation: self.admitted_placement()?.generation.clone(),
            pins: self.cas.slab_write_pins(),
            fabric: self,
            replaced,
            others,
            taken: 0,
        })
    }

    /// Drop shards on this node's disks that every lane has replaced by one
    /// successor, once that disk shows every stripe held here, the voters then
    /// holding every fragment of the slab on a disk each. A lane that has not
    /// finished, an unknown or repeated holder, and a successor that lacks a
    /// stripe or does not answer all keep the shard for a later pass. One pass
    /// looks at a bounded page. Returns how many shards went.
    pub fn release_replaced(&self, lanes: &[Configuration]) -> Result<usize> {
        let successor = |disk: &ReplicaId| {
            let mut named = lanes.iter().map(|lane| lane.replaced.get(disk));
            let first = named.next().flatten()?;
            named.all(|other| other == Some(first)).then_some(*first)
        };
        let replaced_here = lanes.first().is_some_and(|lane| {
            let mut disks = lane.replaced.keys();
            disks.any(|disk| self.transport.is_local_disk(*disk) && successor(disk).is_some())
        });
        if !replaced_here {
            return Ok(0);
        }
        let releasable = |location: &SlabLoc| {
            lanes.iter().all(|lane| {
                let mut holders = BTreeSet::new();
                location.shards.iter().all(|shard| {
                    let named = ReplicaId(shard.replica);
                    let holder = *lane.replaced.get(&named).unwrap_or(&named);
                    let mut voters = lane.voters.keys().filter_map(|id| lane.disks.get(id));
                    voters.any(|disks| disks.contains_key(&holder)) && holders.insert(holder)
                })
            })
        };
        let key = |entry: &LocalSlabShard| (entry.replica, entry.slab_id, entry.shard_index);
        let mut after = self.released_after.lock();
        let mut local = self.transport.list_local_shards()?;
        local.retain(|entry| successor(&entry.replica).is_some());
        local.sort_unstable_by_key(key);
        let start = after.map_or(0, |after| local.partition_point(|e| key(e) <= after));
        let page = local.iter().cycle().skip(start);
        let mut released = 0;
        for entry in page.take(local.len().min(RELEASE_PAGE)) {
            *after = Some(key(entry));
            // No proof installs between the comparison and the delete.
            let _install = self.restore.lock();
            let held = |disk| {
                // A busy successor keeps the shard for a later pass.
                let found = self.transport.described(disk, entry.slab_id, true);
                let found = found.ok().flatten();
                found.filter(|found| found.location.slab_id == entry.slab_id)
            };
            let Some(here) = held(entry.replica) else {
                continue;
            };
            if !releasable(&here.location) {
                continue;
            }
            let Some(disk) = successor(&entry.replica) else {
                continue;
            };
            let Some(there) = held(disk) else {
                continue;
            };
            if there.validate().is_err() || here.validate().is_err() {
                continue;
            }
            let mine = here.stripes.iter();
            let mine = mine.filter(|stripe| stripe.shard_index == entry.shard_index);
            // A listing that stops short of the stored bytes hides a stripe.
            let end = |stripe: &SlabShardStripeLocation| {
                stripe.disk_offset + u64::from(stripe.frame.header.shard_bytes)
            };
            let listed = mine.clone().map(end).max() == Some(entry.size_bytes);
            let mut mine = mine;
            let confirmed = mine.all(|mine| {
                there.stripes.iter().any(|theirs| {
                    theirs.shard_index == mine.shard_index
                        && theirs.frame.header == mine.frame.header
                        && theirs.frame.shard_digests == mine.frame.shard_digests
                        && self.reads_back(disk, theirs).unwrap_or(false)
                })
            });
            if listed && confirmed {
                self.cas
                    .base_pins
                    .wait_slab_unpinned_and(entry.slab_id, || {
                        self.transport
                            .delete_shard(entry.replica, entry.slab_id, entry.shard_index)
                    })?;
                released += 1;
            }
        }
        if released > 0 {
            model::log::info(
                "replication",
                "Released the fragments of a replaced member.",
                &[model::log::Field::u64("fragments", released as u64)],
            );
        }
        Ok(released)
    }

    /// The stripe of fragment `index` that covers `ptr` on `disk`.
    fn stripe_at(
        &self,
        ptr: ExtentPtr,
        disk: ReplicaId,
        index: u8,
        background: bool,
    ) -> Result<Option<SlabShardStripeLocation>> {
        let Some(found) = self.transport.described(disk, ptr.slab_id, background)? else {
            return Ok(None);
        };
        found.validate()?;
        if found.location.slab_id != ptr.slab_id {
            return Err(Error::conflict("another slab answered"));
        }
        let mut stripes = found
            .stripes
            .into_iter()
            .filter(|stripe| stripe.shard_index == index && covers(&stripe.frame.header, ptr));
        let stripe = stripes.next();
        if stripes.next().is_some() {
            return Err(Error::conflict("ambiguous fragment"));
        }
        Ok(stripe)
    }

    fn reads_back(&self, disk: ReplicaId, stripe: &SlabShardStripeLocation) -> Result<bool> {
        let header = &stripe.frame.header;
        let len = header.shard_bytes as usize;
        let data = self.transport.read_range(
            disk,
            header.slab_id,
            stripe.shard_index,
            stripe.disk_offset,
            len,
        )?;
        Ok(data.len() == len
            && ct_eq(
                &ChunkId::from_bytes(&data).0,
                &stripe.frame.shard_digests[usize::from(stripe.shard_index)],
            ))
    }

    /// Returns how many fragments of replaced holders the member now holds.
    fn hold(&self, ptr: ExtentPtr, proof: &MemberProof<'_>) -> Result<usize> {
        let refuse = |shard| {
            Error::backend(BodyRefusal {
                slab: ptr.slab_id,
                shard,
            })
        };
        // Taking over a member's fragments is background work; proving a live
        // entry is not, and never waits for a turn.
        let background = !proof.replaced.is_empty();
        let targets = self.targets_snapshot();
        let location = self
            .directory
            .locate(ptr.slab_id)
            .or_else(|| {
                proof
                    .replaced
                    .values()
                    .copied()
                    .chain(proof.replaced.keys().chain(&proof.others).copied())
                    .chain(targets.iter().map(|target| target.replica))
                    .find_map(|replica| {
                        let found = self.transport.described(replica, ptr.slab_id, background);
                        found.ok().flatten().map(|found| found.location)
                    })
            })
            .ok_or_else(|| refuse(None))?;
        let mut taken = 0;
        for shard in &location.shards {
            let placed = ReplicaId(shard.replica);
            // A newcomer keeps what it takes over on its own disks.
            let disk = if self.transport.is_local_disk(placed) {
                placed
            } else if let Some(&destination) = proof.replaced.get(&placed) {
                taken += 1;
                destination
            } else if proof.others.contains(&placed) {
                continue;
            } else {
                // Nobody would prove this fragment.
                return Err(refuse(Some(shard.index)));
            };
            self.hold_fragment(ptr, shard.index, disk, proof)
                .map_err(|error| {
                    if matches!(&error, Error::Conflict(message) if message == BUSY) {
                        return error;
                    }
                    model::log::warn(
                        "replication",
                        "a body is not proven",
                        &[model::log::Field::display("error", &error)],
                    );
                    refuse(Some(shard.index))
                })?;
        }
        Ok(taken)
    }

    fn hold_fragment(
        &self,
        ptr: ExtentPtr,
        index: u8,
        disk: ReplicaId,
        proof: &MemberProof<'_>,
    ) -> Result<()> {
        if !self.transport.is_local_disk(disk) {
            return Err(Error::conflict("the member has no such disk"));
        }
        let _install = self.restore.lock();
        let background = !proof.replaced.is_empty();
        let held = self.stripe_at(ptr, disk, index, background)?;
        if let Some(stripe) = &held
            && self.reads_back(disk, stripe)?
        {
            return Ok(());
        }
        // Whoever holds a fragment now is a source, whatever disk is written.
        let members = proof.replaced.keys().chain(&proof.others).copied();
        let (written, records) =
            self.reader
                .held_stripes(ptr.slab_id, Some((disk, members.collect())), background)?;
        let mut records = records.into_iter();
        let record = records
            .find(|record| covers(&record.header, ptr))
            .ok_or(Error::NotFound)?;
        let rebuilt = self.reconstruct_stripe_shards(&record, &[])?;
        let data = &rebuilt.shards[usize::from(index)];
        if !ct_eq(
            &ChunkId::from_bytes(data).0,
            &record.shard_digests[usize::from(index)].0,
        ) {
            return Err(Error::corruption("fetched fragment digest"));
        }
        let frame = Self::encode_stripe_frame(&record)?;
        match held {
            Some(stripe) if stripe.frame.encode()? == frame => {
                self.transport
                    .repair_range(disk, ptr.slab_id, index, stripe.disk_offset, data)?;
            }
            Some(_) => return Err(Error::conflict("another stripe is held here")),
            None => {
                let segment = Self::encode_segment_header(
                    ptr.slab_id,
                    index,
                    record.header.profile,
                    self.cas.epoch(),
                    &written,
                    &record.binding,
                )?;
                self.transport
                    .copy_stripe(disk, ptr.slab_id, index, &segment, &frame, data)?;
            }
        }
        match self.stripe_at(ptr, disk, index, background)? {
            Some(stripe)
                if stripe.frame.encode()? == frame && self.reads_back(disk, &stripe)? =>
            {
                Ok(())
            }
            _ => Err(Error::corruption("fragment readback")),
        }
    }
}

/// Whether the stripe holds every stored byte of `ptr`.
pub(super) fn covers(header: &StripeHeader, ptr: ExtentPtr) -> bool {
    ptr.byte_offset
        .checked_sub(header.logical_offset)
        .and_then(|start| start.checked_add(ptr.stored_len))
        .is_some_and(|end| end <= header.payload_bytes)
}
