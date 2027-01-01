//! The size of a slab another store wrote: the union of its stripes over every
//! holder a list, a reply or a disk here names, gathered over as many pages as it
//! takes. Only sealed answers count, so none of them can fall behind.
#![forbid(unsafe_code)]

use super::{
    format::SlabDescribePayload,
    store::SlabFabric,
    transport::{Answer, LocalSlabShard, Survey},
};
use contracts::{
    replication::ReplicaId,
    slab::{MAX_SHARDS_PER_STRIPE, SlabRef},
};
use model::{Result, exec::global_fanout_pool};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

/// Of one page's requests, how many one node serves at once: a quarter of the
/// eight RPC workers an agent has for everything, writes included.
const NODE_LOOKUPS: usize = 2;

/// Why a slab has no size yet.
pub(super) const SILENT: &str = "silent_holder";
pub(super) const ABSENT: &str = "absent_disk";
pub(super) const LONGER: &str = "longer_copy";
pub(super) const CONTRADICTION: &str = "contradiction";

/// One slab waiting to be weighed, with what its holders have said so far.
pub(super) struct Weighing {
    pub(super) slab: SlabRef,
    /// The fragments held here when it was queued.
    pub(super) shards: Vec<LocalSlabShard>,
    /// The disks whose lists named it; a change starts the slab over.
    listed: BTreeSet<ReplicaId>,
    /// Every holder known so far, and the reply of each one asked.
    named: BTreeSet<ReplicaId>,
    replies: BTreeMap<ReplicaId, Option<SlabDescribePayload>>,
}

impl Weighing {
    pub(super) fn new(slab: SlabRef, shards: Vec<LocalSlabShard>) -> Self {
        Self {
            slab,
            shards,
            listed: BTreeSet::new(),
            named: BTreeSet::new(),
            replies: BTreeMap::new(),
        }
    }

    /// The disk came back: what it said is asked again.
    pub(super) fn forget(&mut self, disk: ReplicaId) {
        self.replies.remove(&disk);
    }

    /// Take over the disks the lists name now, dropping every answer if they changed.
    pub(super) fn listed_by(&mut self, listed: BTreeSet<ReplicaId>) {
        if self.listed != listed {
            self.replies.clear();
            self.listed = listed;
            self.named.clear();
        }
    }
}

/// How far one page got with a slab.
pub(super) enum Gathered {
    /// The page has no request left; the next one goes on inside the slab.
    Spent,
    /// A node is serving as many as it takes; nothing is concluded about it.
    Busy,
    Unknown(&'static str),
    /// Every holder answered and agrees; none holds nothing.
    All(Vec<(ReplicaId, SlabDescribePayload)>),
}

impl SlabFabric {
    /// Ask the holders of `weighing` not asked yet, spending `budget` requests:
    /// each is counted before it leaves, and a disk here costs none. `busy`
    /// names the nodes left alone for the rest of the page.
    pub(super) fn gather(
        &self,
        weighing: &mut Weighing,
        budget: &mut usize,
        busy: &mut BTreeSet<String>,
    ) -> Result<Gathered> {
        let slab = weighing.slab;
        if weighing.named.is_empty() {
            weighing.named.extend(&weighing.listed);
            weighing
                .named
                .extend(weighing.shards.iter().map(|shard| shard.replica));
            // A slab only references name: where its stripes were last seen.
            let seen = self.directory.locate(slab);
            let seen = seen.iter().flat_map(|location| &location.shards);
            weighing.named.extend(seen.map(|s| ReplicaId(s.replica)));
            if weighing.named.is_empty() {
                return Ok(Gathered::Unknown(SILENT));
            }
        }
        loop {
            let targets = self.targets_snapshot();
            let mut wave = Vec::new();
            let mut nodes = BTreeMap::<&str, usize>::new();
            let mut left = false;
            for &disk in &weighing.named {
                if weighing.replies.contains_key(&disk) {
                    continue;
                }
                if self.transport.is_local_disk(disk) {
                    wave.push((disk, String::new()));
                    continue;
                }
                let target = targets.iter().find(|target| target.replica == disk);
                if !self.reader.is_replica_available(disk) {
                    let gone = target.is_none();
                    return Ok(Gathered::Unknown(if gone { ABSENT } else { SILENT }));
                }
                let node = target.map_or("", |target| &target.node);
                let asked = nodes.entry(node).or_default();
                if busy.contains(node) || *asked == NODE_LOOKUPS || *budget == 0 {
                    left = true;
                    continue;
                }
                *asked += 1;
                *budget -= 1;
                wave.push((disk, node.to_owned()));
            }
            if wave.is_empty() {
                if !left {
                    break;
                }
                return Ok(match *budget {
                    0 => Gathered::Spent,
                    _ => Gathered::Busy,
                });
            }
            let transport = Arc::clone(&self.transport);
            let replies = global_fanout_pool().map(wave, move |(disk, node)| {
                (disk, node, transport.survey_slab(disk, slab))
            })?;
            let mut failed = None;
            for (disk, node, reply) in replies {
                match reply {
                    Ok(Answer::Busy) => {
                        busy.insert(node);
                    }
                    Ok(Answer::Held(Survey {
                        sealed: true,
                        found,
                    })) => {
                        if found.as_ref().is_some_and(|found| !sound(slab, found)) {
                            failed = Some(CONTRADICTION);
                            continue;
                        }
                        let shards = found.iter().flat_map(|found| &found.location.shards);
                        weighing.named.extend(shards.map(|s| ReplicaId(s.replica)));
                        weighing.replies.insert(disk, found);
                    }
                    // A holder that has not projected the seal may still take a stripe.
                    Ok(Answer::Held(_)) | Err(_) => failed = failed.or(Some(SILENT)),
                }
            }
            if let Some(reason) = failed {
                return Ok(Gathered::Unknown(reason));
            }
        }
        let replies = std::mem::take(&mut weighing.replies);
        Ok(Gathered::All(
            replies
                .into_iter()
                .filter_map(|(disk, found)| Some((disk, found?)))
                .collect(),
        ))
    }
}

/// Whether a reply is whole, with the fragment count of its stripes' profile.
fn sound(slab: SlabRef, reply: &SlabDescribePayload) -> bool {
    let total = reply.location.shards.len();
    reply.location.slab_id == slab
        && total <= MAX_SHARDS_PER_STRIPE
        && reply.stripes.iter().all(|s| {
            s.frame.header.slab_id == slab
                && s.frame.header.profile.total_shards() == total
                && usize::from(s.shard_index) < total
                && s.frame.shard_digests.len() == total
        })
}

/// Stored bytes of the stripes on any copy, each counted once; `None` when two
/// lines of one stripe differ in header or digests, on one disk or two. Where a
/// fragment lies is not compared.
pub(super) fn union_bytes(replies: &[(ReplicaId, SlabDescribePayload)]) -> Option<u64> {
    let mut frames = BTreeMap::new();
    let mut offsets = BTreeMap::new();
    for stripe in replies.iter().flat_map(|(_, reply)| &reply.stripes) {
        let frame = &stripe.frame;
        let (index, offset) = (frame.header.stripe_index, frame.header.logical_offset);
        if *frames.entry(offset).or_insert(frame) != frame
            || *offsets.entry(index).or_insert(offset) != offset
        {
            return None;
        }
    }
    let sizes = frames.values().map(|f| u64::from(f.header.payload_bytes));
    Some(sizes.sum())
}
